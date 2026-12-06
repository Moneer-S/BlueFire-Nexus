"""Explicit human-reviewed retained-file operations and public projections."""

from __future__ import annotations

import time
from typing import Any, Mapping

from . import file_access_context
from .capability_resources import exact, text
from .file_access_contract import FileAccessContractError
from .job_runtime import JobResult
from .product_store_assistance import job_at, patch
from .product_store_contracts import safe_document
from .product_store_errors import ProductStoreError
from .product_store_file_access import KIND, OPERATIONS, allowed_operations
from .util import content_hash

EFFECTS = {
    "create": "Create eight generated JSONL records in the sole enrolled data root, retain their exact creation receipt, and set group-readable mode 0640.",
    "baseline": "Freshly read the same generated file as the enrolled non-owner and owner, compare all bytes and records, then clean only observation artifacts.",
    "harden": "Change only the exact retained generated file from mode 0640 to owner-only 0600; independently verify unchanged contents, identities and ACLs.",
    "rollback": "Restore the exact retained generated file to mode 0640 and freshly verify that both the enrolled non-owner and owner can read identical bytes.",
    "reset": "Delete only the retained generated file through its original native creation receipt after every usage and request has settled.",
}


class FileAccessControl:
    def __init__(self, service, *, clock=None):
        from .windows_file_access_correction_execution import WindowsCorrectionRuntime
        from .windows_file_access_execution import WindowsBaselineRuntime

        self.service, self.store = service, service.product_store
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.windows = WindowsBaselineRuntime(self)
        self.windows_correction = WindowsCorrectionRuntime(self)

    def _publish(self, job_id, values):
        values = safe_document(values, context="file-access progress")
        with self.store._connection(write=True) as connection:
            job = job_at(self.store, connection, job_id)
            if job["kind"] != KIND:
                raise ProductStoreError("File-access progress has a different operation owner.")
            patch(connection, job, values)

    def _enrollment(self):
        return file_access_context.enrollment(self.service, self.clock())

    def import_setup(self, request: Mapping[str, Any]) -> dict[str, Any]:
        from . import windows_file_access_context as windows

        if file_access_context.is_macos_host():
            from . import macos_file_access_control as macos

            saved = macos.import_setup(self.service, request, self.clock())
            return self.control(saved["control_owner_id"])
        if not file_access_context.is_windows_host():
            raise ProductStoreError("Protected Windows setup import requires its original host.")
        try:
            return windows.import_setup(self.service, request, self.clock())
        except FileAccessContractError:
            raise
        except (ValueError, TypeError, KeyError):
            raise ProductStoreError(
                "Select the exact independently verified Windows setup."
            ) from None

    def status(self) -> dict[str, Any]:
        if file_access_context.is_macos_host():
            from . import macos_file_access_control as macos

            return macos.status(self.service, self.clock())
        if file_access_context.is_windows_host():
            from . import windows_file_access_context

            return windows_file_access_context.status(self.service, self.clock())
        try:
            enrollment = self._enrollment()
            document = enrollment["document"]
        # The reader's check of the session raises a plain ValueError where the session is not
        # the isolated lab session, for example the app's own container under the lab account's
        # UID. The contract error is a ValueError too: either way no setup is available here.
        except (ValueError, OSError, ProductStoreError):
            return {
                "schema_version": "bluefire.file-access-status.v1",
                "available": False,
                "problem": {
                    "code": "file_access_enrollment_unavailable",
                    "message": "An explicitly enrolled disposable Linux non-owner session is required.",
                },
                "enrollment": None,
                "allowed_operations": [],
            }
        with self.store._connection() as connection:
            created = connection.execute(
                "SELECT 1 FROM file_access_operations WHERE enrollment_id=? AND operation='create'",
                (document["enrollment_id"],),
            ).fetchone()
        return {
            "schema_version": "bluefire.file-access-status.v1",
            "available": True,
            "problem": None,
            "enrollment": {
                "enrollment_id": document["enrollment_id"],
                "enrollment_digest": enrollment["document_digest"],
                "expires_at_ms": document["expires_at_ms"],
                "owner_uid": 1000,
                "probe_uid": document["worker"]["uid"],
            },
            "allowed_operations": [] if created else ["create"],
        }

    def _context(self, operation, owner_id):
        if file_access_context.is_macos_host():
            from . import macos_file_access_control as macos

            return macos.context(self.service, operation, owner_id, self.clock())
        if file_access_context.is_windows_host():
            if operation not in ("baseline", "harden"):
                raise ProductStoreError("This Windows retained-file operation is not available.")
            from . import windows_file_access_context

            prepare_context = (
                windows_file_access_context.baseline_context
                if operation == "baseline"
                else windows_file_access_context.correction_context
            )
            current = prepare_context(self.service, self.clock(), owner_id)
            current["allowed_operations"] = self.control(owner_id)["allowed_operations"]
            return current
        enrollment = self._enrollment()
        runtime = file_access_context.execution(self.service, enrollment)
        control = None
        if operation != "create":
            control = self.store.get_file_access_control(owner_id)
            document = control["document"]
            if document["enrollment_id"] != enrollment["document"]["enrollment_id"]:
                raise ProductStoreError("The control belongs to another enrolled generation.")
            if document["status"] == "recovery_required":
                from .file_access_recovery import validate_inventory
                from .orchestrator import Orchestrator

                validate_inventory(Orchestrator, document["source"]["recovery"])
            elif document["status"] != "reset":
                fresh = file_access_context.binding(
                    enrollment, revision=document["revision"], now_ms=self.clock()
                )
                if (
                    fresh != document["binding"]
                    or content_hash(fresh) != document["binding_digest"]
                ):
                    raise ProductStoreError("The retained resource or its preimage changed.")
        from .file_access_execution import recipe

        context = {
            "enrollment_digest": enrollment["document_digest"],
            "profile_digest": content_hash(runtime["profile"].to_dict()),
            "profile_id": runtime["profile"].id,
            "implementations": runtime["implementation_digests"],
            "control_digest": None if control is None else control["document_digest"],
            "recipe": recipe(operation, None if control is None else control["document"]),
        }
        return {
            **runtime,
            "control": control,
            "context_digest": content_hash(context),
            "review_context": context,
        }

    def review(self, request: Mapping[str, Any]) -> dict[str, Any]:
        exact(request, {"operation", "control_owner_id"}, "file-access control review")
        operation, owner_id = request["operation"], request["control_owner_id"]
        if operation not in OPERATIONS or ((owner_id is None) != (operation == "create")):
            raise ProductStoreError("Select one exact retained-file control operation.")
        current = self._context(operation, owner_id)
        control = current["control"]
        if control is None:
            if "create" not in self.status()["allowed_operations"]:
                raise ProductStoreError("The enrolled resource already has a creation obligation.")
        elif (
            control["pending_operation"]
            or not control["usages_settled"]
            or operation
            not in current.get(
                "allowed_operations", allowed_operations(control["document"]["status"])
            )
        ):
            raise ProductStoreError(
                "Settle all usages before reviewing this retained control operation."
            )
        effect = EFFECTS[operation]
        if (
            current["review_context"].get("schema_version")
            == "bluefire.windows-file-access-baseline-context.v2"
        ):
            effect = "Read the generated resource once as the non-owner and once as the owner, compare byte counts and content digests, and verify native and owned-job closure. Account and resource cleanup remains required."
        elif (
            current["review_context"].get("schema_version")
            == "bluefire.windows-file-access-correction-context.v1"
        ):
            effect = "Change only the enrolled generated file's protected DACL to metadata-only access for the non-owner. Freshly test non-owner denial and unchanged owner access, then verify native and owned-job closure. The original setup is not renewed. Recovery never repeats the change or retest. Account and resource cleanup remains required."
        if operation == "reset" and control["document"]["status"] == "recovery_required":
            effect = "Remove only the original receipt-owned seed, retained generated file, and observation artifacts still present in at most two original workspaces, after every original task and worker request is verified closed."
        body = {
            "schema_version": "bluefire.file-access-control-review.v1",
            "operation": operation,
            "control_owner_id": owner_id,
            "context_digest": current["context_digest"],
            "enrollment_digest": current["enrollment"]["document_digest"],
            "control_digest": None if control is None else control["document_digest"],
            "expires_at_ms": current["expires_at_ms"],
            "effect": effect,
        }
        return {**body, "review_digest": content_hash(body)}

    def submit(self, request: Mapping[str, Any]) -> dict[str, Any]:
        exact(
            request,
            {"submission_id", "review", "review_digest", "reviewed_by"},
            "file-access operation",
        )
        request = safe_document(request, context="file-access operation")
        text(request["reviewed_by"], "reviewing operator", 128)
        job_id, _ = self.store._job_submission_binding(
            request["submission_id"], content_hash(request)
        )
        previous = self.store.get_job_submission(
            KIND, submission_id=request["submission_id"], intent_digest=content_hash(request)
        )
        if previous is not None:
            if previous["progress"].get("submitted_request") != request:
                raise ProductStoreError("The saved operation has another exact reviewed request.")
            return self.operation(job_id)
        raw = request["review"]
        exact(raw, {"operation", "control_owner_id"}, "file-access review request")
        reviewed = self.review(raw)
        if request["review_digest"] != reviewed["review_digest"]:
            raise ProductStoreError("The reviewed file-access context changed; review it again.")
        current = self._context(raw["operation"], raw["control_owner_id"])
        if current["context_digest"] != reviewed["context_digest"]:
            raise ProductStoreError("The reviewed file-access context changed before reservation.")
        try:
            self.service.job_controller.submit(
                KIND,
                request,
                submission_id=request["submission_id"],
                intent_digest=content_hash(request),
                submission_factory=lambda: self.store.create_file_access_operation(
                    request,
                    review_document=reviewed,
                    review_context=current["review_context"],
                    enrollment_id=current["enrollment"]["document"]["enrollment_id"],
                    now_ms=self.clock(),
                ),
                callback=self._execute,
            )
        except BaseException:
            saved = self.store.get_job_submission(
                KIND, submission_id=request["submission_id"], intent_digest=content_hash(request)
            )
            saved_error = saved.get("error") if saved is not None else None
            if (
                saved is not None
                and saved["state"] == "failed"
                and isinstance(saved_error, dict)
                and saved_error.get("code") == "job_scheduling_failed"
            ):
                self.store.finish_file_access_operation(
                    job_id,
                    outcome={"state": "refused_no_effect", "evidence_digest": content_hash([])},
                )
            raise
        return self.operation(job_id)

    def _execute(self, ctx, _marker):
        from .file_access_execution import execute

        saved = self.store.file_access_operation_records(ctx.job_id)["document"]
        request = {**saved["submitted_request"], "review": saved["review"]}
        if (
            saved["review_context"].get("schema_version")
            == "bluefire.macos-file-access-control-context.v1"
        ):
            from . import macos_file_access_control as macos

            macos.execute(self, ctx, request)
        elif (
            saved["review_context"].get("schema_version")
            == "bluefire.windows-file-access-baseline-context.v2"
        ):
            self.windows.execute(ctx, request)
        elif (
            saved["review_context"].get("schema_version")
            == "bluefire.windows-file-access-correction-context.v1"
        ):
            self.windows_correction.execute(ctx, request)
        else:
            execute(self, ctx, request)
        return JobResult(progress={"phase": "completed"})

    def controls(self) -> dict[str, Any]:
        from . import macos_file_access_control as macos_control
        from . import product_store_macos_file_access as macos
        from .windows_file_access_context import is_control, projection

        rows = self.store.list_file_access_controls()
        for row in rows:
            if macos.is_control(row["document"]):
                view = macos_control.projection(
                    self.service,
                    self.store.get_file_access_control(row["document"]["control_owner_id"]),
                    self.clock(),
                )
                row["document"] = {**row["document"], "status": view["status"]}
            elif is_control(row["document"]):
                view = projection(self.service, row["document"], self.clock())
                row["document"] = {
                    **row["document"],
                    "status": view["status"],
                    "revision": view["revision"],
                }
        return {
            "schema_version": "bluefire.file-access-control-list.v1",
            "controls": [
                {
                    **{
                        key: row["document"][key]
                        for key in ("control_owner_id", "status", "revision")
                    },
                    **({"platform": "windows"} if is_control(row["document"]) else {}),
                    **({"platform": "macos"} if macos.is_control(row["document"]) else {}),
                }
                for row in rows
            ],
        }

    def control(self, owner_id: str, *, _saved_only: bool = False) -> dict[str, Any]:
        view = self.store.get_file_access_control(owner_id)
        document = view["document"]
        from . import macos_file_access_control as macos_control
        from . import product_store_macos_file_access as macos
        from .windows_file_access_context import is_control, projection

        if macos.is_control(document):
            return macos_control.projection(
                self.service, view, self.clock(), _saved_only=_saved_only
            )
        if is_control(document):
            return projection(self.service, document, self.clock())
        binding, baseline = document["binding"], document["baseline"]
        pending = view["pending_operation"] or not view["usages_settled"]
        resource = (
            None
            if binding is None or document["status"] == "reset"
            else {
                "resource_id": binding["resource_id"],
                "resource_generation": binding["resource_generation"],
                **{key: binding["resource"][key] for key in ("sha256", "size", "record_count")},
                "mode": binding["mode"],
            }
        )
        return {
            "schema_version": "bluefire.file-access-control.v1",
            "control_owner_id": owner_id,
            "control_digest": view["document_digest"],
            "revision": document["revision"],
            "status": "uncertain" if view["pending_operation"] else document["status"],
            "resource": resource,
            "baseline": (
                None
                if baseline is None
                else {
                    key: baseline[key]
                    for key in ("baseline_digest", "non_owner", "owner", "record_count", "sha256")
                }
            ),
            "usage_state": "pending" if pending else "settled",
            "allowed_operations": [] if pending else allowed_operations(document["status"]),
            "operations": [
                job
                for job in self.store.list_jobs()
                if job["kind"] == KIND and job["request"].get("control_owner_id") == owner_id
            ],
        }

    def operation(self, job_id: str) -> dict[str, Any]:
        job = self.store.get_job(job_id)
        if job["kind"] != KIND:
            raise ProductStoreError("Select a saved file-access operation.")
        owner_id = job["request"]["control_owner_id"]
        with self.store._connection() as connection:
            present = connection.execute(
                "SELECT 1 FROM file_access_revisions WHERE control_owner_id=?", (owner_id,)
            ).fetchone()
        records = self.store.file_access_operation_records(job_id)
        darwin_operation = (
            records["document"]["review_context"].get("schema_version")
            == "bluefire.macos-file-access-control-context.v1"
        )
        if darwin_operation:
            from . import product_store_macos_file_access as macos

            present = True
            if (
                job["state"] in ("failed", "cancelled", "interrupted")
                and records["outcome"] is None
            ):
                # Historical polling never re-enters the original channel.
                dispatched = macos.has_dispatch(self.store, job_id)
                if not dispatched:
                    for row in records["tasks"]:
                        claim = row["task"]
                        not_sent = {
                            "schema_version": "bluefire.task-not-sent.v1",
                            "task_id": claim["task_id"],
                            "request_hash": claim["request_hash"],
                        }
                        self.store.record_file_access_task_terminal(
                            claim["task_id"], request_hash=claim["request_hash"], result=not_sent
                        )
                        self.store.record_file_access_worker_closure(
                            claim["task_id"],
                            request_hash=claim["request_hash"],
                            proof={
                                "state": "not_sent",
                                "binding_digest": content_hash(
                                    claim["runner_profile"]["macos_file_access_binding"]
                                ),
                                "evidence_digest": content_hash(not_sent),
                            },
                        )
                self.store.finish_file_access_operation(
                    job_id,
                    outcome={
                        "state": "unknown" if dispatched else "refused_no_effect",
                        "evidence_digest": content_hash(records["tasks"]),
                    },
                )
                records = self.store.file_access_operation_records(job_id)
        if (
            records["document"]["review_context"].get("schema_version")
            == "bluefire.windows-file-access-baseline-context.v2"
        ):
            present = True
        if job["state"] in ("failed", "cancelled", "interrupted") and records["outcome"] is None:
            if (
                records["document"]["review_context"].get("schema_version")
                == "bluefire.windows-file-access-correction-context.v1"
            ):
                from .product_store_windows_correction import has_dispatch

                dispatched = has_dispatch(self.store, job_id)
                self.store.finish_file_access_operation(
                    job_id,
                    outcome={
                        "state": (
                            "unknown" if dispatched or records["tasks"] else "refused_no_effect"
                        ),
                        "evidence_digest": content_hash(
                            {"tasks": records["tasks"], "control_dispatch_retained": dispatched}
                        ),
                    },
                )
            elif not records["tasks"]:
                self.store.finish_file_access_operation(
                    job_id,
                    outcome={"state": "refused_no_effect", "evidence_digest": content_hash([])},
                )
            records = self.store.file_access_operation_records(job_id)
        outcome = records["outcome"]
        progress = {
            key: value for key, value in job["progress"].items() if key != "verified_observation"
        }
        if (
            job["state"] in ("completed", "failed", "cancelled", "interrupted")
            and outcome is not None
            and outcome["state"] == "complete"
            and outcome.get("verified_observation") is not None
        ):
            progress["verified_observation"] = outcome["verified_observation"]
        job = {**job, "progress": progress}
        return {
            "schema_version": "bluefire.file-access-operation.v1",
            "job": job,
            "control": self.control(owner_id) if present else None,
            "reconciliation": (
                None
                if outcome is None
                else {
                    "outcome_digest": records["outcome_digest"],
                    "state": outcome["state"],
                    "available": outcome["state"] == "unknown" and not darwin_operation,
                }
            ),
            "reconciliation_receipt": self.store.latest_file_access_reconciliation(job_id),
        }

    def composition_context(self, owner_id: str) -> dict[str, Any]:
        return file_access_context.composition(self.service, owner_id, self.clock())

    def reconcile(self, job_id: str, request: Mapping[str, Any]) -> dict[str, Any]:
        from .file_access_reconciliation import reconcile

        original = self.store.file_access_operation_records(job_id)["document"]
        if (
            original["review_context"].get("schema_version")
            == "bluefire.macos-file-access-control-context.v1"
        ):
            raise ProductStoreError(
                "Darwin custody loss remains read-only; recovery never replays effects."
            )
        return reconcile(self, job_id, request)

    def reconciliation(self, job_id: str, submission_id: str) -> dict[str, Any]:
        return {
            "schema_version": "bluefire.file-access-reconciliation.v1",
            "operation_job_id": job_id,
            "receipt": self.store.get_file_access_reconciliation(job_id, submission_id),
        }
