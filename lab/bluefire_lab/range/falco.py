"""Hosted-only Falco evidence boundaries.

Falco observes the hosted runner's kernel, not one container in the range.  Its
raw output can therefore contain details of unrelated runner processes and is
never a range artifact.  This module defines the canary-independent boundary:

* fail closed unless the caller is the fixed range workflow on GitHub's
  ``ubuntu-24.04`` hosted runner;
* keep the private root outside the run's public output directory;
* project only range-bound, allowlisted ECS fields; and
* accept completeness only from an explicit zero-loss and clean-drain receipt.

The image invocation and raw Falco parser belong here only after the exact
image has passed its hosted canary.  No predicted stock rule is a health gate:
a complete safe file may truthfully be empty.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath

from . import ecs

MODE_OFF = "off"
MODE_STOCK = "stock"
SAFE_FILE = "alerts.falco-stock.ecs.ndjson"
SENSOR_KIND = "falco-kernel"
SENSOR_ID = "falco-kernel-hosted-runner"
DETECTOR_ID = "falco-stock"
EXPECTED_WORKFLOW = PurePosixPath(".github/workflows/range-one.yml")
PRIVATE_PREFIX = "falco-private"
MAX_SAFE_BYTES = 8 * 1024 * 1024
MAX_SAFE_EVENTS = 100_000
KEY_SEARCH_RULE = "Search Private Keys or Passwords"

CASE_ROUTES = {"ssh-falco": "ssh", "shop-falco": "shop"}
EVENT_NAMES = {"pull_request", "push", "workflow_dispatch"}
LEVELS = {
    "Emergency",
    "Alert",
    "Critical",
    "Error",
    "Warning",
    "Notice",
    "Informational",
    "Debug",
}
ORIGINS = {"startup", "engine", "ordinary", "step", "cleanup", "unattributed"}
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
STEP_ID = re.compile(r"[a-z][a-z0-9]{0,15}\Z")
JOB_ID = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")
PROCESS_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}\Z")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z\Z")


class FalcoError(ValueError):
    """The hosted context or Falco evidence is unsafe or incomplete."""


@dataclass(frozen=True)
class HostedRunner:
    repository: str
    workflow: PurePosixPath
    ref: str
    event: str
    run_id: int
    run_attempt: int
    job: str
    head: str
    run_url: str
    image_os: str
    image_version: str
    runner_os: str
    runner_arch: str
    workspace: Path
    runner_temp: Path

    def public(self) -> dict:
        """The runner identity that is safe to retain; never a host or user name."""

        return {
            "repository": self.repository,
            "workflow": self.workflow.as_posix(),
            "event": self.event,
            "run_id": self.run_id,
            "run_attempt": self.run_attempt,
            "job": self.job,
            "head": self.head,
            "run_url": self.run_url,
            "image_os": self.image_os,
            "image_version": self.image_version,
            "runner_os": self.runner_os,
            "runner_arch": self.runner_arch,
        }


@dataclass(frozen=True)
class PrivatePaths:
    root: Path
    raw_alerts: Path
    operational_log: Path
    metrics: Path
    config: Path
    container_map: Path
    public_alerts: Path


@dataclass(frozen=True)
class BoundAlert:
    """One private alert after exact container, time and tag correlation."""

    ordinal: int
    timestamp: str
    rule: str
    level: str
    source: str
    host: str
    origin: str
    step_id: str | None = None
    job_id: str | None = None
    tied_by: str | None = None
    process_name: str | None = None
    args_contains_expected_key_name: bool | None = None


@dataclass(frozen=True)
class SafeFile:
    path: Path
    bytes: int
    sha256: str
    events: tuple[dict, ...]

    def public(self) -> dict:
        return {
            "file": self.path.name,
            "bytes": self.bytes,
            "sha256": self.sha256,
            "events": len(self.events),
        }


def _plain(value: object, what: str, *, limit: int = 300) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > limit
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise FalcoError(f"{what} must be bounded non-empty plain text")
    return value


def _positive(value: object, what: str) -> int:
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or value.startswith("0"):
        raise FalcoError(f"{what} must be a positive decimal integer")
    number = int(value)
    if number < 1:
        raise FalcoError(f"{what} must be a positive decimal integer")
    return number


def _directory(value: object, what: str) -> Path:
    text = _plain(value, what, limit=4096)
    path = Path(text)
    if not path.is_absolute():
        raise FalcoError(f"{what} must be an absolute directory")
    try:
        resolved = path.resolve(strict=True)
        status = path.lstat()
    except OSError as error:
        raise FalcoError(f"{what} is not an existing directory: {error}") from error
    if resolved != path.absolute() or stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise FalcoError(f"{what} must be a real directory without linked components")
    return resolved


def require_hosted(
    environ: Mapping[str, str],
    *,
    system: str | None = None,
    machine: str | None = None,
) -> HostedRunner:
    """Validate the fixed GitHub-hosted runner before any observer action."""

    expected = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_SERVER_URL": "https://github.com",
        "ImageOS": "ubuntu24",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
    }
    for name, value in expected.items():
        if environ.get(name) != value:
            raise FalcoError(f"{name} must be {value!r}; Falco runs only on GitHub ubuntu-24.04")
    actual_system = system if system is not None else platform.system()
    actual_machine = machine if machine is not None else platform.machine()
    if actual_system != "Linux":
        raise FalcoError("the Falco observer requires a Linux hosted runner")
    if actual_machine.lower() not in {"x86_64", "amd64"}:
        raise FalcoError("the Falco observer requires the hosted Linux x86_64 runner")

    required = (
        "GITHUB_REPOSITORY",
        "GITHUB_WORKFLOW_REF",
        "GITHUB_EVENT_NAME",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_JOB",
        "GITHUB_SHA",
        "GITHUB_WORKSPACE",
        "RUNNER_TEMP",
        "ImageVersion",
    )
    missing = [name for name in required if not environ.get(name)]
    if missing:
        raise FalcoError("the hosted context lacks " + ", ".join(missing))

    repository = _plain(environ["GITHUB_REPOSITORY"], "GITHUB_REPOSITORY")
    if not REPOSITORY.fullmatch(repository):
        raise FalcoError("GITHUB_REPOSITORY must be an owner and repository name")
    workflow_ref = environ["GITHUB_WORKFLOW_REF"]
    prefix = repository + "/"
    if not workflow_ref.startswith(prefix) or "@" not in workflow_ref[len(prefix) :]:
        raise FalcoError("GITHUB_WORKFLOW_REF does not name this repository's workflow and ref")
    workflow_text, ref = workflow_ref[len(prefix) :].rsplit("@", 1)
    try:
        workflow = PurePosixPath(workflow_text)
    except (TypeError, ValueError) as error:
        raise FalcoError("GITHUB_WORKFLOW_REF has no valid workflow path") from error
    if workflow != EXPECTED_WORKFLOW:
        raise FalcoError(f"Falco runs only from {EXPECTED_WORKFLOW.as_posix()}")
    _plain(ref, "GITHUB_WORKFLOW_REF's ref")
    event = _plain(environ["GITHUB_EVENT_NAME"], "GITHUB_EVENT_NAME")
    if event not in EVENT_NAMES:
        raise FalcoError("GITHUB_EVENT_NAME is not a range-one workflow trigger")
    head = environ["GITHUB_SHA"]
    if not SHA.fullmatch(head):
        raise FalcoError("GITHUB_SHA must be one lower-case 40-character commit id")
    run_id = _positive(environ["GITHUB_RUN_ID"], "GITHUB_RUN_ID")
    run_attempt = _positive(environ["GITHUB_RUN_ATTEMPT"], "GITHUB_RUN_ATTEMPT")
    workspace = _directory(environ["GITHUB_WORKSPACE"], "GITHUB_WORKSPACE")
    runner_temp = _directory(environ["RUNNER_TEMP"], "RUNNER_TEMP")
    job = _plain(environ["GITHUB_JOB"], "GITHUB_JOB")
    image_version = _plain(environ["ImageVersion"], "ImageVersion")
    return HostedRunner(
        repository=repository,
        workflow=workflow,
        ref=ref,
        event=event,
        run_id=run_id,
        run_attempt=run_attempt,
        job=job,
        head=head,
        run_url=f"https://github.com/{repository}/actions/runs/{run_id}",
        image_os=environ["ImageOS"],
        image_version=image_version,
        runner_os=environ["RUNNER_OS"],
        runner_arch=environ["RUNNER_ARCH"],
        workspace=workspace,
        runner_temp=runner_temp,
    )


def _future_path(path: Path, what: str) -> Path:
    if not path.is_absolute():
        raise FalcoError(f"{what} must be absolute")
    absolute = path.absolute()
    resolved = path.resolve(strict=False)
    if resolved != absolute:
        raise FalcoError(f"{what} must not contain linked components")
    return resolved


def _contains(parent: Path, child: Path) -> bool:
    return child == parent or parent in child.parents


def prepare_private(context: HostedRunner, out: Path, case: str) -> PrivatePaths:
    """Create the root-private evidence directory, strictly outside ``out``."""

    route = CASE_ROUTES.get(case)
    if route is None:
        raise FalcoError("the Falco case must be ssh-falco or shop-falco")
    del route  # The case/route pairing is enforced again on every safe event.
    out = _future_path(Path(out), "the public run output")
    root = context.runner_temp / f"{PRIVATE_PREFIX}-{context.run_id}-{context.run_attempt}-{case}"
    root = _future_path(root, "the private Falco root")
    if _contains(out, root) or _contains(root, out):
        raise FalcoError("the private Falco root and public run output must be separate trees")
    try:
        os.mkdir(root, mode=0o700)
        os.chmod(root, 0o700)
        status = root.lstat()
    except OSError as error:
        raise FalcoError(f"the private Falco root cannot be created safely: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise FalcoError("the private Falco root is not a real directory")
    if stat.S_IMODE(status.st_mode) != 0o700:
        raise FalcoError("the private Falco root is not mode 0700")
    return PrivatePaths(
        root=root,
        raw_alerts=root / "alerts.ndjson",
        operational_log=root / "operational.log",
        metrics=root / "metrics.ndjson",
        config=root / "falco.yaml",
        container_map=root / "container-map.json",
        public_alerts=out / SAFE_FILE,
    )


def _timestamp(value: object) -> str:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise FalcoError("a safe Falco event needs a UTC RFC3339 timestamp")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise FalcoError("a safe Falco event timestamp is not a real date and time") from error
    return value


def _version(value: object, what: str) -> str:
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise FalcoError(f"{what} must be a semantic version")
    return value


def _case_route(case: object, route: object) -> tuple[str, str]:
    if not isinstance(case, str) or not isinstance(route, str) or CASE_ROUTES.get(case) != route:
        raise FalcoError("a safe Falco event has no exact case and route pairing")
    return case, route


def _attribution(
    origin: object,
    step_id: object = None,
    job_id: object = None,
    tied_by: object = None,
) -> None:
    if not isinstance(origin, str) or origin not in ORIGINS:
        raise FalcoError("a safe Falco event has no valid origin")
    if origin == "step":
        if not isinstance(step_id, str) or not STEP_ID.fullmatch(step_id):
            raise FalcoError("a step Falco event has no valid step_id")
        if tied_by != "content":
            raise FalcoError("a step Falco event must be tied_by exact tag content")
        if job_id is not None:
            raise FalcoError("a step Falco event cannot also name an ordinary job")
        return
    if origin == "ordinary":
        if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
            raise FalcoError("an ordinary Falco event has no valid job_id")
        if step_id is not None or tied_by is not None:
            raise FalcoError("an ordinary Falco event cannot also name or tie to a path step")
        return
    if step_id is not None or job_id is not None or tied_by is not None:
        raise FalcoError("an unbound Falco event cannot carry a step, job or tie")


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def project_safe(
    alert: BoundAlert,
    *,
    case: str,
    route: str,
    falco_version: str,
    rules_version: str,
    logical_hosts: Collection[str],
    stock_rules: Collection[str],
) -> dict:
    """Project one fully bound private alert into the public safe schema."""

    _case_route(case, route)
    falco_version = _version(falco_version, "Falco version")
    rules_version = _version(rules_version, "Falco rules version")
    if isinstance(alert.ordinal, bool) or not isinstance(alert.ordinal, int) or alert.ordinal < 1:
        raise FalcoError("a private Falco alert needs a positive ordinal")
    timestamp = _timestamp(alert.timestamp)
    if alert.source != "syscall":
        raise FalcoError("only Falco syscall alerts can enter the safe stream")
    if alert.host not in set(logical_hosts):
        raise FalcoError("a Falco alert is not bound to one exact logical range host")
    if alert.rule not in set(stock_rules):
        raise FalcoError("a Falco alert rule is not in the verified stock inventory")
    _plain(alert.rule, "Falco stock rule", limit=300)
    if alert.level not in LEVELS:
        raise FalcoError("a Falco alert has no canonical native priority")
    _attribution(alert.origin, alert.step_id, alert.job_id, alert.tied_by)
    if alert.process_name is not None and (
        not isinstance(alert.process_name, str) or not PROCESS_NAME.fullmatch(alert.process_name)
    ):
        raise FalcoError("the optional process_name must be a safe basename")
    if alert.args_contains_expected_key_name is not None and alert.rule != KEY_SEARCH_RULE:
        raise FalcoError("the expected-key-name boolean belongs only to the stock key-search rule")
    if alert.args_contains_expected_key_name is not None and not isinstance(
        alert.args_contains_expected_key_name, bool
    ):
        raise FalcoError("the expected-key-name proof must be a private boolean")

    labels = {
        "sensor": SENSOR_ID,
        "detector": DETECTOR_ID,
        "case": case,
        "route": route,
        "origin": alert.origin,
        "source": alert.source,
        "level": alert.level,
    }
    if alert.step_id is not None:
        labels["step_id"] = alert.step_id
    if alert.job_id is not None:
        labels["job_id"] = alert.job_id
    if alert.tied_by is not None:
        labels["tied_by"] = alert.tied_by
    if alert.process_name is not None:
        labels["process_name"] = alert.process_name
    if alert.args_contains_expected_key_name is not None:
        labels["args_contains_expected_key_name"] = (
            "true" if alert.args_contains_expected_key_name else "false"
        )

    document = {
        "@timestamp": timestamp,
        "ecs": {"version": ecs.VERSION},
        "event": {
            "kind": "alert",
            "action": "falco-rule-match",
            "category": ["process"],
            "type": ["start"],
            "dataset": "falco.alerts",
            "module": "falco",
            "provider": "Falco",
        },
        "host": {"name": alert.host},
        "observer": {
            "name": SENSOR_ID,
            "type": SENSOR_KIND,
            "product": "Falco",
            "version": falco_version,
        },
        # Upstream Falco stable rules are identified by their names; there is
        # no separate stock numeric/UUID identifier to invent here.
        "rule": {
            "id": alert.rule,
            "name": alert.rule,
            "ruleset": DETECTOR_ID,
            "version": rules_version,
        },
        "labels": labels,
    }
    identity = hashlib.sha256(
        b"bluefire-falco-safe-event-v1\0" + str(alert.ordinal).encode("ascii") + b"\0" + _canonical(document)
    ).hexdigest()
    document["event"]["id"] = identity
    return parse_safe(
        document,
        case=case,
        route=route,
        falco_version=falco_version,
        rules_version=rules_version,
        logical_hosts=logical_hosts,
        stock_rules=stock_rules,
    )


def _exact_keys(value: object, expected: set[str], what: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise FalcoError(f"{what} must have exactly {', '.join(sorted(expected))}")
    return value


def parse_safe(
    document: object,
    *,
    case: str,
    route: str,
    falco_version: str,
    rules_version: str,
    logical_hosts: Collection[str],
    stock_rules: Collection[str],
) -> dict:
    """Validate one safe line without consulting any private Falco field."""

    _case_route(case, route)
    falco_version = _version(falco_version, "Falco version")
    rules_version = _version(rules_version, "Falco rules version")
    root = _exact_keys(
        document,
        {"@timestamp", "ecs", "event", "host", "observer", "rule", "labels"},
        "a safe Falco event",
    )
    _timestamp(root["@timestamp"])
    ecs_record = _exact_keys(root["ecs"], {"version"}, "safe Falco ecs")
    if ecs_record["version"] != ecs.VERSION:
        raise FalcoError("a safe Falco event has the wrong ECS version")
    event = _exact_keys(
        root["event"],
        {"id", "kind", "action", "category", "type", "dataset", "module", "provider"},
        "safe Falco event metadata",
    )
    expected_event = {
        "kind": "alert",
        "action": "falco-rule-match",
        "category": ["process"],
        "type": ["start"],
        "dataset": "falco.alerts",
        "module": "falco",
        "provider": "Falco",
    }
    if any(event.get(name) != value for name, value in expected_event.items()):
        raise FalcoError("a safe Falco event has altered event metadata")
    if not isinstance(event["id"], str) or not DIGEST.fullmatch(event["id"]):
        raise FalcoError("a safe Falco event has no unique digest id")
    host = _exact_keys(root["host"], {"name"}, "safe Falco host")
    if host["name"] not in set(logical_hosts):
        raise FalcoError("a safe Falco event names a host outside the range")
    observer = _exact_keys(root["observer"], {"name", "type", "product", "version"}, "safe Falco observer")
    if observer != {
        "name": SENSOR_ID,
        "type": SENSOR_KIND,
        "product": "Falco",
        "version": falco_version,
    }:
        raise FalcoError("a safe Falco event has altered observer identity")
    rule = _exact_keys(root["rule"], {"id", "name", "ruleset", "version"}, "safe Falco rule")
    if (
        rule["id"] != rule["name"]
        or rule["name"] not in set(stock_rules)
        or rule["ruleset"] != DETECTOR_ID
        or rule["version"] != rules_version
    ):
        raise FalcoError("a safe Falco event has no verified stock rule identity")

    labels = root["labels"]
    required_labels = {"sensor", "detector", "case", "route", "origin", "source", "level"}
    optional_labels = {
        "step_id",
        "job_id",
        "tied_by",
        "process_name",
        "args_contains_expected_key_name",
    }
    if (
        not isinstance(labels, dict)
        or not required_labels <= set(labels)
        or set(labels) - (required_labels | optional_labels)
    ):
        raise FalcoError("a safe Falco event has altered labels")
    if not all(isinstance(value, str) for value in labels.values()):
        raise FalcoError("safe Falco labels must all be strings")
    if labels["sensor"] != SENSOR_ID or labels["detector"] != DETECTOR_ID:
        raise FalcoError("a safe Falco event has altered sensor or detector identity")
    _case_route(labels["case"], labels["route"])
    if labels["case"] != case or labels["route"] != route:
        raise FalcoError("a safe Falco event belongs to another case or route")
    if labels["source"] != "syscall":
        raise FalcoError("a safe Falco event is not a syscall alert")
    if labels["level"] not in LEVELS:
        raise FalcoError("a safe Falco event has no canonical native priority")
    _attribution(labels["origin"], labels.get("step_id"), labels.get("job_id"), labels.get("tied_by"))
    process_name = labels.get("process_name")
    if process_name is not None and not PROCESS_NAME.fullmatch(process_name):
        raise FalcoError("a safe Falco event has an unsafe process basename")
    expected_key = labels.get("args_contains_expected_key_name")
    if expected_key is not None and (
        rule["name"] != KEY_SEARCH_RULE or expected_key not in {"true", "false"}
    ):
        raise FalcoError("a safe Falco event has an invalid expected-key-name proof")
    try:
        return ecs.checked(root)
    except ecs.ConversionError as error:
        raise FalcoError(f"a safe Falco event is not valid ECS: {error}") from error


def _read_regular(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise FalcoError(f"{path.name} cannot be opened safely: {error}") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise FalcoError(f"{path.name} is not a single-link regular file")
        if before.st_size > limit:
            raise FalcoError(f"{path.name} is larger than {limit} bytes")
        chunks = []
        remaining = limit + 1
        while remaining:
            block = os.read(descriptor, min(64 * 1024, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        data = b"".join(chunks)
        after = os.fstat(descriptor)

        def signature(value: os.stat_result) -> tuple[int, int, int, int]:
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)

        if signature(after) != signature(before) or len(data) != before.st_size:
            raise FalcoError(f"{path.name} changed while it was read")
        if len(data) > limit:
            raise FalcoError(f"{path.name} is larger than {limit} bytes")
        return data
    finally:
        os.close(descriptor)


def read_safe(
    path: Path,
    *,
    case: str,
    route: str,
    falco_version: str,
    rules_version: str,
    logical_hosts: Collection[str],
    stock_rules: Collection[str],
) -> SafeFile:
    """Read a bounded canonical safe stream; an empty complete stream is valid."""

    path = Path(path)
    if path.name != SAFE_FILE:
        raise FalcoError(f"the safe Falco stream must be named {SAFE_FILE}")
    data = _read_regular(path, MAX_SAFE_BYTES)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise FalcoError("the safe Falco stream is not UTF-8") from error
    if data and not data.endswith(b"\n"):
        raise FalcoError("the safe Falco stream has no final newline")
    lines = text.splitlines()
    if len(lines) > MAX_SAFE_EVENTS:
        raise FalcoError("the safe Falco stream has too many events")
    events = []
    identities = set()
    for number, line in enumerate(lines, 1):
        if not line:
            raise FalcoError(f"safe Falco line {number} is empty")
        try:
            document = json.loads(line)
        except json.JSONDecodeError as error:
            raise FalcoError(f"safe Falco line {number} is not JSON: {error}") from error
        parsed = parse_safe(
            document,
            case=case,
            route=route,
            falco_version=falco_version,
            rules_version=rules_version,
            logical_hosts=logical_hosts,
            stock_rules=stock_rules,
        )
        if _canonical(parsed).decode("utf-8") != line:
            raise FalcoError(f"safe Falco line {number} is not canonical JSON")
        identity = parsed["event"]["id"]
        if identity in identities:
            raise FalcoError("the safe Falco stream repeats an event id")
        identities.add(identity)
        events.append(parsed)
    return SafeFile(path, len(data), hashlib.sha256(data).hexdigest(), tuple(events))


def write_safe(
    path: Path,
    events: Sequence[dict],
    *,
    case: str,
    route: str,
    falco_version: str,
    rules_version: str,
    logical_hosts: Collection[str],
    stock_rules: Collection[str],
) -> SafeFile:
    """Atomically write a new canonical safe stream, never replacing one."""

    path = Path(path)
    if path.name != SAFE_FILE:
        raise FalcoError(f"the safe Falco stream must be named {SAFE_FILE}")
    try:
        parent = path.parent.resolve(strict=True)
        status = path.parent.lstat()
    except OSError as error:
        raise FalcoError(f"the safe Falco stream's parent is unavailable: {error}") from error
    if parent != path.parent.absolute() or stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise FalcoError("the safe Falco stream's parent must be a real directory")
    if path.exists() or path.is_symlink():
        raise FalcoError("the safe Falco stream already exists")
    validated = [
        parse_safe(
            document,
            case=case,
            route=route,
            falco_version=falco_version,
            rules_version=rules_version,
            logical_hosts=logical_hosts,
            stock_rules=stock_rules,
        )
        for document in events
    ]
    identities = [document["event"]["id"] for document in validated]
    if len(identities) != len(set(identities)):
        raise FalcoError("the safe Falco stream repeats an event id")
    data = b"".join(_canonical(document) + b"\n" for document in validated)
    if len(data) > MAX_SAFE_BYTES or len(validated) > MAX_SAFE_EVENTS:
        raise FalcoError("the safe Falco stream is outside its public bounds")
    partial = path.with_name(path.name + ".partial")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    descriptor = None
    try:
        descriptor = os.open(partial, flags, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.link(partial, path, follow_symlinks=False)
        partial.unlink()
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        raise FalcoError(f"the safe Falco stream could not be written atomically: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        partial.unlink(missing_ok=True)
    return read_safe(
        path,
        case=case,
        route=route,
        falco_version=falco_version,
        rules_version=rules_version,
        logical_hosts=logical_hosts,
        stock_rules=stock_rules,
    )


def _integer(value: object, what: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise FalcoError(f"{what} must be an integer at least {minimum}")
    return value


def _truth(value: object, what: str) -> bool:
    if value is not True:
        raise FalcoError(f"{what} was not proved")
    return True


def zero_loss(record: object, expected_hosts: Collection[str]) -> dict:
    """Validate the normalized health receipt produced from private evidence.

    Runtime-specific metric names are mapped into this fixed contract only by
    the private parser.  Unknown counters cannot be represented as zero.
    """

    root = _exact_keys(
        record,
        {"driver", "startup", "runtime", "metrics", "coverage", "termination"},
        "Falco health",
    )
    if root["driver"] != "modern_ebpf":
        raise FalcoError("Falco did not use the modern_ebpf driver")
    startup = _exact_keys(
        root["startup"],
        {"driver_loaded", "rules_loaded", "metrics_ready", "active_rule_files"},
        "Falco startup health",
    )
    _truth(startup["driver_loaded"], "the Falco driver load")
    _truth(startup["rules_loaded"], "the Falco stock rule load")
    _truth(startup["metrics_ready"], "Falco metrics readiness")
    if _integer(startup["active_rule_files"], "Falco active_rule_files", minimum=1) != 1:
        raise FalcoError("Falco must have exactly one active stock rule file")
    runtime = _exact_keys(root["runtime"], {"alive_before_stop", "restarts"}, "Falco runtime health")
    _truth(runtime["alive_before_stop"], "Falco alive-before-stop health")
    if _integer(runtime["restarts"], "Falco restarts") != 0:
        raise FalcoError("Falco restarted during the range")
    metrics = _exact_keys(
        root["metrics"],
        {
            "samples",
            "events_start",
            "events_end",
            "kernel_drops",
            "buffer_drops",
            "output_drops",
            "parse_errors",
            "write_errors",
        },
        "Falco loss metrics",
    )
    if _integer(metrics["samples"], "Falco metric samples", minimum=2) < 2:
        raise FalcoError("Falco has fewer than two metric samples")
    start = _integer(metrics["events_start"], "Falco events_start")
    end = _integer(metrics["events_end"], "Falco events_end")
    if end <= start:
        raise FalcoError("Falco's captured-event counter did not increase during the run")
    for name in ("kernel_drops", "buffer_drops", "output_drops", "parse_errors", "write_errors"):
        if _integer(metrics[name], f"Falco {name}") != 0:
            raise FalcoError(f"Falco {name} is not zero")
    coverage = _exact_keys(
        root["coverage"],
        {"expected_hosts", "mapped_hosts", "ambiguous_container_ids"},
        "Falco container coverage",
    )
    expected = sorted(set(expected_hosts))
    if not expected or len(expected) != len(list(expected_hosts)):
        raise FalcoError("Falco expected hosts must be a non-empty distinct collection")
    if coverage["expected_hosts"] != expected or coverage["mapped_hosts"] != expected:
        raise FalcoError("Falco did not map every expected range host one-to-one")
    if _integer(coverage["ambiguous_container_ids"], "Falco ambiguous_container_ids") != 0:
        raise FalcoError("Falco has ambiguous container identity")
    termination = _exact_keys(
        root["termination"],
        {"signal", "exit_code", "drained", "observer_removed", "residual_state"},
        "Falco termination health",
    )
    if termination["signal"] != "SIGTERM":
        raise FalcoError("Falco was not stopped with SIGTERM")
    if _integer(termination["exit_code"], "Falco exit_code") != 0:
        raise FalcoError("Falco did not exit cleanly")
    _truth(termination["drained"], "Falco output drain")
    _truth(termination["observer_removed"], "Falco observer removal")
    if _integer(termination["residual_state"], "Falco residual_state") != 0:
        raise FalcoError("Falco left observer process or BPF state behind")
    # A JSON round-trip both detaches the caller's object and proves that the
    # normalized public receipt contains JSON values only.
    normalized = json.loads(json.dumps(root, sort_keys=True, separators=(",", ":")))
    normalized["complete"] = True
    return normalized
