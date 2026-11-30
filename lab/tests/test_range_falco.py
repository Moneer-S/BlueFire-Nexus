"""Pure hosted-boundary and safe-evidence tests for the stock Falco observer."""

from __future__ import annotations

import copy
import json
import os
import stat
from pathlib import Path

import pytest

from bluefire_lab.range import ecs, falco

HOSTS = ("attacker", "build", "client", "db", "inet", "manager", "web")
RULES = {falco.KEY_SEARCH_RULE, "Terminal shell in container"}
FALCO_VERSION = "0.45.2"
RULES_VERSION = "5.2.0"


def hosted_environment(tmp_path: Path) -> dict[str, str]:
    workspace = tmp_path / "workspace"
    runner_temp = tmp_path / "runner-temp"
    workspace.mkdir()
    runner_temp.mkdir()
    return {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "example/bluefire",
        "GITHUB_WORKFLOW_REF": "example/bluefire/.github/workflows/range-one.yml@refs/pull/7/merge",
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_JOB": "range",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_WORKSPACE": str(workspace),
        "RUNNER_TEMP": str(runner_temp),
        "ImageOS": "ubuntu24",
        "ImageVersion": "20261126.1.0",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
    }


def context(tmp_path: Path) -> falco.HostedRunner:
    return falco.require_hosted(hosted_environment(tmp_path), system="Linux", machine="x86_64")


def alert(**changes) -> falco.BoundAlert:
    values = {
        "ordinal": 1,
        "timestamp": "2026-11-30T12:34:56.123456789Z",
        "rule": falco.KEY_SEARCH_RULE,
        "level": "Warning",
        "source": "syscall",
        "host": "web",
        "origin": "step",
        "step_id": "s07",
        "tied_by": "content",
        "process_name": "find",
        "args_contains_expected_key_name": True,
    }
    values.update(changes)
    return falco.BoundAlert(**values)


def projected(**changes) -> dict:
    return falco.project_safe(
        alert(**changes),
        case="ssh-falco",
        route="ssh",
        falco_version=FALCO_VERSION,
        rules_version=RULES_VERSION,
        logical_hosts=HOSTS,
        stock_rules=RULES,
    )


def safe_options(**changes) -> dict:
    options = {
        "case": "ssh-falco",
        "route": "ssh",
        "falco_version": FALCO_VERSION,
        "rules_version": RULES_VERSION,
        "logical_hosts": HOSTS,
        "stock_rules": RULES,
    }
    options.update(changes)
    return options


def healthy() -> dict:
    return {
        "driver": "modern_ebpf",
        "startup": {
            "driver_loaded": True,
            "rules_loaded": True,
            "metrics_ready": True,
            "active_rule_files": 1,
        },
        "runtime": {"alive_before_stop": True, "restarts": 0},
        "metrics": {
            "samples": 3,
            "events_start": 10,
            "events_end": 500,
            "kernel_drops": 0,
            "buffer_drops": 0,
            "output_drops": 0,
            "parse_errors": 0,
            "write_errors": 0,
        },
        "coverage": {
            "expected_hosts": sorted(HOSTS),
            "mapped_hosts": sorted(HOSTS),
            "ambiguous_container_ids": 0,
        },
        "termination": {
            "signal": "SIGTERM",
            "exit_code": 0,
            "drained": True,
            "observer_removed": True,
            "residual_state": 0,
        },
    }


def test_hosted_guard_accepts_only_the_fixed_runner_and_returns_no_machine_paths(tmp_path: Path) -> None:
    found = context(tmp_path)

    assert found.workflow == Path(".github/workflows/range-one.yml")
    assert found.run_url == "https://github.com/example/bluefire/actions/runs/12345"
    assert found.public() == {
        "repository": "example/bluefire",
        "workflow": ".github/workflows/range-one.yml",
        "event": "pull_request",
        "run_id": 12345,
        "run_attempt": 2,
        "job": "range",
        "head": "a" * 40,
        "run_url": "https://github.com/example/bluefire/actions/runs/12345",
        "image_os": "ubuntu24",
        "image_version": "20261126.1.0",
        "runner_os": "Linux",
        "runner_arch": "X64",
    }


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CI", "false"),
        ("GITHUB_ACTIONS", "false"),
        ("RUNNER_ENVIRONMENT", "self-hosted"),
        ("GITHUB_SERVER_URL", "https://example.invalid"),
        ("ImageOS", "ubuntu22"),
        ("RUNNER_OS", "Windows"),
        ("RUNNER_ARCH", "ARM64"),
        ("GITHUB_EVENT_NAME", "schedule"),
        ("GITHUB_WORKFLOW_REF", "example/bluefire/.github/workflows/other.yml@main"),
    ],
)
def test_hosted_guard_refuses_a_changed_policy_field(tmp_path: Path, name: str, value: str) -> None:
    environment = hosted_environment(tmp_path)
    environment[name] = value

    with pytest.raises(falco.FalcoError):
        falco.require_hosted(environment, system="Linux", machine="x86_64")


@pytest.mark.parametrize(("system", "machine"), [("Windows", "AMD64"), ("Linux", "aarch64")])
def test_hosted_guard_refuses_the_wrong_actual_kernel_or_architecture(
    tmp_path: Path, system: str, machine: str
) -> None:
    with pytest.raises(falco.FalcoError):
        falco.require_hosted(hosted_environment(tmp_path), system=system, machine=machine)


def test_hosted_guard_refuses_a_linked_runner_temp(tmp_path: Path) -> None:
    environment = hosted_environment(tmp_path)
    real = tmp_path / "real-temp"
    real.mkdir()
    linked = tmp_path / "linked-temp"
    linked.symlink_to(real, target_is_directory=True)
    environment["RUNNER_TEMP"] = str(linked)

    with pytest.raises(falco.FalcoError, match="linked components"):
        falco.require_hosted(environment, system="Linux", machine="x86_64")


def test_private_root_is_new_mode_0700_and_separate_from_public_output(tmp_path: Path) -> None:
    hosted = context(tmp_path)
    out = hosted.runner_temp / "public-run"

    paths = falco.prepare_private(hosted, out, "ssh-falco")

    assert paths.root.parent == hosted.runner_temp
    assert paths.public_alerts == out / falco.SAFE_FILE
    assert paths.raw_alerts.parent == paths.root
    assert stat.S_IMODE(paths.root.stat().st_mode) == 0o700
    assert paths.root not in out.parents and out not in paths.root.parents
    with pytest.raises(falco.FalcoError, match="cannot be created safely"):
        falco.prepare_private(hosted, out, "ssh-falco")


def test_private_root_refuses_a_public_output_that_contains_it(tmp_path: Path) -> None:
    hosted = context(tmp_path)

    with pytest.raises(falco.FalcoError, match="separate trees"):
        falco.prepare_private(hosted, hosted.runner_temp, "shop-falco")


def test_safe_step_projection_is_ecs_compatible_and_contains_only_allowlisted_data() -> None:
    document = projected()

    assert ecs.checked(document) is document
    assert document["event"] == {
        "kind": "alert",
        "action": "falco-rule-match",
        "category": ["process"],
        "type": ["start"],
        "dataset": "falco.alerts",
        "module": "falco",
        "provider": "Falco",
        "id": document["event"]["id"],
    }
    assert document["host"] == {"name": "web"}
    assert document["observer"] == {
        "name": falco.SENSOR_ID,
        "type": falco.SENSOR_KIND,
        "product": "Falco",
        "version": FALCO_VERSION,
    }
    assert document["rule"] == {
        "id": falco.KEY_SEARCH_RULE,
        "name": falco.KEY_SEARCH_RULE,
        "ruleset": falco.DETECTOR_ID,
        "version": RULES_VERSION,
    }
    assert document["labels"] == {
        "sensor": falco.SENSOR_ID,
        "detector": falco.DETECTOR_ID,
        "case": "ssh-falco",
        "route": "ssh",
        "origin": "step",
        "source": "syscall",
        "level": "Warning",
        "step_id": "s07",
        "tied_by": "content",
        "process_name": "find",
        "args_contains_expected_key_name": "true",
    }
    assert all(isinstance(value, str) for value in document["labels"].values())
    encoded = json.dumps(document, sort_keys=True)
    for forbidden in ("container.id", "proc.args", "/usr/bin/find", "runner-temp"):
        assert forbidden not in encoded


def test_safe_event_identity_is_deterministic_but_distinguishes_raw_ordinals() -> None:
    first = projected()
    same = projected()
    next_alert = projected(ordinal=2)

    assert first["event"]["id"] == same["event"]["id"]
    assert first["event"]["id"] != next_alert["event"]["id"]


def test_safe_ordinary_projection_has_one_exact_job_and_no_step_tie() -> None:
    document = projected(
        rule="Terminal shell in container",
        origin="ordinary",
        step_id=None,
        job_id="mistyped-admin",
        tied_by=None,
        process_name="bash",
        args_contains_expected_key_name=None,
    )

    assert document["labels"]["origin"] == "ordinary"
    assert document["labels"]["job_id"] == "mistyped-admin"
    assert "step_id" not in document["labels"]
    assert "tied_by" not in document["labels"]


@pytest.mark.parametrize(
    "changes",
    [
        {"source": "plugin"},
        {"host": "runner"},
        {"rule": "not in the stock inventory"},
        {"level": "WARN"},
        {"process_name": "/usr/bin/find"},
        {"rule": "Terminal shell in container", "args_contains_expected_key_name": True},
        {"tied_by": None},
        {"origin": "ordinary", "step_id": None, "tied_by": None, "job_id": None},
        {"origin": "unattributed", "step_id": "s07", "tied_by": "content"},
    ],
)
def test_safe_projection_refuses_unbound_or_non_allowlisted_values(changes: dict) -> None:
    with pytest.raises(falco.FalcoError):
        projected(**changes)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda value: value.update({"container": {"id": "a" * 64}}),
        lambda value: value["event"].update({"sequence": 1}),
        lambda value: value["rule"].update({"category": "privilege_escalation"}),
        lambda value: value.update({"process": {"name": "find"}}),
        lambda value: value["labels"].update({"args_contains_expected_key_name": True}),
        lambda value: value["observer"].update({"name": "web"}),
    ],
)
def test_safe_parser_refuses_added_raw_or_schema_fields(tamper) -> None:
    document = projected()
    tamper(document)

    with pytest.raises(falco.FalcoError):
        falco.parse_safe(document, **safe_options())


def test_empty_safe_stream_is_a_valid_healthy_silent_result(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    path = out / falco.SAFE_FILE

    written = falco.write_safe(path, [], **safe_options())

    assert written.bytes == 0
    assert written.events == ()
    assert written.sha256 == hashlib_sha256(b"")
    assert falco.read_safe(path, **safe_options()).events == ()


def hashlib_sha256(payload: bytes) -> str:
    # Kept local so the assertion cannot accidentally use the producer's receipt.
    import hashlib

    return hashlib.sha256(payload).hexdigest()


def test_safe_stream_round_trips_canonical_events_and_refuses_replacement(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    path = out / falco.SAFE_FILE
    events = [projected(), projected(ordinal=2)]

    written = falco.write_safe(path, events, **safe_options())

    assert list(written.events) == events
    assert written.public() == {
        "file": falco.SAFE_FILE,
        "bytes": path.stat().st_size,
        "sha256": hashlib_sha256(path.read_bytes()),
        "events": 2,
    }
    with pytest.raises(falco.FalcoError, match="already exists"):
        falco.write_safe(path, events, **safe_options())


def test_safe_stream_refuses_noncanonical_json_and_duplicate_ids(tmp_path: Path) -> None:
    path = tmp_path / falco.SAFE_FILE
    document = projected()
    path.write_text(json.dumps(document) + "\n", encoding="utf-8")
    with pytest.raises(falco.FalcoError, match="canonical"):
        falco.read_safe(path, **safe_options())

    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    path.write_text(canonical + "\n" + canonical + "\n", encoding="utf-8")
    with pytest.raises(falco.FalcoError, match="repeats an event id"):
        falco.read_safe(path, **safe_options())


def test_safe_stream_refuses_a_symlink_or_second_hard_link(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"")
    linked = tmp_path / falco.SAFE_FILE
    linked.symlink_to(source)
    with pytest.raises(falco.FalcoError):
        falco.read_safe(linked, **safe_options())

    linked.unlink()
    os.link(source, linked)
    with pytest.raises(falco.FalcoError, match="single-link"):
        falco.read_safe(linked, **safe_options())


def test_zero_loss_receipt_proves_capture_coverage_and_clean_drain_without_requiring_an_alert() -> None:
    receipt = healthy()

    validated = falco.zero_loss(receipt, HOSTS)

    assert validated["complete"] is True
    assert validated["metrics"]["events_end"] > validated["metrics"]["events_start"]
    assert "expected_rule" not in json.dumps(validated)


@pytest.mark.parametrize(
    "counter",
    ["kernel_drops", "buffer_drops", "output_drops", "parse_errors", "write_errors"],
)
def test_zero_loss_receipt_refuses_every_nonzero_loss_or_error_counter(counter: str) -> None:
    receipt = healthy()
    receipt["metrics"][counter] = 1

    with pytest.raises(falco.FalcoError, match=counter):
        falco.zero_loss(receipt, HOSTS)


@pytest.mark.parametrize(
    ("place", "name", "value"),
    [
        ("startup", "driver_loaded", False),
        ("startup", "active_rule_files", 2),
        ("runtime", "alive_before_stop", False),
        ("runtime", "restarts", 1),
        ("metrics", "samples", 1),
        ("metrics", "events_end", 10),
        ("coverage", "ambiguous_container_ids", 1),
        ("termination", "exit_code", 1),
        ("termination", "drained", False),
        ("termination", "observer_removed", False),
        ("termination", "residual_state", 1),
    ],
)
def test_zero_loss_receipt_refuses_incomplete_lifecycle_evidence(
    place: str, name: str, value: object
) -> None:
    receipt = healthy()
    receipt[place][name] = value

    with pytest.raises(falco.FalcoError):
        falco.zero_loss(receipt, HOSTS)


def test_zero_loss_receipt_refuses_missing_or_extra_host_mapping() -> None:
    missing = healthy()
    missing["coverage"]["mapped_hosts"].remove("web")
    with pytest.raises(falco.FalcoError, match="every expected"):
        falco.zero_loss(missing, HOSTS)

    extra = healthy()
    extra["coverage"]["mapped_hosts"].append("runner")
    with pytest.raises(falco.FalcoError, match="every expected"):
        falco.zero_loss(extra, HOSTS)


def test_zero_loss_receipt_refuses_unknown_fields_instead_of_assuming_zero() -> None:
    receipt = copy.deepcopy(healthy())
    receipt["metrics"]["unknown_loss"] = 0

    with pytest.raises(falco.FalcoError, match="exactly"):
        falco.zero_loss(receipt, HOSTS)
