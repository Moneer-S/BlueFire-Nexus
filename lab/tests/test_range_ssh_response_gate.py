"""The hosted response gate reconciles every enrolled agent's retained evidence."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from bluefire_lab.range import active_response
from bluefire_lab.range import spec as range_spec

SCRIPT = Path(__file__).with_name("range_ssh_response.py")
MODULE_SPEC = importlib.util.spec_from_file_location("range_ssh_response_gate", SCRIPT)
assert MODULE_SPEC is not None and MODULE_SPEC.loader is not None
gate = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(gate)

AGENTS = ["web", "db", "build"]
RESPONSE = range_spec.SshResponse("ssh-account", 40112, "webadmin")
SPEC_TEXT = """\
hosts:
  web: {}
  db: {}
  build: {}
  client: {}
  attacker: {}
activity:
  jobs:
    - {name: mistyped-admin, host: client, do: ssh, target: siteadmin@web}
    - {name: staff1-login, host: client, do: ssh, target: staff1@web}
    - {name: browse, host: client, do: http, target: web}
"""


def manifest_context() -> dict:
    return {
        "spec": {
            "text": SPEC_TEXT,
            "sha256": hashlib.sha256(SPEC_TEXT.encode()).hexdigest(),
        },
        "containers": {
            "web": {"addresses": {"edge": "10.20.0.20"}},
            "db": {"addresses": {"core": "10.30.0.30"}},
            "build": {"addresses": {"core": "10.30.0.40"}},
            "client": {"addresses": {"edge": "10.20.0.2"}},
            "attacker": {"addresses": {"edge": "10.30.0.4"}},
        },
    }


def add_message(host: str, program: str, identifier: str, account: str, source: str) -> str:
    return json.dumps(
        {
            "version": 1,
            "origin": {"name": "manager", "module": "wazuh-execd"},
            "command": "add",
            "parameters": {
                "program": f"active-response/bin/{program}",
                "alert": {
                    "id": identifier,
                    "agent": {"name": host},
                    "rule": {"id": "40112", "level": 12},
                    "data": {"srcip": source, "dstuser": account},
                },
            },
        },
        separators=(",", ":"),
    )


def result_message(identifier: str, account: str) -> str:
    return json.dumps(
        {
            "version": 1,
            "origin": {"name": "end-account-sessions", "module": "active-response"},
            "command": "result",
            "parameters": {
                "program": "active-response/bin/end-account-sessions",
                "bluefire_result": {
                    "account": account,
                    "alert_id": identifier,
                    "return_code": 1,
                    "status": "no-processes",
                },
            },
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def response_lines(host: str, identifier: str, account: str, source: str) -> list[str]:
    return [
        f"2026/11/29 20:00:01 active-response/bin/disable-account: "
        f"{add_message(host, 'disable-account', identifier, account, source)}",
        f"2026/11/29 20:00:02 active-response/bin/end-account-sessions: "
        f"{add_message(host, 'end-account-sessions', identifier, account, source)}",
        f"2026/11/29 20:00:03 active-response/bin/end-account-sessions: "
        f"{result_message(identifier, account)}",
    ]


def write_log(run: Path, host: str, path: str, lines: list[str]) -> int:
    file = run / "raw" / "hosts" / host / path.lstrip("/")
    file.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) + ("\n" if lines else "")
    file.write_text(content, encoding="utf-8")
    return len(content.encode())


def evidence_fixture(run: Path) -> tuple[dict, dict, dict, dict, dict]:
    action_lines = {
        "web": response_lines("web", "1700000000.1", "siteadmin", "10.20.0.2"),
        "db": [],
        "build": response_lines("build", "1700000001.1", "ci", "10.30.0.4"),
    }
    auth_lines = {host: [] for host in AGENTS}
    action_bytes = {
        host: write_log(run, host, gate.ACTION_PATH, lines) for host, lines in action_lines.items()
    }
    auth_bytes = {host: write_log(run, host, gate.AUTH_PATH, lines) for host, lines in auth_lines.items()}
    actions = [
        *active_response.inventory("\n".join(action_lines["web"]), "web", 40112),
        *active_response.inventory("\n".join(action_lines["build"]), "build", 40112),
    ]
    for action in actions:
        if action["host"] == "web":
            action.update({"source_host": "client", "ordinary_job": "mistyped-admin"})
        else:
            action["source_host"] = "attacker"
    statuses = [
        {
            "host": "web",
            "account": "siteadmin",
            "status": "L",
            "observed_at": "2026-11-29T20:00:04Z",
            "command": "passwd -S siteadmin",
        },
        {
            "host": "build",
            "account": "ci",
            "status": "L",
            "observed_at": "2026-11-29T20:00:04Z",
            "command": "passwd -S ci",
        },
    ]
    by_host = {host: [status for status in statuses if status["host"] == host] for host in AGENTS}
    ordinary_actions = [action for action in actions if action.get("ordinary_job") == "mistyped-admin"]
    observed = {
        "agents": {
            host: {
                "action_log": {
                    "host": host,
                    "path": gate.ACTION_PATH,
                    "bytes": action_bytes[host],
                    "lines": len(action_lines[host]),
                },
                "auth_log": {
                    "host": host,
                    "path": gate.AUTH_PATH,
                    "bytes": auth_bytes[host],
                    "lines": len(auth_lines[host]),
                },
                "action_count": len([action for action in actions if action["host"] == host]),
                "account_status": by_host[host],
            }
            for host in AGENTS
        },
        "actions": actions,
        "action_count": len(actions),
        "by_host": active_response.action_counts(actions, "host"),
        "by_account": active_response.action_counts(actions, "account"),
        "by_source": active_response.action_counts(actions, "source_ip"),
        "by_host_account_source": active_response.action_group_counts(actions),
        "account_status": statuses,
        "failed_ssh_after_action": [],
        "ordinary": {
            "jobs": ["mistyped-admin"],
            "action_count": len(ordinary_actions),
            "by_host": active_response.action_counts(ordinary_actions, "host"),
            "by_account": active_response.action_counts(ordinary_actions, "account"),
            "by_source": active_response.action_counts(ordinary_actions, "source_ip"),
            "by_host_account_source": active_response.action_group_counts(ordinary_actions),
            "locked_accounts": [statuses[0]],
            "failed_ssh_after_action": [],
            "disrupted": True,
        },
    }
    return {"observed": observed}, action_lines, action_bytes, auth_lines, auth_bytes


def validate_fixture(run: Path, record: dict, logs: tuple[dict, dict, dict, dict]) -> None:
    action_lines, action_bytes, auth_lines, auth_bytes = logs
    gate.validate_observed(
        record,
        manifest_context(),
        run,
        AGENTS,
        action_lines,
        action_bytes,
        auth_lines,
        auth_bytes,
    )


def test_gate_accepts_actions_and_account_state_from_each_physical_agent(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)

    observed, ordinary, references = gate.validate_observed(
        record, manifest_context(), tmp_path, AGENTS, *logs
    )

    assert observed["by_host"] == [{"host": "build", "actions": 2}, {"host": "web", "actions": 2}]
    assert ordinary["jobs"] == ["mistyped-admin"]
    assert ordinary["action_count"] == 2
    assert ("build", 1, "disable-account") in references


def test_gate_rejects_a_cross_host_raw_reference(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    build_action = next(action for action in changed["observed"]["actions"] if action["host"] == "build")
    build_action["raw"]["host"] = "web"

    with pytest.raises(ValueError, match="wrong file"):
        validate_fixture(tmp_path, changed, tuple(logs))


def rewrite_ordinary_summary(record: dict) -> None:
    observed = record["observed"]
    actions = [action for action in observed["actions"] if isinstance(action.get("ordinary_job"), str)]
    pairs = {(action["host"], action["account"]) for action in actions}
    locked = [
        status
        for status in observed["account_status"]
        if (status["host"], status["account"]) in pairs and status["status"] == "L"
    ]
    observed["ordinary"] = {
        "jobs": sorted({action["ordinary_job"] for action in actions}),
        "action_count": len(actions),
        "by_host": active_response.action_counts(actions, "host"),
        "by_account": active_response.action_counts(actions, "account"),
        "by_source": active_response.action_counts(actions, "source_ip"),
        "by_host_account_source": active_response.action_group_counts(actions),
        "locked_accounts": locked,
        "failed_ssh_after_action": [],
        "disrupted": bool(locked),
    }


def test_gate_rejects_a_self_consistent_unknown_ordinary_job(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    for action in changed["observed"]["actions"]:
        if action["host"] == "build":
            action["ordinary_job"] = "invented-job"
    rewrite_ordinary_summary(changed)

    with pytest.raises(ValueError, match="unknown ordinary SSH job"):
        validate_fixture(tmp_path, changed, tuple(logs))


def test_gate_rejects_a_known_job_with_mismatched_source_target_and_account(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    for action in changed["observed"]["actions"]:
        if action["host"] == "build":
            action["ordinary_job"] = "staff1-login"
    rewrite_ordinary_summary(changed)

    with pytest.raises(ValueError, match="differs from its source, target, or account"):
        validate_fixture(tmp_path, changed, tuple(logs))


def test_gate_rejects_a_source_host_not_backed_by_the_observed_address(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    for action in changed["observed"]["actions"]:
        if action["host"] == "build":
            action["source_host"] = "client"

    with pytest.raises(ValueError, match="source host differs from its address"):
        validate_fixture(tmp_path, changed, tuple(logs))


def test_gate_rejects_locked_cost_not_bound_to_the_account_status_command(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    observed = changed["observed"]
    status_groups = [
        observed["agents"]["web"]["account_status"],
        observed["account_status"],
        observed["ordinary"]["locked_accounts"],
    ]
    for statuses in status_groups:
        for status in statuses:
            if status["host"] == "web":
                status["command"] = "passwd -S staff1"

    with pytest.raises(ValueError, match="account state names another command"):
        validate_fixture(tmp_path, changed, tuple(logs))


def test_gate_rejects_an_action_present_in_raw_but_omitted_from_the_manifest(tmp_path: Path) -> None:
    record, *logs = evidence_fixture(tmp_path)
    changed = copy.deepcopy(record)
    actions = [action for action in changed["observed"]["actions"] if action["host"] == "web"]
    statuses = [status for status in changed["observed"]["account_status"] if status["host"] == "web"]
    observed = changed["observed"]
    observed.update(
        {
            "actions": actions,
            "action_count": len(actions),
            "by_host": active_response.action_counts(actions, "host"),
            "by_account": active_response.action_counts(actions, "account"),
            "by_source": active_response.action_counts(actions, "source_ip"),
            "by_host_account_source": active_response.action_group_counts(actions),
            "account_status": statuses,
        }
    )
    observed["agents"]["build"].update({"action_count": 0, "account_status": []})

    with pytest.raises(ValueError, match="differs from raw agent logs"):
        validate_fixture(tmp_path, changed, tuple(logs))


def open_manifest(run: Path) -> dict:
    record = active_response.initial(RESPONSE, "web", active_response.OFF, AGENTS)
    collected = {}
    for host in AGENTS:
        action_bytes = write_log(run, host, gate.ACTION_PATH, [])
        auth_bytes = write_log(run, host, gate.AUTH_PATH, [])
        collected[host] = {
            gate.ACTION_PATH: {"copied": True},
            gate.AUTH_PATH: {"copied": True},
        }
        record["observed"]["agents"][host] = {
            "action_log": {
                "host": host,
                "path": gate.ACTION_PATH,
                "bytes": action_bytes,
                "lines": 0,
            },
            "auth_log": {"host": host, "path": gate.AUTH_PATH, "bytes": auth_bytes, "lines": 0},
            "action_count": 0,
            "account_status": [],
        }
    manifest = manifest_context()
    manifest.update(
        {
            "response": {"ssh": record},
            "defense": {"agents": AGENTS, "collected": collected},
        }
    )
    return manifest


def test_open_case_gate_still_scans_every_agent_for_hidden_actions(tmp_path: Path) -> None:
    manifest = open_manifest(tmp_path)
    assert gate.validate("ssh-open", manifest, tmp_path)["actions"] == 0
    lines = response_lines("build", "1700000001.1", "ci", "10.30.0.4")
    byte_count = write_log(tmp_path, "build", gate.ACTION_PATH, lines)
    evidence = manifest["response"]["ssh"]["observed"]["agents"]["build"]["action_log"]
    evidence.update({"bytes": byte_count, "lines": len(lines)})

    with pytest.raises(ValueError, match="differs from raw agent logs"):
        gate.validate("ssh-open", manifest, tmp_path)


def test_gate_rejects_a_missing_agent_response_log_instead_of_treating_it_as_empty(
    tmp_path: Path,
) -> None:
    manifest = open_manifest(tmp_path)
    missing = tmp_path / "raw/hosts/db/var/ossec/logs/active-responses.log"
    missing.unlink()

    with pytest.raises(ValueError, match="evidence is missing"):
        gate.validate("ssh-open", manifest, tmp_path)
