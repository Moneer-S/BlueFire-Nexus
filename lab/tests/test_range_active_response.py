"""The real Wazuh account/session response and its bounded retained evidence."""

import json
import subprocess
import sys
import types
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import range_ssh_response as response_gate

from bluefire_lab import __main__ as cli
from bluefire_lab.range import active_response, end_account_sessions, engine
from bluefire_lab.range import spec as range_spec

RESPONSE = range_spec.SshResponse("ssh-account", 40112, "webadmin")
RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"


def test_cli_forwards_the_explicit_account_response_mode(monkeypatch, tmp_path: Path) -> None:
    received = {}

    def run(*args, **kwargs):
        received.update(kwargs)
        return 0

    monkeypatch.setattr(cli.range_engine, "run", run)

    assert (
        cli.main(
            [
                "range",
                "run",
                str(tmp_path / "range.yaml"),
                "--out",
                str(tmp_path / "run"),
                "--ssh-response-mode",
                "account",
                "--build-context",
                str(tmp_path / "range-build"),
            ]
        )
        == 0
    )
    assert received["ssh_response_mode"] == "account"
    assert received["build_context"] == tmp_path / "range-build"


def test_cli_forwards_both_guard_modes_to_render(monkeypatch, tmp_path: Path) -> None:
    received = {}

    def render(*args, **kwargs):
        received.update(kwargs)
        return 0

    monkeypatch.setattr(cli.range_engine, "render", render)

    assert (
        cli.main(
            [
                "range",
                "render",
                str(tmp_path / "range.yaml"),
                "--out",
                str(tmp_path / "range-build"),
                "--ssh-response-mode",
                "account",
                "--web-firewall-mode",
                "blocking",
            ]
        )
        == 0
    )
    assert received == {"ssh_response_mode": "account", "web_firewall_mode": "blocking"}


@pytest.mark.parametrize(
    ("out_parts", "context_parts"),
    [
        (("run",), ("run", "range-build")),
        (("range-build", "run"), ("range-build",)),
    ],
)
def test_run_refuses_an_external_context_that_overlaps_its_uploaded_folder(
    monkeypatch,
    capsys,
    tmp_path: Path,
    out_parts: tuple[str, ...],
    context_parts: tuple[str, ...],
) -> None:
    def should_not_load(*args, **kwargs):
        raise AssertionError("overlap must be refused before the context is read")

    monkeypatch.setattr(engine.build, "load_rendered", should_not_load)
    out = tmp_path.joinpath(*out_parts)
    context = tmp_path.joinpath(*context_parts)

    assert engine.run(RANGE_ONE, out, build_context=context) == engine.EXIT_REFUSED
    assert not out.exists()
    assert "the build context and run output must be separate folders" in capsys.readouterr().out


def alert(
    identifier: str = "1700000000.1",
    moment: str = "2026-11-29T20:00:00.000Z",
    *,
    account: str = "webadmin",
    source_ip: str = "10.20.0.2",
    source_port: str = "41000",
    full_log: str | None = None,
    host: str = "web",
) -> dict:
    return {
        "id": identifier,
        "timestamp": moment,
        "full_log": full_log
        or f"{moment} {host} sshd[91]: Accepted password for {account} from {source_ip} port {source_port} ssh2",
        "agent": {"name": host},
        "rule": {"id": "40112", "level": 12},
        "data": {"srcip": source_ip, "srcport": source_port, "dstuser": account},
        "location": "/var/log/auth.log",
    }


def add_message(
    program: str,
    identifier: str = "1700000000.1",
    *,
    account: str = "webadmin",
    source_ip: str = "10.20.0.2",
    source_port: str = "41000",
    moment: str = "2026-11-29T20:00:00.000Z",
    full_log: str | None = None,
    host: str = "web",
) -> str:
    return json.dumps(
        {
            "version": 1,
            "origin": {"name": "manager", "module": "wazuh-execd"},
            "command": "add",
            "parameters": {
                "program": f"active-response/bin/{program}",
                "alert": alert(
                    identifier,
                    moment,
                    account=account,
                    source_ip=source_ip,
                    source_port=source_port,
                    full_log=full_log,
                    host=host,
                ),
            },
        },
        separators=(",", ":"),
    )


@pytest.mark.parametrize(
    ("return_code", "status", "handled"),
    [(0, "processes-ended", 0), (1, "no-processes", 0), (2, "failed", 1)],
)
def test_session_response_kills_the_numeric_non_root_uid_and_records_the_result(
    tmp_path: Path, return_code: int, status: str, handled: int
) -> None:
    calls = []

    def run(argv, **options):
        calls.append((argv, options))
        return subprocess.CompletedProcess(argv, return_code)

    log = tmp_path / "active-responses.log"
    code = end_account_sessions.handle(
        add_message("end-account-sessions") + "\n",
        log_path=log,
        lookup=lambda account: SimpleNamespace(pw_uid=1001),
        runner=run,
        clock=lambda: datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc),
    )

    assert code == handled
    assert calls == [(["/usr/bin/pkill", "-KILL", "-u", "1001"], {"check": False})]
    lines = log.read_text(encoding="utf-8").splitlines()
    assert lines[0].endswith(add_message("end-account-sessions"))
    result = json.loads(lines[1].split(": ", 1)[1])
    assert result["parameters"]["bluefire_result"] == {
        "account": "webadmin",
        "alert_id": "1700000000.1",
        "return_code": return_code,
        "status": status,
    }


def test_session_response_refuses_root_without_running_a_command(tmp_path: Path) -> None:
    message = json.loads(add_message("end-account-sessions"))
    message["parameters"]["alert"]["data"]["dstuser"] = "root"
    called = []

    code = end_account_sessions.handle(
        json.dumps(message),
        log_path=tmp_path / "active-responses.log",
        runner=lambda *args, **kwargs: called.append((args, kwargs)),
    )

    assert code == 1
    assert called == []


def test_trigger_and_actions_bind_one_event_while_retaining_split_alert_ids() -> None:
    older = alert("1700000000.1", "2026-11-29T20:00:00.000Z")
    newer = alert("1700000001.1", "2026-11-29T20:00:01.000Z")
    action_id = "1700000001.9"
    chosen = active_response.trigger([older, newer], RESPONSE, "web", "10.20.0.2")
    result = json.dumps(
        {
            "version": 1,
            "origin": {"name": "end-account-sessions", "module": "active-response"},
            "command": "result",
            "parameters": {
                "program": "active-response/bin/end-account-sessions",
                "bluefire_result": {
                    "account": "webadmin",
                    "alert_id": action_id,
                    "return_code": 1,
                    "status": "no-processes",
                },
            },
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    raw = "\n".join(
        [
            # The same target/rule/source with another immutable event must not bind.
            f"2026/11/29 20:00:02 active-response/bin/disable-account: "
            f"{add_message('disable-account', '1700000001.8', source_port='41001')}",
            f"2026/11/29 20:00:02 active-response/bin/disable-account: "
            f"{add_message('disable-account', action_id, moment=newer['timestamp'], full_log=newer['full_log'])}",
            f"2026/11/29 20:00:03 active-response/bin/end-account-sessions: "
            f"{add_message('end-account-sessions', action_id, moment=newer['timestamp'], full_log=newer['full_log'])}",
            f"2026/11/29 20:00:03 active-response/bin/end-account-sessions: {result}",
        ]
    )

    records = active_response.actions(raw, RESPONSE, "web", chosen)

    assert chosen == {
        "alert_id": "1700000001.1",
        "time": "2026-11-29T20:00:01.000Z",
        "host": "web",
        "rule_id": 40112,
        "source_ip": "10.20.0.2",
        "account": "webadmin",
        "event": active_response.event_identity(newer),
    }
    assert [record["program"] for record in records] == list(active_response.PROGRAMS)
    assert {record["alert_id"] for record in records} == {action_id}
    assert all(record["event"] == chosen["event"] for record in records)
    assert records[0]["raw"] == {
        "host": "web",
        "path": "/var/ossec/logs/active-responses.log",
        "line": 2,
    }
    assert records[1]["result"]["status"] == "no-processes"
    assert records[1]["result_logged_at"] == "2026-11-29T20:00:03Z"
    assert records[1]["result_raw"] == {
        "host": "web",
        "path": "/var/ossec/logs/active-responses.log",
        "line": 4,
    }
    assert active_response.correlation(chosen, records) == {
        "fields": list(active_response.EVENT_FIELDS),
        "manager_alert_id": newer["id"],
        "stock_action_alert_id": action_id,
        "alert_ids_match": False,
    }
    exact = active_response.actions(
        f"2026/11/29 20:00:02 active-response/bin/disable-account: "
        f"{add_message('disable-account', newer['id'], moment=newer['timestamp'], full_log=newer['full_log'])}",
        RESPONSE,
        "web",
        chosen,
    )
    assert active_response.correlation(chosen, exact)["alert_ids_match"] is True
    assert active_response.applied(records, "L")
    assert active_response.applied([records[0]], "L")
    assert not active_response.applied([], "L")
    assert not active_response.applied([records[1]], "L")
    assert not active_response.applied(records, "P")


@pytest.mark.parametrize(
    "changed",
    [
        {"moment": "2026-11-29T20:00:01.000Z"},
        {"full_log": "another accepted-login event"},
        {"source_port": "41001"},
        {"host": "build"},
    ],
)
def test_actions_reject_an_unrelated_event_with_the_same_rule_account_and_source(changed) -> None:
    manager_alert = alert()
    selected = active_response.trigger([manager_alert], RESPONSE, "web", "10.20.0.2")
    raw = "2026/11/29 20:00:02 active-response/bin/disable-account: " + add_message(
        "disable-account", "1700000000.9", **changed
    )

    assert active_response.actions(raw, RESPONSE, "web", selected) == []


def test_inventory_counts_every_account_and_does_not_cross_bind_interleaved_results() -> None:
    older = "1700000000.1"
    newer = "1700000001.1"

    def result(identifier: str, account: str) -> str:
        return json.dumps(
            {
                "command": "result",
                "parameters": {
                    "bluefire_result": {
                        "account": account,
                        "alert_id": identifier,
                        "return_code": 1,
                        "status": "no-processes",
                    }
                },
            },
            separators=(",", ":"),
        )

    raw = "\n".join(
        [
            f"2026/11/29 20:00:02 active-response/bin/disable-account: "
            f"{add_message('disable-account', older, account='siteadmin', source_ip='10.20.0.3')}",
            f"2026/11/29 20:00:02 active-response/bin/end-account-sessions: "
            f"{add_message('end-account-sessions', older, account='siteadmin', source_ip='10.20.0.3')}",
            f"2026/11/29 20:00:03 active-response/bin/end-account-sessions: {result(older, 'siteadmin')}",
            f"2026/11/29 20:00:04 active-response/bin/disable-account: "
            f"{add_message('disable-account', newer)}",
            f"2026/11/29 20:00:04 active-response/bin/end-account-sessions: "
            f"{add_message('end-account-sessions', newer)}",
            # The older result is interleaved after the newer action and must not satisfy it.
            f"2026/11/29 20:00:05 active-response/bin/end-account-sessions: {result(older, 'siteadmin')}",
            f"2026/11/29 20:00:06 active-response/bin/end-account-sessions: {result(newer, 'webadmin')}",
        ]
    )

    records = active_response.inventory(raw, "web", 40112)

    assert len(records) == 4
    assert active_response.action_counts(records, "account") == [
        {"account": "siteadmin", "actions": 2},
        {"account": "webadmin", "actions": 2},
    ]
    assert active_response.action_counts(records, "source_ip") == [
        {"source_ip": "10.20.0.2", "actions": 2},
        {"source_ip": "10.20.0.3", "actions": 2},
    ]
    custom = [record for record in records if record["program"] == "end-account-sessions"]
    assert [record["result"]["alert_id"] for record in custom] == [older, newer]


def test_only_post_action_password_denials_are_counted_as_response_cost() -> None:
    records = [
        {
            "account": "siteadmin",
            "source_ip": "10.20.0.3",
            "logged_at": "2026-11-29T20:00:02Z",
        }
    ]
    auth = "\n".join(
        [
            "2026-11-29T20:00:02+00:00 web sshd[90]: "
            "Failed password for siteadmin from 10.20.0.3 port 40999 ssh2",
            "2026-11-29T20:01:02+00:00 web sshd[91]: "
            "Failed password for siteadmin from 10.20.0.3 port 41000 ssh2",
            "2026-11-29T20:01:03+00:00 web sshd[92]: "
            "Failed password for webadmin from 10.20.0.2 port 41001 ssh2",
        ]
    )

    assert active_response.auth_denials(auth, "web", records) == [
        {
            "account": "siteadmin",
            "source_ip": "10.20.0.3",
            "time": "2026-11-29T20:01:02+00:00",
            "raw": {"host": "web", "path": "/var/log/auth.log", "line": 2},
        }
    ]


def test_manifest_exposes_real_rule_global_cost_to_the_ordinary_ssh_job(tmp_path: Path) -> None:
    run = engine.Run(
        range_spec.load(RANGE_ONE),
        RANGE_ONE.name,
        tmp_path,
        None,
        0,
        ssh_response_mode=active_response.ACCOUNT,
    )
    run.manifest["containers"] = {
        "client": {"addresses": {"edge": "10.20.0.3"}},
        "web": {"addresses": {"edge": "10.20.0.4"}},
    }
    raw = "\n".join(
        [
            f"2026/11/29 20:00:02 active-response/bin/disable-account: "
            f"{add_message('disable-account', account='siteadmin', source_ip='10.20.0.3')}",
            f"2026/11/29 20:00:02 active-response/bin/end-account-sessions: "
            f"{add_message('end-account-sessions', account='siteadmin', source_ip='10.20.0.3')}",
        ]
    )
    actions = active_response.inventory(raw, "web", 40112)
    statuses = [
        {
            "account": "siteadmin",
            "status": "L",
            "observed_at": "2026-11-29T20:01:00Z",
            "command": "passwd -S siteadmin",
        }
    ]
    auth = (
        "2026-11-29T20:01:02+00:00 web sshd[91]: "
        "Failed password for siteadmin from 10.20.0.3 port 41000 ssh2\n"
    )

    run._record_ssh_response_observations(actions, statuses, auth)

    observed = run.manifest["response"]["ssh"]["observed"]
    assert observed["action_count"] == 2
    assert observed["by_account"] == [{"account": "siteadmin", "actions": 2}]
    assert observed["by_source"] == [{"source_ip": "10.20.0.3", "actions": 2}]
    assert {item["ordinary_job"] for item in observed["actions"]} == {"mistyped-admin"}
    assert observed["ordinary"] == {
        "jobs": ["mistyped-admin"],
        "action_count": 2,
        "locked_accounts": statuses,
        "failed_ssh_after_action": [
            {
                "account": "siteadmin",
                "source_ip": "10.20.0.3",
                "time": "2026-11-29T20:01:02+00:00",
                "raw": {"host": "web", "path": "/var/log/auth.log", "line": 1},
                "source_host": "client",
                "ordinary_job": "mistyped-admin",
            }
        ],
        "disrupted": True,
    }


def test_readiness_binds_the_live_lock_and_stock_action_to_the_chosen_alert(
    tmp_path: Path,
) -> None:
    run = engine.Run(
        range_spec.load(RANGE_ONE),
        RANGE_ONE.name,
        tmp_path,
        None,
        0,
        ssh_response_mode=active_response.ACCOUNT,
    )
    run.containers = {"manager": "manager-id", "web": "web-id"}
    run.grep_alerts = lambda text: [alert()]
    run.write = lambda: None
    action_id = "1700000000.9"
    raw = (
        f"2026/11/29 20:00:02 active-response/bin/disable-account: "
        f"{add_message('disable-account', action_id)}"
    )
    scripts = []

    def execute(identifier, script, timeout, tag):
        scripts.append((identifier, script, timeout, tag))
        return subprocess.CompletedProcess(
            [],
            0,
            "lock\tL\nauth_line\t40\nobserved\t1795982404.0\nlog\n" + raw,
            "",
        )

    run.execute = execute

    cursor = run.wait_ssh_account_response("attacker", "web", "10.20.0.2")

    assert cursor["trigger_alert_id"] == "1700000000.1"
    assert cursor["stock_action_alert_id"] == action_id
    assert cursor["alert_ids_match"] is False
    assert cursor["auth_line"] == 40
    assert scripts[0][0] == "web-id"
    assert "1700000000.1" not in scripts[0][1]
    assert action_id not in scripts[0][1]
    assert '"command":"add"' in scripts[0][1]
    assert "end-account-sessions" not in scripts[0][1]
    assert '"command":"result"' not in scripts[0][1]
    assert scripts[0][3] == "engine:response"
    response = run.manifest["response"]["ssh"]
    assert response["lock"]["status"] == "L"
    assert [item["program"] for item in response["actions"]] == ["disable-account"]
    assert response["correlation"]["manager_alert_id"] == "1700000000.1"
    assert response["correlation"]["stock_action_alert_id"] == action_id
    assert response["correlation"]["alert_ids_match"] is False


def test_hosted_gate_accepts_the_stock_lock_only_with_its_fresh_refusal(tmp_path: Path) -> None:
    run = tmp_path / "run"
    action_log = run / response_gate.ACTION_LOG
    auth_log = run / response_gate.AUTH_LOG
    alerts_log = run / response_gate.ALERTS
    action_log.parent.mkdir(parents=True)
    auth_log.parent.mkdir(parents=True)
    alerts_log.parent.mkdir(parents=True)
    trigger_alert = alert(moment="2026-11-29T20:00:00.000Z")
    action_id = "1700000000.9"
    action_log.write_text(
        f"2026/11/29 20:00:02 active-response/bin/disable-account: "
        f"{add_message('disable-account', action_id)}\n",
        encoding="utf-8",
    )
    auth_log.write_text(
        "2026-11-29T20:00:06+00:00 web sshd[91]: "
        "Failed password for webadmin from 10.20.0.2 port 41000 ssh2\n",
        encoding="utf-8",
    )
    alerts_log.write_text(json.dumps(trigger_alert) + "\n", encoding="utf-8")
    stock_action = {
        "alert_id": action_id,
        "rule_id": 40112,
        "host": "web",
        "source_ip": "10.20.0.2",
        "source_port": "41000",
        "account": "webadmin",
        "program": "disable-account",
        "command": "add",
        "logged_at": "2026-11-29T20:00:02Z",
        "event": active_response.event_identity(trigger_alert),
        "raw": {
            "host": "web",
            "path": str(response_gate.ACTION_LOG).removeprefix("raw/hosts/web"),
            "line": 1,
        },
    }
    response = active_response.initial(RESPONSE, "web", active_response.ACCOUNT)
    response.update(
        {
            "trigger": {
                "alert_id": trigger_alert["id"],
                "time": trigger_alert["timestamp"],
                "host": "web",
                "rule_id": 40112,
                "source_ip": "10.20.0.2",
                "account": "webadmin",
                "event": active_response.event_identity(trigger_alert),
            },
            "actions": [stock_action],
            "correlation": {
                "fields": list(active_response.EVENT_FIELDS),
                "manager_alert_id": trigger_alert["id"],
                "stock_action_alert_id": action_id,
                "alert_ids_match": False,
            },
            "lock": {
                "status": "L",
                "observed_at": "2026-11-29T20:00:04Z",
                "command": "passwd -S webadmin",
            },
            "applied_at": "2026-11-29T20:00:04Z",
            "effect": {
                "kind": "ssh-password-denied",
                "step": "s02",
                "source_ip": "10.20.0.2",
                "account": "webadmin",
                "exit_code": 5,
                "auth": {
                    "time": "2026-11-29T20:00:06+00:00",
                    "raw": {"host": "web", "path": "/var/log/auth.log", "line": 1},
                },
            },
            "effective_at": "2026-11-29T20:00:06+00:00",
            "effective": True,
        }
    )
    response["observed"].update({"actions": [stock_action], "action_count": 1})
    manifest = {
        "containers": {"attacker": {"addresses": {"edge": "10.20.0.2"}}},
        "path": {"steps": [{"id": "s01"}, {"id": "s02", "started": "2026-11-29T20:00:05Z"}]},
        "response": {"ssh": response},
    }

    result = response_gate.validate("ssh-account", manifest, run)

    assert result["stock_action_observed"] is True
    assert result["account_lock_observed"] is True
    assert result["fresh_refusal_observed"] is True
    assert result["session_action_observed"] is False
    assert result["session_result_observed"] is False
    assert result["unobserved_programs"] == ["end-account-sessions"]
    assert result["manager_alert_id"] == trigger_alert["id"]
    assert result["stock_action_alert_id"] == action_id
    assert result["alert_ids_match"] is False
    response["lock"]["status"] = "P"
    with pytest.raises(ValueError, match="not observed locked"):
        response_gate.validate("ssh-account", manifest, run)
    response["lock"]["status"] = "L"
    auth_log.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="raw line is outside"):
        response_gate.validate("ssh-account", manifest, run)


def test_block_proof_retains_split_ids_and_fresh_effect_evidence(monkeypatch) -> None:
    class BlockProof:
        def __init__(self, result, basis, evidence):
            self.result = result
            self.basis = basis
            self.evidence = evidence

    module = types.ModuleType("bluefire_lab.range.block_proof")
    module.BlockProof = BlockProof
    monkeypatch.setitem(sys.modules, module.__name__, module)
    response = active_response.initial(RESPONSE, "web", active_response.ACCOUNT)
    trigger_event = active_response.event_identity(alert(moment="2026-11-29T20:00:01Z"))
    action_id = "1700000000.9"
    response.update(
        {
            "trigger": {
                "alert_id": "1700000000.1",
                "time": "2026-11-29T20:00:01Z",
                "host": "web",
                "rule_id": 40112,
                "source_ip": "10.20.0.2",
                "account": "webadmin",
                "event": trigger_event,
            },
            "actions": [
                {
                    "alert_id": action_id,
                    "rule_id": 40112,
                    "host": "web",
                    "source_ip": "10.20.0.2",
                    "source_port": "41000",
                    "account": "webadmin",
                    "program": "disable-account",
                    "command": "add",
                    "logged_at": "2026-11-29T20:00:02Z",
                    "event": trigger_event,
                    "raw": {
                        "host": "web",
                        "path": "/var/ossec/logs/active-responses.log",
                        "line": 1,
                    },
                },
            ],
            "correlation": {
                "fields": list(active_response.EVENT_FIELDS),
                "manager_alert_id": "1700000000.1",
                "stock_action_alert_id": action_id,
                "alert_ids_match": False,
            },
            "lock": {
                "status": "L",
                "observed_at": "2026-11-29T20:00:04Z",
                "command": "passwd -S webadmin",
            },
            "applied_at": "2026-11-29T20:00:04Z",
        }
    )
    written = []
    fake_run = SimpleNamespace(
        ssh_response_mode=active_response.ACCOUNT,
        manifest={"response": {"ssh": response}},
        auth_after_response=lambda cursor: (
            "2026-11-29T20:00:05+00:00 web sshd[91]: "
            "Failed password for webadmin from 10.20.0.2 port 41000 ssh2\n"
        ),
        write=lambda: written.append(True),
    )

    proof = active_response.BlockProofProvider(fake_run).after(
        "ssh-account", guarded_step(), response_cursor()
    )

    assert proof.result == "pass"
    assert proof.evidence[0]["trigger"]["alert_id"] == "1700000000.1"
    assert proof.evidence[0]["actions"][0]["alert_id"] == action_id
    assert proof.evidence[0]["correlation"]["alert_ids_match"] is False
    assert [action["program"] for action in proof.evidence[0]["actions"]] == ["disable-account"]
    assert proof.evidence[1]["auth"]["raw"]["line"] == 41
    assert response["effective"] is True
    assert response["effective_at"] == "2026-11-29T20:00:05+00:00"
    assert written == [True]


def guarded_step() -> dict:
    return {
        "id": "s02",
        "launcher": {"host": "attacker", "account": "root"},
        "transport": {
            "kind": "ssh",
            "hops": [{"source": "attacker", "target": "web", "account": "webadmin"}],
        },
        "exit_code": 5,
    }


def response_cursor() -> dict:
    return {
        "source": "attacker",
        "source_ip": "10.20.0.2",
        "target": "web",
        "account": "webadmin",
        "auth_line": 40,
    }


def test_only_a_fresh_attacker_origin_auth_denial_makes_the_response_effective() -> None:
    line = (
        "2026-11-29T20:00:05.123456+00:00 web sshd[91]: "
        "Failed password for webadmin from 10.20.0.2 port 41000 ssh2\n"
    )

    result, basis, evidence, effective_at = active_response.ssh_effect(
        guarded_step(), response_cursor(), line
    )

    assert result == "pass"
    assert "attacker-origin SSH attempt reached web" in basis
    assert evidence[0]["auth"]["raw"]["line"] == 41
    assert effective_at == "2026-11-29T20:00:05.123456+00:00"


@pytest.mark.parametrize(
    ("change", "line", "result"),
    [
        (
            lambda step: step.update(exit_code=255),
            "2026-11-29T20:00:05+00:00 web sshd[91]: Failed password for webadmin from 10.20.0.2 port 1 ssh2\n",
            "fail",
        ),
        (
            lambda step: step["launcher"].update(host="web"),
            "2026-11-29T20:00:05+00:00 web sshd[91]: Failed password for webadmin from 10.20.0.2 port 1 ssh2\n",
            "error",
        ),
        (
            lambda step: None,
            "2026-11-29T20:00:05+00:00 web sshd[91]: Accepted password for webadmin from 10.20.0.2 port 1 ssh2\n",
            "fail",
        ),
        (lambda step: None, "", "fail"),
    ],
)
def test_wrong_exit_origin_acceptance_or_missing_denial_cannot_prove_a_block(change, line, result) -> None:
    step = guarded_step()
    change(step)

    assert active_response.ssh_effect(step, response_cursor(), line)[0] == result
