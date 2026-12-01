from __future__ import annotations

import copy
import hashlib
import importlib
import json
from pathlib import Path

import pytest

from bluefire_lab.range import ecs, modsecurity, recording, score, sqlmap_step
from bluefire_lab.range import path as range_path
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
T01_STARTED_NS = 1_796_094_082_120_348_928
T01_ENDED_NS = 1_796_094_082_996_049_215
WAF_TRANSACTION_ID = "9b609065d7a64d392740c2ee87cc8d60"
WAF_SOURCE = "172.18.0.1"
WAF_TARGET = "web"
WAF_CONTAINER = "0" * 64
WAF_CURSOR_START_ID = "a" * 64
WAF_CURSOR_END_ID = "b" * 64
WAF_CURSOR_START = T01_STARTED_NS - 46_544_524
WAF_CURSOR_START_DIE = T01_STARTED_NS - 22_340_474
WAF_CURSOR_END = T01_ENDED_NS + 129_198_515
WAF_CURSOR_END_DIE = T01_ENDED_NS + 157_119_796
WAF_GOAL_AFTER = "t10"


def recording_manifest() -> dict:
    spec_text = RANGE_ONE.read_text(encoding="utf-8")
    spec = range_spec.read(spec_text)
    pin = spec["tools"][0]
    return {
        "range": "range-one",
        "run_id": "20261201T030000Z-terminal-waf",
        "spec": {"file": "range-one.yaml", "text": spec_text},
        "environment": "made up for this test",
        "result": "sealed",
        "reason": None,
        "exit_code": 0,
        "teardown_complete": True,
        "containers": {},
        "images": {},
        "atomic_red_team": {"commit": "a" * 40},
        "tools": [
            {
                "package": pin["package"],
                "host": pin["host"],
                "declared_version": pin["version"],
                "observed_version": pin["version"],
                "snapshot": pin["snapshot"],
            }
        ],
        "weaknesses": [],
        "defense": {"wazuh_version": "4.14.10", "agents": ["web"], "manager": "manager"},
        "packet_capture": {"hosts": {}, "delivery_gap": False, "delivery_findings": []},
        "ecs": {},
    }


def iso_ns(value: int) -> str:
    return range_path.iso(value) or ""


def waf_transaction() -> dict:
    return {
        "client_ip": WAF_SOURCE,
        "time_stamp": "Tue Dec  1 03:01:22 2026",
        "unique_id": WAF_TRANSACTION_ID,
        "request": {
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "headers": {
                "Host": WAF_TARGET,
                "User-Agent": modsecurity.PROBE_USER_AGENT,
                "Accept": "*/*",
            },
        },
        "response": {
            "http_code": 403,
            "headers": {
                "Date": "Tue, 01 Dec 2026 03:01:22 GMT",
                "X-Request-ID": WAF_TRANSACTION_ID,
            },
        },
        "producer": {
            "secrules_engine": "Enabled",
            "modsecurity": "ModSecurity v3.0.12 (Linux)",
            "connector": "ModSecurity-nginx v1.0.3",
            "components": ["OWASP_CRS/3.3.5"],
        },
        "messages": [
            {
                "message": "Found User-Agent associated with security scanner",
                "details": {"ruleId": "913100", "severity": "2", "tags": ["OWASP_CRS"]},
            },
            {
                "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                "details": {"ruleId": "949110", "severity": "2", "tags": ["attack-generic"]},
            },
        ],
    }


def waf_error_line(transaction_id: str = WAF_TRANSACTION_ID) -> str:
    return (
        "2026/12/01 03:01:22 [error] 53#53: *61 [client 172.18.0.1] "
        "ModSecurity: Access denied with code 403 (phase 2). Matched rule "
        '[id "949110"] [uri "/search.php"] '
        f'[unique_id "{transaction_id}"] [ref ""], client: 172.18.0.1, server: , '
        'request: "GET /search.php?q=Blue%20mug HTTP/1.1", host: "web"'
    )


def docker_exec(exec_id: str, command: str, started: int, ended: int) -> list[dict]:
    actor = {
        "ID": WAF_CONTAINER,
        "Attributes": {"execID": exec_id, "name": "bluefire-lab-r1-web"},
    }
    return [
        {
            "status": f"exec_start: {command}",
            "Type": "container",
            "Action": f"exec_start: {command}",
            "Actor": actor,
            "timeNano": started,
        },
        {
            "status": "exec_die",
            "Type": "container",
            "Action": "exec_die",
            "Actor": {**actor, "Attributes": {**actor["Attributes"], "exitCode": "0"}},
            "timeNano": ended,
        },
    ]


def cursor_receipt(exec_id: str, started: int, ended: int) -> dict:
    return {
        "exec_id": exec_id,
        "container": WAF_CONTAINER,
        "command": f"bash -c {modsecurity.cursor_probe()}",
        "start": started,
        "die": ended,
        "exit_code": "0",
    }


def terminal_waf_case(tmp_path: Path) -> tuple[dict, dict, dict, list[dict]]:
    audit = (json.dumps({"transaction": waf_transaction()}, separators=(",", ":")) + "\n").encode()
    audit_path = tmp_path / "raw" / "hosts" / WAF_TARGET / modsecurity.AUDIT_LOG.lstrip("/")
    audit_path.parent.mkdir(parents=True)
    audit_path.write_bytes(audit)
    proof = modsecurity.evidence(
        audit.decode(),
        start=0,
        end=len(audit),
        mode=modsecurity.BLOCKING,
        source_ip=WAF_SOURCE,
    )
    assert proof is not None and proof["interrupted"] is True

    error = waf_error_line()
    error_path = tmp_path / "raw" / "hosts" / WAF_TARGET / "var" / "log" / "nginx" / "error.log"
    error_path.parent.mkdir(parents=True)
    error_path.write_text(error + "\n", encoding="utf-8")
    ecs.write(
        tmp_path / score.EVENTS_FILE,
        [
            {
                "@timestamp": "2026-12-01T03:01:22.000000Z",
                "event": {"id": "archive-1", "kind": "event", "original": error},
                "message": error,
                "agent": {"name": WAF_TARGET},
                "log": {"file": {"path": "/var/log/nginx/error.log"}},
                "source": {"ip": WAF_SOURCE},
                "rule": {"id": "31333"},
                "wazuh": {"rule": {"level": 7}},
                "labels": {
                    "origin": score.STEP,
                    "step_id": "t01",
                    "tied_by": "address",
                    "time_source": "log-second",
                },
            }
        ],
    )
    cursor = f"bash -c {modsecurity.cursor_probe()}"
    events = [
        *docker_exec(WAF_CURSOR_START_ID, cursor, WAF_CURSOR_START, WAF_CURSOR_START_DIE),
        *docker_exec(WAF_CURSOR_END_ID, cursor, WAF_CURSOR_END, WAF_CURSOR_END_DIE),
    ]
    ecs.write(tmp_path / "docker-events.ndjson", events)

    basis = "a fresh ModSecurity transaction interrupted this attacker-origin request"
    record = {
        "id": "t01",
        "host": "attacker",
        "to": [WAF_TARGET],
        "tool": "sqlmap",
        "happened": "blocked",
        "why": basis,
        "check": {"result": "fail", "parts": [{"kind": "tool_post", "result": "fail"}]},
        "time_source": "daemon",
        "started_ns": T01_STARTED_NS,
        "ended_ns": T01_ENDED_NS,
        "started": iso_ns(T01_STARTED_NS),
        "ended": iso_ns(T01_ENDED_NS),
        "block": {
            "response": "web-firewall",
            "result": "pass",
            "basis": basis,
            "evidence": [proof],
        },
    }
    path = {
        "route": "shop",
        "planned": ["t01", "t02"],
        "steps": [record],
        "turns": [],
        "goal": {
            "plain": "build's signing secret reaches inet",
            "after": "t10",
            "passed": None,
            "why": "not checked because step t01 was blocked by a proved response",
        },
    }
    scored_step = {
        "id": "t01",
        "started": record["started"],
        "ended": record["ended"],
        "time_source": "daemon",
        "happened": "blocked",
        "outcome": "stopped",
        "first_alert": None,
    }
    scored = {
        "steps": [scored_step],
        "outcomes": {
            "stopped": 1,
            "alerted": 0,
            "seen": 0,
            "unseen": 0,
            "no effect": 0,
            "inconclusive": 0,
        },
        "race": {
            "start": record["started"],
            "started by": "t01",
            "result": False,
            "not reached": "the goal was not reached",
            "says": ("not a result, the clocks are not shown to agree: no alert; the goal was not reached"),
        },
        "clock": {
            "program starts checked": 0,
            "outside their step": 0,
            "response auth lines checked": 0,
            "response auth lines outside their step": 0,
            "response auth lines without exact raw and archive match": 0,
            "most seconds before a step's start": 0.0,
            "most seconds after a step's end": 0.0,
            "steps on the engine's clock": [],
            "agree": False,
            "manager's time against the line's": {"earlier than the line": 0},
        },
    }
    firewall = modsecurity.manifest(WAF_TARGET, modsecurity.BLOCKING)
    firewall["verified"] = True
    firewall["audit"].update(
        {
            "copy": {"copied": True},
            "bytes": len(audit),
            "sha256": hashlib.sha256(audit).hexdigest(),
            "transactions": 1,
        }
    )
    firewall["path_window"] = {
        "step": "t01",
        "start": 0,
        "end": len(audit),
        "bytes": len(audit),
        "start_receipt": cursor_receipt(WAF_CURSOR_START_ID, WAF_CURSOR_START, WAF_CURSOR_START_DIE),
        "end_receipt": cursor_receipt(WAF_CURSOR_END_ID, WAF_CURSOR_END, WAF_CURSOR_END_DIE),
        "request": {
            "source_host": "attacker",
            "source_ip": WAF_SOURCE,
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "user_agent": modsecurity.PROBE_USER_AGENT,
        },
        "evidence": proof,
        "error": None,
    }
    manifest = {
        "result": "sealed",
        "exit_code": 0,
        "teardown_complete": True,
        "containers": {
            WAF_TARGET: {"id": WAF_CONTAINER, "name": "bluefire-lab-r1-web"},
        },
        "web_firewall": firewall,
    }
    declared = [{"id": "t01", "blocked_by": "web-firewall"}, {"id": "t02"}]
    return manifest, path, scored, declared


def turn_case(
    *,
    source: str,
    declared: str | list[str] | tuple[str, ...],
    response: str,
) -> tuple[dict, dict]:
    ssh_steps = [
        {"id": "s01"},
        {"id": "s02"},
        {"id": "s03"},
    ]
    source_step = next(step for step in ssh_steps if step["id"] == source)
    source_step["blocked_by"] = declared
    source_position = next(index for index, step in enumerate(ssh_steps) if step["id"] == source)
    prefix = [{"id": step["id"], "happened": "took effect"} for step in ssh_steps[:source_position]]
    basis = "a fresh response receipt proved that this SSH attempt was denied"
    prefix.append(
        {
            "id": source,
            "happened": "blocked",
            "why": basis,
            "block": {
                "response": response,
                "result": "pass",
                "basis": basis,
                "evidence": [{"receipt": "response-7"}],
            },
            "turn": {"outcome": "blocked", "to_step": "t01"},
        }
    )
    spec = {
        "path": {
            "edges": [{"from_step": source, "outcome": "blocked", "to_step": "t01"}],
            "routes": [
                {"name": "ssh", "steps": ssh_steps},
                {"name": "shop", "steps": [{"id": "t01"}, {"id": "t02"}]},
            ],
        }
    }
    path = {
        "route": "ssh",
        "planned": [*(step["id"] for step in ssh_steps[: source_position + 1]), "t01", "t02"],
        "steps": prefix,
        "turns": [
            {
                "from_step": source,
                "outcome": "blocked",
                "to_step": "t01",
                "from_route": "ssh",
                "to_route": "shop",
            }
        ],
    }
    return spec, path


@pytest.mark.parametrize("response", ["ssh-account", "fail2ban-sshd"])
def test_s02_accepts_only_the_positive_response_selected_from_its_declared_candidates(
    response: str,
) -> None:
    spec, path = turn_case(
        source="s02",
        declared=["ssh-account", "fail2ban-sshd"],
        response=response,
    )

    selected = recording.selected_path_steps(spec, path)

    assert [step["id"] for step in selected] == ["s01", "s02", "t01", "t02"]


def test_s01_accepts_a_positive_fail2ban_stop_and_turns_to_the_shop_route() -> None:
    spec, path = turn_case(
        source="s01",
        declared="fail2ban-sshd",
        response="fail2ban-sshd",
    )

    selected = recording.selected_path_steps(spec, path)

    assert [step["id"] for step in selected] == ["s01", "t01", "t02"]


@pytest.mark.parametrize("forged_response", ["web-firewall", "unknown-response"])
def test_block_proof_refuses_a_response_not_declared_for_that_exact_step(
    forged_response: str,
) -> None:
    spec, path = turn_case(
        source="s02",
        declared=["ssh-account", "fail2ban-sshd"],
        response=forged_response,
    )

    with pytest.raises(ValueError, match="blocked step 's02' has no closed positive proof"):
        recording.selected_path_steps(spec, path)


@pytest.mark.parametrize(
    "declared",
    [
        [],
        ["fail2ban-sshd", "fail2ban-sshd"],
        ["fail2ban-sshd", "unknown-response"],
    ],
)
def test_path_edge_refuses_an_empty_duplicate_or_unknown_response_candidate_list(
    declared: list[str],
) -> None:
    spec, path = turn_case(
        source="s01",
        declared=declared,
        response="fail2ban-sshd",
    )

    with pytest.raises(ValueError, match="blocked path edge without a closed response source"):
        recording.selected_path_steps(spec, path)


def test_internal_candidate_tuple_keeps_the_same_closed_membership_contract() -> None:
    spec, path = turn_case(
        source="s02",
        declared=("ssh-account", "fail2ban-sshd"),
        response="fail2ban-sshd",
    )

    assert [step["id"] for step in recording.selected_path_steps(spec, path)] == [
        "s01",
        "s02",
        "t01",
        "t02",
    ]


@pytest.mark.parametrize(
    "unsupported_claim",
    [
        {"mode": "fail2ban", "exit_code": 255},
        {"effect": "absent"},
    ],
)
def test_mode_nonzero_exit_or_absent_effect_cannot_replace_positive_response_proof(
    unsupported_claim: dict,
) -> None:
    spec, path = turn_case(
        source="s01",
        declared="fail2ban-sshd",
        response="fail2ban-sshd",
    )
    forged = copy.deepcopy(path)
    source = forged["steps"][0]
    source.pop("block")
    source.update(unsupported_claim)

    with pytest.raises(ValueError, match="blocked step 's01' has no closed positive proof"):
        recording.selected_path_steps(spec, forged)


def test_exact_terminal_waf_stop_is_the_only_unverified_race_recording_path(tmp_path: Path) -> None:
    manifest, path, scored, declared = terminal_waf_case(tmp_path)

    assert (
        recording.terminal_waf_recording(tmp_path, manifest, path, scored, declared, WAF_GOAL_AFTER) is True
    )
    assert scored["clock"]["agree"] is False
    assert scored["race"]["result"] is False

    (tmp_path / score.EVENTS_FILE).unlink()
    assert (
        recording.terminal_waf_recording(tmp_path, manifest, path, scored, declared, WAF_GOAL_AFTER) is True
    )


def test_terminal_waf_recording_does_not_treat_copy_or_manager_lag_as_block_proof(
    tmp_path: Path,
) -> None:
    manifest, path, scored, declared = terminal_waf_case(tmp_path)
    path["goal"]["why"] = "goal copy changed"
    scored["race"]["not reached"] = "goal-state copy changed"
    scored["race"]["says"] = "race copy changed"
    scored["clock"]["manager's time against the line's"]["earlier than the line"] = 7

    assert (
        recording.terminal_waf_recording(tmp_path, manifest, path, scored, declared, WAF_GOAL_AFTER) is True
    )


def built_terminal_waf_recording(tmp_path: Path) -> tuple[dict, dict]:
    receipt, path, scored, _ = terminal_waf_case(tmp_path)
    manifest = recording_manifest()
    spec = range_spec.read(manifest["spec"]["text"])
    shop = next(route for route in spec["path"]["routes"] if route["name"] == "shop")
    declared = shop["steps"][0]
    invocation = sqlmap_step.parse(declared["tool"], declared["args"])
    record = path["steps"][0]
    record.update(
        {
            "account": declared["account"],
            "workdir": declared["workdir"],
            "name": declared["name"],
            "plain": declared["plain"],
            "args": declared["args"],
            "timeout": declared["timeout"],
            "cleanup": declared["cleanup"],
            "expect": declared["expect"],
            "argv": list(invocation.published_argv),
            "launch_argv": list(invocation.launch_argv),
            "launcher": {"host": "attacker", "account": "root"},
        }
    )
    path["planned"] = [step["id"] for step in shop["steps"]]
    scored.update({"alert_level": 12, "notes": [], "events": {}})
    judged_step = {
        "id": "t01",
        "visibility": "telemetry only",
        "outcome": "stopped",
        "events": 1,
        "events by tie": {"address": 1},
        "lines tied by address alone": [],
        "coincident events": 0,
        "rules": [],
        "first_alert": None,
    }
    ordinary = {
        "scored": True,
        "not scored": None,
        "minutes": 1,
        "events": 0,
        "matches": [],
        "false alerts": 0,
    }
    manifest.update(
        {
            "result": "sealed",
            "exit_code": 0,
            "teardown_complete": True,
            "path": path,
            "containers": receipt["containers"],
            "web_firewall": receipt["web_firewall"],
            "packet_capture": {"hosts": {}, "delivery_gap": False, "delivery_findings": []},
            "ecs": {},
        }
    )
    manifest["defense"].update({"agents": ["web"], "manager": "manager"})
    manifest["score"] = {
        "defenses named": True,
        "defenses": [
            {
                "id": "wazuh-stock",
                "name": "Wazuh with its stock rules",
                "sensors": ["wazuh-agent-web"],
                "rules": ["wazuh"],
                "detectors": ["pinned"],
                "judged": True,
                "steps": [judged_step],
                "outcomes": scored["outcomes"],
                "race": scored["race"],
                "ordinary": ordinary,
                "alerts on the engine's work and unattributed events": [],
            }
        ],
        "rule sets": {},
        "path": scored,
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    manager = tmp_path / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs"
    manager.mkdir(parents=True)
    (manager / "ossec.log").write_text("Total rules enabled: '100'\n", encoding="utf-8")
    dpkg = tmp_path / "raw" / "hosts" / "web" / "var" / "log" / "dpkg.log"
    dpkg.write_text("2026-12-01 00:00:00 install snoopy:amd64 <none> 2.5.1-1\n", encoding="utf-8")

    made = recording.build(tmp_path)

    return made, manifest


@pytest.mark.app_recording_interop
def test_terminal_waf_stop_builds_and_strictly_validates_without_race_seconds(tmp_path: Path) -> None:
    made, manifest = built_terminal_waf_recording(tmp_path)

    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made
    assert made["steps"][0]["id"] == "t01"
    assert made["steps"][0]["happened"]["answer"] == "blocked"
    assert made["steps"][0]["outcome"] == "stopped"
    assert "turn" not in made["steps"][0]
    assert made["score"]["stopped"] == 1
    assert made["source"]["setup"]["time_comparison"] == "unverified"
    assert recording.TERMINAL_WAF_TIMING_NOTE in made["notes"]
    for view in [made, *made["defenses"]]:
        assert "first_alert_seconds" not in view["score"]
        assert "goal_seconds" not in view["score"]

    manifest["score"]["path"]["race"]["result"] = 1
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="race is not a result"):
        recording.build(tmp_path)


@pytest.mark.app_recording_interop
@pytest.mark.parametrize(
    ("where", "field"),
    [("top", "first_alert_seconds"), ("defense", "goal_seconds")],
)
def test_app_refuses_race_seconds_when_time_comparison_is_unverified(
    tmp_path: Path, where: str, field: str
) -> None:
    made, _ = built_terminal_waf_recording(tmp_path)
    score_view = made["score"] if where == "top" else made["defenses"][0]["score"]
    score_view[field] = 0.001
    app_recordings = importlib.import_module("bluefire.recordings")

    with pytest.raises(app_recordings.RecordingError) as refused:
        app_recordings.validate_recording(made)

    assert any(
        field in problem and "cross-clock timing is unverified" in problem
        for problem in refused.value.problems
    )


@pytest.mark.app_recording_interop
@pytest.mark.parametrize("change", ["not-blocked", "not-stopped", "turn", "extra-step"])
def test_app_limits_unverified_timing_to_one_terminal_blocked_stopped_step(
    tmp_path: Path, change: str
) -> None:
    made, _ = built_terminal_waf_recording(tmp_path)
    terminal = made["steps"][0]
    if change == "not-blocked":
        terminal["happened"]["answer"] = "attempted without effect"
    elif change == "not-stopped":
        terminal["outcome"] = "seen"
    elif change == "turn":
        terminal["turn"] = {"outcome": "blocked", "to_step": "t01"}
    else:
        follower = copy.deepcopy(terminal)
        follower.update({"id": "t02", "order": 2})
        follower.pop("turn", None)
        made["steps"].append(follower)
    app_recordings = importlib.import_module("bluefire.recordings")

    with pytest.raises(app_recordings.RecordingError) as refused:
        app_recordings.validate_recording(made)

    assert any(
        "can be unverified only for one terminal blocked and stopped step with no turn" in problem
        for problem in refused.value.problems
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda manifest, path, scored, declared: path["steps"][0].pop("block"),
        lambda manifest, path, scored, declared: path["steps"][0]["block"].update({"evidence": []}),
        lambda manifest, path, scored, declared: path["steps"][0]["block"]["evidence"][0].update(
            {"status": 200}
        ),
        lambda manifest, path, scored, declared: path["steps"][0].update(
            {"turn": {"outcome": "blocked", "to_step": "s01"}}
        ),
        lambda manifest, path, scored, declared: path["steps"].append(
            {"id": "t02", "happened": "took effect"}
        ),
        lambda manifest, path, scored, declared: path["goal"].update({"passed": True}),
        lambda manifest, path, scored, declared: path["goal"].pop("passed"),
        lambda manifest, path, scored, declared: path["goal"].pop("after"),
        lambda manifest, path, scored, declared: path["goal"].update({"after": "garbage"}),
        lambda manifest, path, scored, declared: path["goal"].update({"after": "s11"}),
        lambda manifest, path, scored, declared: manifest["web_firewall"].pop("error"),
        lambda manifest, path, scored, declared: manifest["web_firewall"]["path_window"].pop("error"),
        lambda manifest, path, scored, declared: path["steps"][0].update({"time_source": "engine"}),
        lambda manifest, path, scored, declared: scored["steps"][0].update({"outcome": "seen"}),
        lambda manifest, path, scored, declared: scored["steps"][0].update(
            {"started": iso_ns(T01_STARTED_NS + 1_000_000)}
        ),
        lambda manifest, path, scored, declared: scored["clock"].update({"outside their step": 1}),
        lambda manifest, path, scored, declared: scored["clock"].update(
            {"response auth lines without exact raw and archive match": 1}
        ),
        lambda manifest, path, scored, declared: scored["clock"].update(
            {"steps on the engine's clock": ["t01"]}
        ),
        lambda manifest, path, scored, declared: scored["race"].update({"result": 1}),
    ],
    ids=[
        "unreached-without-block",
        "empty-block-evidence",
        "changed-waf-status",
        "route-turn",
        "continued-prefix",
        "fabricated-goal",
        "missing-goal-passed-sentinel",
        "missing-goal-after",
        "unknown-goal-after",
        "wrong-route-goal-after",
        "missing-firewall-error-sentinel",
        "missing-window-error-sentinel",
        "engine-timed-step",
        "score-outcome-mismatch",
        "score-time-mismatch",
        "clock-outside",
        "missing-response-proof",
        "engine-clock-contradiction",
        "truthy-non-bool-race-result",
    ],
)
def test_terminal_waf_recording_refuses_any_path_or_score_relaxation(tmp_path: Path, change) -> None:
    manifest, path, scored, declared = terminal_waf_case(tmp_path)
    change(manifest, path, scored, declared)

    assert (
        recording.terminal_waf_recording(tmp_path, manifest, path, scored, declared, WAF_GOAL_AFTER) is False
    )


@pytest.mark.parametrize(
    "target",
    ["audit", "raw-error", "missing-start-receipt", "changed-end-receipt", "cursor-event"],
)
def test_terminal_waf_recording_refuses_mutated_retained_receipts(tmp_path: Path, target: str) -> None:
    manifest, path, scored, declared = terminal_waf_case(tmp_path)
    if target == "audit":
        audit = tmp_path / manifest["web_firewall"]["audit"]["raw_file"]
        audit.write_bytes(audit.read_bytes().replace(WAF_TRANSACTION_ID.encode(), b"f" * 32, 1))
    elif target == "raw-error":
        error = tmp_path / "raw" / "hosts" / WAF_TARGET / "var" / "log" / "nginx" / "error.log"
        error.write_text(waf_error_line("f" * 32) + "\n", encoding="utf-8")
    elif target == "missing-start-receipt":
        manifest["web_firewall"]["path_window"].pop("start_receipt")
    elif target == "changed-end-receipt":
        manifest["web_firewall"]["path_window"]["end_receipt"]["die"] += 1
    else:  # cursor-event
        events = recording.lines(tmp_path / "docker-events.ndjson")
        events[0]["Action"] = "exec_start: bash -c true"
        ecs.write(tmp_path / "docker-events.ndjson", events)

    assert (
        recording.terminal_waf_recording(tmp_path, manifest, path, scored, declared, WAF_GOAL_AFTER) is False
    )
