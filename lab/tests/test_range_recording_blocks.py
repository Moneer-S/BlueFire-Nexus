from __future__ import annotations

import copy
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
WAF_SOURCE = "172.18.0.1"
WAF_TARGET = "web"


def iso_ns(value: int) -> str:
    return range_path.iso(value) or ""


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


def test_a_block_record_may_also_name_the_host_where_the_step_was_refused() -> None:
    spec, path = turn_case(source="s01", declared="fail2ban-sshd", response="fail2ban-sshd")
    path["steps"][0]["block"]["at"] = "web"

    assert [step["id"] for step in recording.selected_path_steps(spec, path)] == ["s01", "t01", "t02"]

    path["steps"][0]["block"]["note"] = "a key no block record has"
    with pytest.raises(ValueError, match="blocked step 's01' has no closed positive proof"):
        recording.selected_path_steps(spec, path)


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


def stopped_at_the_first_step(tmp_path: Path) -> dict:
    """The recording of a shop-first run that the web firewall stopped at its first step.

    The step ran on the attacker's machine, which has no agent, so the run holds
    no program start to check the steps' clock by: its race is not a result.
    Every value is made up for the test.
    """

    spec_text = RANGE_ONE.read_text(encoding="utf-8")
    spec = range_spec.read(spec_text)
    pin = spec["tools"][0]
    shop = next(route for route in spec["path"]["routes"] if route["name"] == "shop")
    declared = shop["steps"][0]
    invocation = sqlmap_step.parse(declared["tool"], declared["args"])
    refused = (
        "2026/12/01 03:01:22 [error] 53#53: *61 [client 172.18.0.1] ModSecurity: Access denied with code "
        '403 (phase 2). [id "949110"] [uri "/search.php"], client: 172.18.0.1, host: "web"'
    )
    ecs.write(
        tmp_path / score.EVENTS_FILE,
        [
            {
                "@timestamp": "2026-12-01T03:01:22.000000Z",
                "event": {"id": "archive-1", "kind": "event", "original": refused},
                "message": refused,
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
    ecs.write(
        tmp_path / "docker-events.ndjson",
        [{"timeNano": T01_STARTED_NS - 60_000_000_000}, {"timeNano": T01_ENDED_NS + 60_000_000_000}],
    )
    basis = "a fresh ModSecurity transaction interrupted this attacker-origin request"
    record = {
        "id": "t01",
        "host": "attacker",
        "to": [WAF_TARGET],
        "tool": "sqlmap",
        "account": declared["account"],
        "workdir": declared["workdir"],
        "name": declared["name"],
        "plain": declared["plain"],
        "args": declared["args"],
        "argv": list(invocation.published_argv),
        "launch_argv": list(invocation.launch_argv),
        "launcher": {"host": "attacker", "account": "root"},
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
            "evidence": [{"source_ip": WAF_SOURCE, "status": 403, "interrupted": True}],
        },
    }
    outcomes = {"stopped": 1, "alerted": 0, "seen": 0, "unseen": 0, "no effect": 0, "inconclusive": 0}
    race = {
        "start": record["started"],
        "started by": "t01",
        "result": False,
        "not reached": "the goal was not reached",
        "says": "not a result, the clocks are not shown to agree: no alert; the goal was not reached",
    }
    manifest = {
        "range": "range-one",
        "run_id": "20261201T030000Z-stopped",
        "case": "shop-waf-pl1",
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
        "web_firewall": modsecurity.manifest(WAF_TARGET, modsecurity.BLOCKING),
        "packet_capture": {"hosts": {}, "delivery_gap": False, "delivery_findings": []},
        "ecs": {},
        "path": {
            "route": "shop",
            "planned": [step["id"] for step in shop["steps"]],
            "steps": [record],
            "turns": [],
            "goal": {
                "plain": "build's signing secret reaches inet",
                "after": "t10",
                "passed": None,
                "why": "not checked because step t01 was blocked by a proved response",
            },
        },
        "score": {
            "defenses named": True,
            "defenses": [
                {
                    "id": "wazuh-stock",
                    "name": "Wazuh with its stock rules",
                    "sensors": ["wazuh-agent-web"],
                    "rules": ["wazuh"],
                    "detectors": ["pinned"],
                    "judged": True,
                    "steps": [
                        {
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
                    ],
                    "outcomes": outcomes,
                    "race": race,
                    "ordinary": {
                        "scored": True,
                        "not scored": None,
                        "minutes": 1,
                        "events": 0,
                        "matches": [],
                        "false alerts": 0,
                    },
                    "alerts on the engine's work and unattributed events": [],
                }
            ],
            "rule sets": {},
            "path": {
                "alert_level": 12,
                "notes": [],
                "events": {},
                "steps": [
                    {
                        "id": "t01",
                        "started": record["started"],
                        "ended": record["ended"],
                        "time_source": "daemon",
                        "happened": "blocked",
                        "outcome": "stopped",
                        "first_alert": None,
                    }
                ],
                "outcomes": outcomes,
                "race": race,
                "clock": {
                    "program starts checked": 0,
                    "outside their step": 0,
                    "response auth lines checked": 0,
                    "response auth lines outside their step": 0,
                    "response auth lines without exact raw and archive match": 0,
                    "steps on the engine's clock": [],
                    "agree": False,
                },
            },
        },
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    manager = tmp_path / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs"
    manager.mkdir(parents=True)
    (manager / "ossec.log").write_text("Total rules enabled: '100'\n", encoding="utf-8")
    return recording.build(tmp_path)


def test_a_path_stopped_at_its_first_step_is_recorded_with_what_stopped_it_and_no_time_comparison(
    tmp_path: Path,
) -> None:
    made = stopped_at_the_first_step(tmp_path)

    step = made["steps"][0]
    assert (step["id"], step["stage"], step["happened"]["answer"], step["outcome"]) == (
        "t01",
        "shop",
        "blocked",
        "stopped",
    )
    assert "turn" not in step
    assert step["stopped_by"] == {
        "guard": "web-firewall",
        "plain": "The web firewall answered the request with HTTP 403.",
    }
    assert made["guards"] == [
        {
            "id": "web-firewall",
            "name": "ModSecurity's web firewall on web at paranoia level 1",
            "kind": "firewall",
            "host": "web",
            "plain": "Refuses a request that the OWASP Core Rule Set scores as an attack, at paranoia level 1.",
        }
    ]
    assert made["case"] == {
        "id": "shop-waf-pl1",
        "title": "The shop's door first, with ModSecurity's web firewall on web at paranoia level 1",
        "plain": "The shop's door was tried first, with ModSecurity's web firewall on web at paranoia level 1 "
        "switched on.",
    }
    # The shop's door had eleven steps planned. One ran, and the other ten were never reached.
    assert [entry["id"] for entry in made["plan"]][:2] == ["t01", "t02"] and len(made["plan"]) == 11
    assert all(entry["stage"] == "shop" and entry["title"] for entry in made["plan"])
    assert made["score"]["stopped"] == 1 and made["score"]["goal_reached"] is False
    assert made["defenses"][0]["judged"] == "live"
    # Nothing in the run could show that the steps' clock and the alerts' agree: no race seconds.
    assert made["source"]["setup"]["time_comparison"] == "unverified"
    assert any(
        note.startswith("The steps' times and the alerts' times were not shown to be on one clock")
        for note in made["notes"]
    )
    for view in [made, *made["defenses"]]:
        assert "first_alert_seconds" not in view["score"]
        assert "goal_seconds" not in view["score"]


@pytest.mark.app_recording_interop
def test_app_accepts_an_unverified_recording_and_refuses_race_seconds_in_it(tmp_path: Path) -> None:
    made = stopped_at_the_first_step(tmp_path)
    app_recordings = importlib.import_module("bluefire.recordings")

    assert app_recordings.validate_recording(made) is made

    for where, field in (("top", "first_alert_seconds"), ("defense", "goal_seconds")):
        changed = copy.deepcopy(made)
        (changed["score"] if where == "top" else changed["defenses"][0]["score"])[field] = 0.001
        with pytest.raises(app_recordings.RecordingError) as refused:
            app_recordings.validate_recording(changed)
        assert any(
            field in problem and "cross-clock timing is unverified" in problem
            for problem in refused.value.problems
        )
