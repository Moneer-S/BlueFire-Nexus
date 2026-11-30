"""Exact hosted path outcomes for the second SSH-account door."""

import copy

import pytest
import range_path_case as path_gate


def proved_step(identifier: str, account: str, exit_code: int) -> dict:
    return {
        "id": identifier,
        "happened": "blocked",
        "prereq_passed": True,
        "stopped_by_timeout": False,
        "exit_code": exit_code,
        "check": {"result": "fail"},
        "block": {
            "response": "ssh-account",
            "result": "pass",
            "basis": "a real stock lock and fresh SSH denial were observed",
            "evidence": [{"kind": "wazuh-account-response"}],
        },
        "launcher": {"host": "attacker", "account": "root"},
        "transport": {
            "kind": "ssh",
            "hops": [{"source": "attacker", "target": "web", "account": account}],
        },
    }


def t03_step(outcome: str) -> dict:
    step = proved_step("t03", "release-manager", 255)
    step["happened"] = outcome
    step["transport"]["credential"] = {
        "kind": "password",
        "path": "/run/bluefire/release-manager.password",
        "from_step": "t01",
    }
    if outcome != "blocked":
        # A refused command exit alone is not a block. The exact negative proof
        # leaves the measured path free to continue.
        step["block"]["result"] = "fail"
        step["block"]["basis"] = "no fresh denial was observed after the response cursor"
        step["block"]["evidence"] = []
    return step


def manifest(*, t03_outcome: str) -> dict:
    expected = list(path_gate.SSH[:2] + path_gate.SHOP)
    s02 = proved_step("s02", "webadmin", 5)
    s02["turn"] = {"outcome": "blocked", "to_step": "t01"}
    s02["transport"]["credential"] = {
        "kind": "password-list",
        "path": "/tmp/credstuffuserpass.txt",
        "from_step": "s01",
    }
    steps = [
        {"id": "s01", "happened": "took effect"},
        s02,
        {"id": "t01", "happened": "took effect", "tool": "sqlmap"},
        {"id": "t02", "happened": "took effect"},
        t03_step(t03_outcome),
    ]
    if t03_outcome == "blocked":
        goal = {
            "after": "t10",
            "passed": None,
            "why": "not checked because step t03 was blocked by a proved response",
        }
    else:
        steps.extend({"id": identifier, "happened": "took effect"} for identifier in path_gate.SHOP[3:])
        goal = {"after": "t10", "passed": False}
    return {
        "result": "sealed",
        "path": {
            "route": "ssh",
            "stopped": None,
            "planned": expected,
            "turns": [dict(path_gate.TURN)],
            "steps": steps,
            "goal": goal,
        },
    }


def test_t03_positive_proof_terminal_stops_the_exact_shop_prefix() -> None:
    document = manifest(t03_outcome="blocked")

    path_gate.validate("ssh-account", document)

    exit_only = copy.deepcopy(document)
    exit_only["path"]["steps"][4]["block"]["result"] = "fail"
    with pytest.raises(ValueError, match="passing response proof"):
        path_gate.validate("ssh-account", exit_only)


def test_t03_no_stop_result_can_continue_with_a_real_negative_goal() -> None:
    document = manifest(t03_outcome="attempted without effect")

    path_gate.validate("ssh-account", document)

    wrong_credential = copy.deepcopy(document)
    wrong_credential["path"]["steps"][4]["transport"]["credential"]["from_step"] = "t02"
    with pytest.raises(ValueError, match="one password produced by t01"):
        path_gate.validate("ssh-account", wrong_credential)
