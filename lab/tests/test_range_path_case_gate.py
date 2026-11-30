"""Exact hosted path outcomes for stock fail2ban and the second SSH-account door."""

from __future__ import annotations

import copy

import pytest
import range_path_case as gate


def step(identifier: str, happened: str = "took effect") -> dict:
    return {
        "id": identifier,
        "happened": happened,
        "prereq_passed": True,
        "stopped_by_timeout": False,
        "exit_code": 0,
        "check": {"result": "pass"},
        "launcher": {"host": "attacker", "account": "root"},
        **({"tool": "sqlmap"} if identifier == "t01" else {}),
    }


def blocked(identifier: str, *, prerequisite_passed: bool, turn: bool = False) -> dict:
    found = step(identifier, "blocked")
    found.update(
        {
            "prereq_passed": prerequisite_passed,
            "exit_code": 255,
            "check": {"result": "fail"},
            "block": {
                "response": "fail2ban-sshd",
                "result": "pass",
                "basis": "retained stock-jail evidence",
                "evidence": [{"response_id": "fail2ban-sshd", "step": identifier}],
            },
        }
    )
    if turn:
        found["turn"] = {"outcome": "blocked", "to_step": "t01"}
    return found


def fail2ban_manifest(
    route: str,
    planned: list[str],
    steps: list[dict],
    turns: list[dict],
    goal: dict,
) -> dict:
    return {
        "result": "sealed",
        "path": {
            "route": route,
            "stopped": None,
            "planned": planned,
            "steps": steps,
            "turns": turns,
            "goal": goal,
        },
    }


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
    found = proved_step("t03", "release-manager", 255)
    found["happened"] = outcome
    found["transport"]["credential"] = {
        "kind": "password",
        "path": "/run/bluefire/release-manager.password",
        "from_step": "t01",
    }
    if outcome != "blocked":
        # A refused command exit alone is not a block. The exact negative proof
        # leaves the measured path free to continue.
        found["block"]["result"] = "fail"
        found["block"]["basis"] = "no fresh denial was observed after the response cursor"
        found["block"]["evidence"] = []
    return found


def ssh_account_manifest(*, t03_outcome: str) -> dict:
    expected = list(gate.SSH[:2] + gate.SHOP)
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
        steps.extend({"id": identifier, "happened": "took effect"} for identifier in gate.SHOP[3:])
        goal = {"after": "t10", "passed": False}
    return {
        "result": "sealed",
        "path": {
            "route": "ssh",
            "stopped": None,
            "planned": expected,
            "turns": [dict(gate.TURN)],
            "steps": steps,
            "goal": goal,
        },
    }


def test_shop_prerequisite_ban_is_a_valid_measured_stop() -> None:
    stop_index = gate.SHOP.index("t09")
    steps = [step(identifier) for identifier in gate.SHOP[:stop_index]]
    steps.append(blocked("t09", prerequisite_passed=False))
    document = fail2ban_manifest(
        "shop",
        list(gate.SHOP),
        steps,
        [],
        {"passed": None, "after": "t10", "why": "t09 was blocked"},
    )

    gate.validate("shop-fail2ban", document)


def test_truthful_full_route_no_ban_is_accepted() -> None:
    document = fail2ban_manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )

    gate.validate("shop-fail2ban", document)


def test_no_ban_route_rejects_an_inconclusive_step() -> None:
    document = fail2ban_manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )
    document["path"]["steps"][4]["happened"] = "failed"

    with pytest.raises(ValueError, match="unattempted or inconclusive"):
        gate.validate("shop-fail2ban", document)


def test_two_ban_route_rejects_an_inconclusive_intermediate_step() -> None:
    first_id = "s03"
    expected = list(gate.SSH[: gate.SSH.index(first_id) + 1] + gate.SHOP)
    steps = [step("s01"), step("s02", "failed"), blocked(first_id, prerequisite_passed=True, turn=True)]
    steps.extend([step("t01"), blocked("t02", prerequisite_passed=True)])
    turn = {
        "from_step": first_id,
        "outcome": "blocked",
        "to_step": "t01",
        "from_route": "ssh",
        "to_route": "shop",
    }
    document = fail2ban_manifest(
        "ssh",
        expected,
        steps,
        [turn],
        {"passed": None, "after": "t10", "why": "t02 was blocked"},
    )

    with pytest.raises(ValueError, match="inconclusive intermediate step"):
        gate.validate("ssh-fail2ban", document)


def test_existing_guarded_case_still_requires_successful_prerequisites() -> None:
    existing = blocked("s02", prerequisite_passed=False, turn=True)
    existing["block"]["response"] = "ssh-account"
    document = fail2ban_manifest(
        "ssh",
        list(gate.SSH[:2] + gate.SHOP),
        [step("s01"), existing, step("t01")],
        [copy.deepcopy(gate.TURN)],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError, match="did not meet its prerequisites"):
        gate.validate("both-guards", document)


def test_t03_positive_proof_terminal_stops_the_exact_shop_prefix() -> None:
    document = ssh_account_manifest(t03_outcome="blocked")

    gate.validate("ssh-account", document)

    exit_only = copy.deepcopy(document)
    exit_only["path"]["steps"][4]["block"]["result"] = "fail"
    with pytest.raises(ValueError, match="passing response proof"):
        gate.validate("ssh-account", exit_only)


def test_t03_no_stop_result_can_continue_with_a_real_negative_goal() -> None:
    document = ssh_account_manifest(t03_outcome="attempted without effect")

    gate.validate("ssh-account", document)

    wrong_credential = copy.deepcopy(document)
    wrong_credential["path"]["steps"][4]["transport"]["credential"]["from_step"] = "t02"
    with pytest.raises(ValueError, match="one password produced by t01"):
        gate.validate("ssh-account", wrong_credential)
