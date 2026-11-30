from __future__ import annotations

from copy import deepcopy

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


def manifest(route: str, planned: list[str], steps: list[dict], turns: list[dict], goal: dict) -> dict:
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


def test_shop_prerequisite_ban_is_a_valid_measured_stop() -> None:
    stop_index = gate.SHOP.index("t09")
    steps = [step(identifier) for identifier in gate.SHOP[:stop_index]]
    steps.append(blocked("t09", prerequisite_passed=False))
    document = manifest(
        "shop",
        list(gate.SHOP),
        steps,
        [],
        {"passed": None, "after": "t10", "why": "t09 was blocked"},
    )

    gate.validate("shop-fail2ban", document)


def test_truthful_full_route_no_ban_is_accepted() -> None:
    document = manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )

    gate.validate("shop-fail2ban", document)


def test_no_ban_route_rejects_an_inconclusive_step() -> None:
    document = manifest(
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
    document = manifest(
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
    document = manifest(
        "ssh",
        list(gate.SSH[:2] + gate.SHOP),
        [step("s01"), existing, step("t01")],
        [deepcopy(gate.TURN)],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError, match="did not meet its prerequisites"):
        gate.validate("both-guards", document)
