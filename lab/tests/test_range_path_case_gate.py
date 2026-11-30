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


def blocked(
    identifier: str,
    *,
    prerequisite_passed: bool,
    turn: bool = False,
    response: str = "fail2ban-sshd",
) -> dict:
    found = step(identifier, "blocked")
    found.update(
        {
            "prereq_passed": prerequisite_passed,
            "exit_code": 255,
            "check": {"result": "fail"},
            "block": {
                "response": response,
                "result": "pass",
                "basis": "retained stock-jail evidence",
                "evidence": [{"response_id": response, "step": identifier}],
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


@pytest.mark.parametrize(
    ("case", "route", "identifiers"),
    [
        ("ssh-waf-pl1", "ssh", gate.SSH),
        ("ssh-waf-pl2", "ssh", gate.SSH),
        ("shop-waf-pl1", "shop", gate.SHOP),
        ("shop-waf-pl2", "shop", gate.SHOP),
    ],
)
def test_truthful_waf_no_stop_route_is_accepted(case: str, route: str, identifiers: tuple[str, ...]) -> None:
    document = manifest(
        route,
        list(identifiers),
        [step(identifier) for identifier in identifiers],
        [],
        {"passed": True, "after": identifiers[-1]},
    )

    gate.validate(case, document)


@pytest.mark.parametrize("case", ["shop-waf-pl1", "shop-waf-pl2"])
def test_proved_terminal_waf_shop_entry_stop_is_accepted_by_both_gates(case: str) -> None:
    entry = blocked("t01", prerequisite_passed=True, response="web-firewall")
    document = manifest(
        "shop",
        list(gate.SHOP),
        [entry],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    gate.validate(case, document)
    gate.transports(case, document)


def test_waf_shop_entry_stop_cannot_continue() -> None:
    entry = blocked("t01", prerequisite_passed=True, response="web-firewall")
    document = manifest(
        "shop",
        list(gate.SHOP),
        [entry, step("t02")],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError, match="continued beyond"):
        gate.validate("shop-waf-pl2", document)


def test_ssh_waf_case_cannot_claim_a_web_firewall_stop() -> None:
    entry = blocked("s01", prerequisite_passed=True, response="web-firewall")
    document = manifest(
        "ssh",
        list(gate.SSH),
        [entry],
        [],
        {"passed": None, "after": "s10", "why": "s01 was blocked"},
    )

    with pytest.raises(ValueError, match="impossible web-firewall stop"):
        gate.validate("ssh-waf-pl1", document)


def test_waf_no_stop_rejects_an_inconclusive_step() -> None:
    document = manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )
    document["path"]["steps"][3]["happened"] = "failed"

    with pytest.raises(ValueError, match="unattempted or inconclusive"):
        gate.validate("shop-waf-pl1", document)


@pytest.mark.parametrize("case", ["shop-open", "shop-fail2ban"])
def test_legacy_shop_cases_cannot_use_the_waf_transport_exception(case: str) -> None:
    entry = blocked("t01", prerequisite_passed=True, response="web-firewall")
    document = manifest(
        "shop",
        list(gate.SHOP),
        [entry],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError, match="entry door did not take effect"):
        gate.transports(case, document)


@pytest.mark.parametrize("change", ["response", "tool"])
def test_waf_transport_rejects_a_forged_entry_stop(change: str) -> None:
    entry = blocked("t01", prerequisite_passed=True, response="web-firewall")
    if change == "response":
        entry["block"]["response"] = "fail2ban-sshd"
    else:
        del entry["tool"]
    document = manifest(
        "shop",
        list(gate.SHOP),
        [entry],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError):
        gate.transports("shop-waf-pl2", document)
