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


def transported(record: dict) -> dict:
    identifier = record["id"]
    account = "webadmin" if identifier[0] == "s" else "release-manager"
    if identifier[0] == "s":
        credential = {
            "kind": "password-list",
            "path": "/tmp/credstuffuserpass.txt",
            "from_step": "s01",
        }
    else:
        credential = {
            "kind": "password",
            "path": "/run/bluefire/release-manager.password",
            "from_step": "t01",
        }
    record.update(
        {
            "host": "web",
            "transport": {
                "kind": "ssh",
                "hops": [{"source": "attacker", "target": "web", "account": account}],
                "credential": credential,
            },
        }
    )
    return record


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


def no_effect_ssh_entry() -> dict:
    entry = step("s01", "attempted without effect")
    entry.pop("launcher")
    entry.update(
        {"host": "attacker", "stopped_by_timeout": True, "exit_code": 137, "check": {"result": "fail"}}
    )
    return entry


def fail2ban_step_stop(identifier: str, *, turn: bool = False) -> dict:
    stop = blocked(identifier, prerequisite_passed=True, turn=turn)
    stop["block"]["evidence"][0]["ssh_denial"] = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    return transported(stop)


def hosted_ssh_fail2ban_manifest() -> dict:
    first_stop = "s05a"
    stop_index = gate.SSH.index(first_stop)
    steps = [no_effect_ssh_entry()]
    steps.extend(transported(step(identifier)) for identifier in gate.SSH[1:stop_index])
    steps.append(fail2ban_step_stop(first_stop, turn=True))
    shop_entry = step("t01")
    shop_entry["host"] = "attacker"
    steps.append(shop_entry)
    steps.append(fail2ban_step_stop("t02"))
    turn = {
        "from_step": first_stop,
        "outcome": "blocked",
        "to_step": "t01",
        "from_route": "ssh",
        "to_route": "shop",
    }
    return fail2ban_manifest(
        "ssh",
        list(gate.SSH[: stop_index + 1] + gate.SHOP),
        steps,
        [turn],
        {"passed": None, "after": "t10", "why": "not checked because step t02 was blocked"},
    )


def full_ssh_fail2ban_manifest() -> dict:
    steps = [no_effect_ssh_entry()]
    steps.extend(transported(step(identifier)) for identifier in gate.SSH[1:])
    return fail2ban_manifest(
        "ssh",
        list(gate.SSH),
        steps,
        [],
        {"passed": True, "after": "s10"},
    )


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


def test_the_case_that_raises_wazuh_rules_runs_the_whole_shop_route_as_the_open_one_does() -> None:
    steps = [step("t01"), *(transported(step(identifier)) for identifier in gate.SHOP[1:])]
    manifest = fail2ban_manifest("shop", list(gate.SHOP), steps, [], {"passed": True})

    gate.validate("shop-raised-rules", manifest)
    gate.transports("shop-raised-rules", manifest)

    # Raising a rule stops nothing, so a stop in this case is not its result.
    manifest["path"]["steps"][3] = blocked("t04", prerequisite_passed=True)
    with pytest.raises(ValueError, match="unattempted or inconclusive step"):
        gate.validate("shop-raised-rules", manifest)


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


def test_hosted_later_ssh_stop_proves_the_route_after_a_no_effect_entry() -> None:
    document = hosted_ssh_fail2ban_manifest()

    gate.validate("ssh-fail2ban", document)
    gate.transports("ssh-fail2ban", document)

    steps = document["path"]["steps"]
    assert (steps[0]["stopped_by_timeout"], steps[0]["exit_code"]) == (True, 137)
    assert [item["id"] for item in steps] == ["s01", "s02", "s03", "s04", "s05a", "t01", "t02"]


def test_no_effect_entry_still_requires_the_later_ssh_block_proof() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["steps"][4].pop("block")

    with pytest.raises(ValueError, match="no matching response proof"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="no matching response proof"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_still_requires_the_later_ssh_turn() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["steps"][4].pop("turn")

    with pytest.raises(ValueError, match="first fail2ban stop has no declared turn"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="first fail2ban stop has no declared turn"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_still_requires_the_recorded_path_turn() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["turns"] = []

    with pytest.raises(ValueError, match="SSH stop has no exact turn to the shop route"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="SSH stop has no exact turn to the shop route"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_requires_main_step_denial_evidence_at_the_later_stop() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["steps"][4]["block"]["evidence"][0]["ssh_denial"]["phase"] = "prerequisite"

    with pytest.raises(ValueError, match="s05a has no exact main-step SSH denial evidence"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="s05a has no exact main-step SSH denial evidence"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_does_not_relax_the_intermediate_ssh_prefix() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["steps"][2]["happened"] = "failed"

    with pytest.raises(ValueError, match="inconclusive intermediate step"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="inconclusive intermediate step"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_does_not_relax_the_alternate_shop_entry() -> None:
    document = hosted_ssh_fail2ban_manifest()
    document["path"]["steps"][5]["happened"] = "attempted without effect"

    with pytest.raises(ValueError, match="sqlmap did not test the alternate shop door"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="sqlmap did not test the alternate shop door"):
        gate.transports("ssh-fail2ban", document)


def test_full_ssh_route_can_prove_traversal_after_a_no_effect_entry() -> None:
    document = full_ssh_fail2ban_manifest()

    gate.validate("ssh-fail2ban", document)
    gate.transports("ssh-fail2ban", document)


def test_no_stop_route_does_not_invent_success_without_its_goal() -> None:
    document = full_ssh_fail2ban_manifest()
    document["path"]["goal"]["passed"] = False

    with pytest.raises(ValueError, match="did not reach its route's matching-upload goal"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="did not reach its route's matching-upload goal"):
        gate.transports("ssh-fail2ban", document)


def test_no_stop_route_requires_every_later_ssh_step_to_take_effect() -> None:
    document = full_ssh_fail2ban_manifest()
    document["path"]["steps"][2]["happened"] = "attempted without effect"

    with pytest.raises(ValueError, match="did not prove traversal after s01"):
        gate.validate("ssh-fail2ban", document)
    with pytest.raises(ValueError, match="did not prove traversal after s01"):
        gate.transports("ssh-fail2ban", document)


def test_no_effect_entry_does_not_relax_the_open_ssh_case() -> None:
    document = full_ssh_fail2ban_manifest()

    with pytest.raises(ValueError, match="open route did not enter its first door"):
        gate.validate("ssh-open", document)
    with pytest.raises(ValueError, match="the entry door did not take effect"):
        gate.transports("ssh-open", document)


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
    document = fail2ban_manifest(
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
    document = fail2ban_manifest(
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
    document = fail2ban_manifest(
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
    document = fail2ban_manifest(
        "ssh",
        list(gate.SSH),
        [entry],
        [],
        {"passed": None, "after": "s10", "why": "s01 was blocked"},
    )

    with pytest.raises(ValueError, match="impossible web-firewall stop"):
        gate.validate("ssh-waf-pl1", document)


def test_waf_no_stop_rejects_an_inconclusive_step() -> None:
    document = fail2ban_manifest(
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
    document = fail2ban_manifest(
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
    document = fail2ban_manifest(
        "shop",
        list(gate.SHOP),
        [entry],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    with pytest.raises(ValueError):
        gate.transports("shop-waf-pl2", document)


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
