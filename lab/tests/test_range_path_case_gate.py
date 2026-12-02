"""What the hosted per-case check accepts: each case's possible outcomes, and nothing made up."""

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
                "at": "web",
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


def a_manifest(
    route: str,
    planned: list[str],
    steps: list[dict],
    turns: list[dict],
    goal: dict,
) -> dict:
    return {
        "result": "sealed",
        "containers": {"attacker": {"addresses": {"edge": "172.18.0.1"}}},
        "path": {
            "route": route,
            "stopped": None,
            "planned": planned,
            "steps": steps,
            "turns": turns,
            "goal": goal,
        },
    }


def stopped_guessing() -> dict:
    """s01 as a run under stock fail2ban records it: ended by the lab's limit, stopped at web."""

    return {
        "id": "s01",
        "host": "attacker",
        "happened": "blocked",
        "prereq_passed": True,
        "stopped_by_timeout": True,
        "exit_code": 137,
        "check": {"result": "fail"},
        "turn": {"outcome": "blocked", "to_step": "t01"},
        "block": {
            "response": "fail2ban-sshd",
            "at": "web",
            "result": "pass",
            "basis": "fail2ban's own log shows it banned the attacker's address during the guessing",
            "evidence": [
                {
                    "response_id": "fail2ban-sshd",
                    "step": "s01",
                    "ticket": {"before_banned": False, "after_banned": True},
                    "journal": {"records": 20, "failed_records": 10, "accepted_records": 0},
                    "fail2ban": {"ban_records": 1},
                    "effect": {"attacker_tcp22": "denied", "control_tcp22": "connected"},
                    "ssh_denial": {
                        "phase": "step",
                        "reason": "connection-refused",
                        "refused_connections": 231,
                    },
                }
            ],
        },
    }


S01_TURN = {
    "from_step": "s01",
    "outcome": "blocked",
    "to_step": "t01",
    "from_route": "ssh",
    "to_route": "shop",
}


def ssh_fail2ban_manifest(*, second_stop: str | None = "t02") -> dict:
    """The guessing stopped at s01, then the shop route: to a refused SSH step, or to its goal."""

    shop = list(gate.SHOP) if second_stop is None else list(gate.SHOP[: gate.SHOP.index(second_stop)])
    steps = [stopped_guessing(), {**step("t01"), "host": "attacker"}]
    steps += [transported(step(identifier)) for identifier in shop[1:]]
    if second_stop is None:
        goal = {"passed": True, "after": "t10"}
    else:
        steps.append(transported(blocked(second_stop, prerequisite_passed=True)))
        goal = {"passed": None, "after": "t10", "why": f"not checked because step {second_stop} was blocked"}
    return a_manifest("ssh", ["s01", *gate.SHOP], steps, [dict(S01_TURN)], goal)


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
            "at": "web",
            "result": "pass",
            "basis": "a real stock lock and fresh SSH denial were observed",
            "evidence": [{"kind": "wazuh-account-response"}],
        },
        "launcher": {"host": "attacker", "account": "root"},
        "host": "web",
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


def found_pair() -> dict:
    return {
        "account": "webadmin",
        "entry": 2,
        "refused_before": 1,
        "password_file": "/run/bluefire/found-s01-webadmin.password",
    }


def ssh_account_manifest(*, t03_outcome: str) -> dict:
    expected = list(gate.SSH[:2] + gate.SHOP)
    s02 = proved_step("s02", "webadmin", 255)
    s02["turn"] = {"outcome": "blocked", "to_step": "t01"}
    s02["transport"]["credential"] = {
        "kind": "password-list",
        "path": "/tmp/credstuffuserpass.txt",
        "from_step": "s01",
    }
    steps = [
        {"id": "s01", "happened": "took effect", "found": found_pair()},
        s02,
        {"id": "t01", "happened": "took effect", "tool": "sqlmap"},
        transported(step("t02")),
        t03_step(t03_outcome),
    ]
    if t03_outcome == "blocked":
        goal = {
            "after": "t10",
            "passed": None,
            "why": "not checked because step t03 was blocked by a proved response",
        }
    else:
        steps.extend(transported(step(identifier)) for identifier in gate.SHOP[3:])
        goal = {"after": "t10", "passed": False}
    document = a_manifest("ssh", expected, steps, [dict(gate.TURN)], goal)
    return document


def auth_log(*lines: str) -> str:
    return "".join(f"2026-12-01T18:36:11.000000+00:00 web sshd[9]: {line}\n" for line in lines)


REFUSED = "Failed password for webadmin from 172.18.0.1 port 44886 ssh2"
ACCEPTED = "Accepted password for webadmin from 172.18.0.1 port 44894 ssh2"


def test_the_case_that_raises_wazuh_rules_runs_the_whole_shop_route_as_the_open_one_does() -> None:
    steps = [step("t01"), *(transported(step(identifier)) for identifier in gate.SHOP[1:])]
    manifest = a_manifest("shop", list(gate.SHOP), steps, [], {"passed": True})

    gate.validate("shop-raised-rules", manifest)
    gate.transports("shop-raised-rules", manifest)
    # Its web firewall only watches, so the case switches on no guard.
    gate.guards("shop-raised-rules", {**manifest, "guards": []})

    # Raising a rule stops nothing, so a stop in this case is not its result.
    manifest["path"]["steps"][3] = blocked("t04", prerequisite_passed=True)
    with pytest.raises(ValueError, match="unattempted or inconclusive step"):
        gate.validate("shop-raised-rules", manifest)


def test_shop_prerequisite_ban_is_a_valid_measured_stop() -> None:
    stop_index = gate.SHOP.index("t09")
    steps = [step(identifier) for identifier in gate.SHOP[:stop_index]]
    steps.append(blocked("t09", prerequisite_passed=False))
    document = a_manifest(
        "shop",
        list(gate.SHOP),
        steps,
        [],
        {"passed": None, "after": "t10", "why": "t09 was blocked"},
    )

    gate.validate("shop-fail2ban", document)


def test_truthful_full_route_no_ban_is_accepted() -> None:
    document = a_manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )

    gate.validate("shop-fail2ban", document)


@pytest.mark.parametrize(
    "second_stop", ["t02", "t05a", None], ids=["refused-at-t02", "refused-later", "goal"]
)
def test_the_guessing_stopped_at_s01_turns_to_the_shop_whatever_the_ban_then_allows(
    second_stop: str | None,
) -> None:
    document = ssh_fail2ban_manifest(second_stop=second_stop)

    # Whether the shop route's SSH steps come while the ban holds is a matter of time: both are results.
    gate.validate("ssh-fail2ban", document)
    gate.transports("ssh-fail2ban", document, auth_log())
    assert document["path"]["steps"][0]["stopped_by_timeout"] is True


WAITING = {"phase": "step", "reason": "ended-by-time-limit", "refused_connections": 0}


def test_a_guessing_left_waiting_until_the_time_limit_is_the_same_stop_at_s01() -> None:
    # The ban began while a connection of the test was open: its output holds no refusal.
    document = ssh_fail2ban_manifest()
    document["path"]["steps"][0]["block"]["evidence"][0]["ssh_denial"] = dict(WAITING)

    gate.validate("ssh-fail2ban", document)

    ended_by_itself = ssh_fail2ban_manifest()
    ended_by_itself["path"]["steps"][0]["block"]["evidence"][0]["ssh_denial"] = dict(WAITING)
    ended_by_itself["path"]["steps"][0]["stopped_by_timeout"] = False
    with pytest.raises(ValueError, match="neither a refused connection"):
        gate.validate("ssh-fail2ban", ended_by_itself)
    answered = ssh_fail2ban_manifest()
    answered["path"]["steps"][0]["block"]["evidence"][0]["ssh_denial"] = dict(WAITING)
    answered["path"]["steps"][0]["block"]["evidence"][0]["effect"]["attacker_tcp22"] = "connected"
    with pytest.raises(ValueError, match="neither a refused connection"):
        gate.validate("ssh-fail2ban", answered)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (lambda s01: s01.update(happened="attempted without effect"), "did not stop the password guessing"),
        (lambda s01: s01["block"].update(at="build"), "does not name web"),
        (lambda s01: s01["block"].pop("at"), "does not name web"),
        (
            lambda s01: s01["block"]["evidence"][0]["ssh_denial"].pop("refused_connections"),
            "neither a refused connection",
        ),
        (lambda s01: s01["block"]["evidence"][0]["ticket"].update(after_banned=False), "hold to its end"),
        (lambda s01: s01["block"]["evidence"][0]["ticket"].update(before_banned=True), "did not begin"),
        (lambda s01: s01["block"]["evidence"][0]["journal"].update(accepted_records=1), "accepted a login"),
        (lambda s01: s01["block"]["evidence"][0]["fail2ban"].update(ban_records=0), "holds no ban"),
        (lambda s01: s01.pop("turn"), "no exact turn"),
    ],
    ids=[
        "not-blocked",
        "at-build",
        "no-at",
        "no-refusals",
        "ban-ended",
        "ban-older",
        "accepted",
        "no-ban",
        "no-turn",
    ],
)
def test_a_stop_at_s01_needs_the_jails_ban_the_tests_refusals_and_no_accepted_login(change, why: str) -> None:
    document = ssh_fail2ban_manifest()
    change(document["path"]["steps"][0])

    with pytest.raises(ValueError, match=why):
        gate.validate("ssh-fail2ban", document)


def test_the_shop_route_after_the_turn_cannot_skip_steps_or_go_on_after_its_stop() -> None:
    skipped = ssh_fail2ban_manifest(second_stop=None)
    del skipped["path"]["steps"][4]
    with pytest.raises(ValueError, match="did not execute all its steps"):
        gate.validate("ssh-fail2ban", skipped)

    went_on = ssh_fail2ban_manifest(second_stop="t02")
    went_on["path"]["steps"].append(transported(step("t03")))
    with pytest.raises(ValueError, match="continued after its stop"):
        gate.validate("ssh-fail2ban", went_on)

    closed_door = ssh_fail2ban_manifest()
    closed_door["path"]["steps"][1]["happened"] = "attempted without effect"
    with pytest.raises(ValueError, match="sqlmap did not open the shop door"):
        gate.validate("ssh-fail2ban", closed_door)


def test_no_ban_route_rejects_an_inconclusive_step() -> None:
    document = a_manifest(
        "shop",
        list(gate.SHOP),
        [step(identifier) for identifier in gate.SHOP],
        [],
        {"passed": True, "after": "t10"},
    )
    document["path"]["steps"][4]["happened"] = "failed"

    with pytest.raises(ValueError, match="unattempted or inconclusive"):
        gate.validate("shop-fail2ban", document)


def test_existing_guarded_case_still_requires_successful_prerequisites() -> None:
    existing = blocked("s02", prerequisite_passed=False, turn=True)
    existing["block"]["response"] = "ssh-account"
    document = a_manifest(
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
    document = a_manifest(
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
    document = a_manifest(
        "shop",
        list(gate.SHOP),
        [entry],
        [],
        {"passed": None, "after": "t10", "why": "t01 was blocked"},
    )

    gate.validate(case, document)
    gate.transports(case, document)

    entry["block"].pop("at")
    with pytest.raises(ValueError, match="does not name web"):
        gate.validate(case, document)


def test_waf_shop_entry_stop_cannot_continue() -> None:
    entry = blocked("t01", prerequisite_passed=True, response="web-firewall")
    document = a_manifest(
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
    document = a_manifest(
        "ssh",
        list(gate.SSH),
        [entry],
        [],
        {"passed": None, "after": "s10", "why": "s01 was blocked"},
    )

    with pytest.raises(ValueError, match="impossible web-firewall stop"):
        gate.validate("ssh-waf-pl1", document)


def test_waf_no_stop_rejects_an_inconclusive_step() -> None:
    document = a_manifest(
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
    document = a_manifest(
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
    document = a_manifest(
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

    guessed_again = copy.deepcopy(document)
    guessed_again["path"]["steps"][1]["exit_code"] = 5
    with pytest.raises(ValueError, match="one-password SSH refusal exit"):
        gate.validate("ssh-account", guessed_again)


def test_t03_no_stop_result_can_continue_with_a_real_negative_goal() -> None:
    document = ssh_account_manifest(t03_outcome="attempted without effect")

    gate.validate("ssh-account", document)

    wrong_credential = copy.deepcopy(document)
    wrong_credential["path"]["steps"][4]["transport"]["credential"]["from_step"] = "t02"
    with pytest.raises(ValueError, match="one password produced by t01"):
        gate.validate("ssh-account", wrong_credential)


def test_the_steps_after_the_guessing_logged_in_with_its_found_pair_and_no_wrong_try() -> None:
    steps = [{**step("s01"), "found": found_pair()}]
    steps += [transported(step(identifier)) for identifier in gate.SSH[1:]]
    document = a_manifest("ssh", list(gate.SSH), steps, [], {"passed": True, "after": "s10"})
    # s01's own list refuses one password for webadmin before the one that works; later logins all work.
    log = auth_log(REFUSED, ACCEPTED, ACCEPTED, ACCEPTED)

    gate.transports("ssh-open", document)
    gate.transports("ssh-open", document, log)

    with pytest.raises(ValueError, match="a later step tried a wrong password"):
        gate.transports("ssh-open", document, auth_log(REFUSED, ACCEPTED, REFUSED, ACCEPTED))
    document["path"]["steps"][0]["found"] = {"error": "the target's log holds 0 accepted passwords"}
    with pytest.raises(ValueError, match="no pair that s01 found"):
        gate.transports("ssh-open", document, log)


def test_the_one_login_that_the_account_lock_refused_is_not_a_wrong_try() -> None:
    document = ssh_account_manifest(t03_outcome="blocked")

    gate.transports("ssh-account", document, auth_log(REFUSED, ACCEPTED, REFUSED))

    with pytest.raises(ValueError, match="a later step tried a wrong password"):
        gate.transports("ssh-account", document, auth_log(REFUSED, ACCEPTED, REFUSED, REFUSED))


def a_guard(identifier: str, *, stock: bool, plain: str, tried: int = 23, refused: int = 0) -> dict:
    return {
        "id": identifier,
        "name": f"the guard {identifier}",
        "kind": gate.KINDS[identifier],
        "host": "web",
        "plain": plain,
        "stock": stock,
        "cost": {
            "plain": f"{refused} of the {tried} ordinary logins were refused.",
            "ordinary": [{"what": "SSH logins from the staff machine", "tried": tried, "refused": refused}],
        },
    }


def test_each_case_has_exactly_its_guards_each_with_a_measured_cost() -> None:
    fail2ban = a_guard("fail2ban-sshd", stock=True, plain="Bans an address; stock settings.", refused=5)
    document = ssh_fail2ban_manifest()
    document["guards"] = [fail2ban]

    gate.guards("ssh-fail2ban", document)
    gate.guards("ssh-open", {"guards": []})

    with pytest.raises(ValueError, match="differs from the case's guards"):
        gate.guards("ssh-open", document)
    with pytest.raises(ValueError, match="differs from the case's guards"):
        gate.guards("ssh-fail2ban", {"guards": []})

    for change, why in (
        (lambda guard: guard["cost"].update(ordinary=[]), "was not measured"),
        (lambda guard: guard["cost"]["ordinary"][0].update(tried=0), "without real counts"),
        (lambda guard: guard["cost"]["ordinary"][0].update(refused=24), "without real counts"),
        (lambda guard: guard["cost"]["ordinary"][0].update(jobs=[]), "without real counts"),
        (lambda guard: guard.update(note="more"), "exactly the declared keys"),
        (lambda guard: guard.update(stock=False), "stock settings"),
        (lambda guard: guard.update(plain="Bans an address."), "stock flag differ"),
        (lambda guard: guard.update(kind="lock"), "another kind or host"),
    ):
        changed = copy.deepcopy(document)
        change(changed["guards"][0])
        with pytest.raises(ValueError, match=why):
            gate.guards("ssh-fail2ban", changed)

    stopped_elsewhere = copy.deepcopy(document)
    stopped_elsewhere["path"]["steps"][-1]["block"]["at"] = "build"
    with pytest.raises(ValueError, match="does not name a switched-on guard and web"):
        gate.guards("ssh-fail2ban", stopped_elsewhere)


@pytest.mark.parametrize(("level", "stock"), [(1, True), (2, False)])
def test_a_firewall_is_stock_only_at_the_rule_sets_own_level(level: int, stock: bool) -> None:
    plain = "Refuses attacks; stock settings (paranoia level 1)." if stock else "Refuses attacks at level 2."
    lock = a_guard("ssh-account", stock=False, plain="Locks an account on Wazuh's stock rule 40112.")
    firewall = a_guard("web-firewall", stock=stock, plain=plain, tried=71)
    document = {"web_firewall": {"paranoia_level": level}, "guards": [firewall]}

    gate.guards(f"shop-waf-pl{level}", document)
    if stock:
        gate.guards("both-guards", {**document, "guards": [lock, firewall]})

    firewall["stock"] = not stock
    with pytest.raises(ValueError, match="stock settings"):
        gate.guards(f"shop-waf-pl{level}", document)
