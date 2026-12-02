"""Check what one hosted sealed range run recorded against what its case can give.

Three checks, each on the run's own manifest: the route the path took and each
stop on it (the default), how the later steps reached web (`--transport`, with
web's own auth log), and each switched-on guard with its cost to ordinary work
(`--guards`). An outcome that depends on when a ban ends is not asserted: the
check accepts each outcome the case can truthfully give.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SSH = ("s01", "s02", "s03", "s04", "s05a", "s05b", "s06", "s07", "s08", "s09", "s10")
SHOP = ("t01", "t02", "t03", "t04", "t05a", "t05b", "t06", "t07", "t08", "t09", "t10")
TURN = {"from_step": "s02", "outcome": "blocked", "to_step": "t01", "from_route": "ssh", "to_route": "shop"}
FAIL2BAN_CASES = {"ssh-fail2ban", "shop-fail2ban"}
WAF_CASES = {"ssh-waf-pl1", "shop-waf-pl1", "ssh-waf-pl2", "shop-waf-pl2"}
SHOP_CASES = {"shop-open", "shop-raised-rules", "shop-fail2ban", "shop-waf-pl1", "shop-waf-pl2"}
# No guard is switched on: the path runs whole. One of them raises two Wazuh rules, which stops nothing.
OPEN_CASES = {"ssh-open", "shop-open", "shop-raised-rules"}
CASES = OPEN_CASES | {"ssh-account", "both-guards"} | FAIL2BAN_CASES | WAF_CASES
# The guards each case switches on, in the manifest's order, and what kind each is.
GUARDS = {
    "ssh-open": [],
    "shop-open": [],
    "shop-raised-rules": [],
    "ssh-account": ["ssh-account"],
    "both-guards": ["ssh-account", "web-firewall"],
    "ssh-fail2ban": ["fail2ban-sshd"],
    "shop-fail2ban": ["fail2ban-sshd"],
    "ssh-waf-pl1": ["web-firewall"],
    "shop-waf-pl1": ["web-firewall"],
    "ssh-waf-pl2": ["web-firewall"],
    "shop-waf-pl2": ["web-firewall"],
}
KINDS = {"ssh-account": "lock", "fail2ban-sshd": "ban", "web-firewall": "firewall"}


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def proved_block(step: dict, response: str) -> None:
    name = step.get("id")
    need(step.get("happened") == "blocked", f"{name} was not blocked")
    need(step.get("prereq_passed") is True, f"{name} did not meet its prerequisites")
    need(step.get("stopped_by_timeout") is False, f"{name} timed out")
    need(isinstance(step.get("exit_code"), int), f"{name} has no published-command exit")
    check = step.get("check")
    need(isinstance(check, dict) and check.get("result") == "fail", f"{name} has no failed effect check")
    block = step.get("block")
    need(
        isinstance(block, dict) and block.get("response") == response,
        f"{name} has no matching response proof",
    )
    need(block.get("result") == "pass", f"{name} has no passing response proof")
    need(block.get("at") == "web", f"{name}'s block does not name web as the host that refused it")
    evidence = block.get("evidence")
    need(
        isinstance(evidence, list) and bool(evidence) and all(isinstance(item, dict) for item in evidence),
        f"{name} has no response evidence",
    )
    need(isinstance(block.get("basis"), str) and bool(block["basis"]), f"{name} has no block basis")
    need(
        step.get("launcher") == {"host": "attacker", "account": "root"},
        f"{name} did not launch from attacker",
    )


def proved_fail2ban_block(step: dict) -> None:
    """Check one proved stock-jail block without inventing prerequisite success."""

    name = step.get("id")
    need(type(step.get("prereq_passed")) is bool, f"{name} has no observed prerequisite result")
    copy = dict(step)
    copy["prereq_passed"] = True
    proved_block(copy, "fail2ban-sshd")


def stopped_guessing(step: dict) -> None:
    """s01, the published guessing test, stopped by fail2ban at web's SSH door.

    The lab's time limit may have ended the test: its connections were refused
    by then. The proof is the jail's own ban that began in the step and still
    held at its end, the test's own refused connections, and no login that web
    accepted from the attacker's address.
    """

    need(
        step.get("id") == "s01" and step.get("happened") == "blocked",
        "fail2ban did not stop the password guessing at s01",
    )
    check = step.get("check")
    need(isinstance(check, dict) and check.get("result") == "fail", "s01 has no failed effect check")
    block = step.get("block")
    need(
        isinstance(block, dict)
        and block.get("response") == "fail2ban-sshd"
        and block.get("result") == "pass"
        and isinstance(block.get("basis"), str)
        and bool(block["basis"]),
        "s01 has no passing fail2ban proof",
    )
    need(block.get("at") == "web", "s01's block does not name web as the host that refused it")
    evidence = block.get("evidence")
    need(
        isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], dict),
        "s01 has no fail2ban evidence",
    )
    effect = evidence[0]
    denial, ticket = effect.get("ssh_denial"), effect.get("ticket")
    # The ban refuses the test's later connections, or leaves the one that was open without an
    # answer until the lab's time limit ends the test. Which of the two is a matter of timing, and
    # both are the same stop.
    refused = denial.get("refused_connections") if isinstance(denial, dict) else None
    need(
        type(refused) is int
        and (
            (denial.get("reason") == "connection-refused" and refused >= 1)
            or (
                denial.get("reason") == "ended-by-time-limit"
                and refused == 0
                and step.get("stopped_by_timeout") is True
                and (effect.get("effect") or {}).get("attacker_tcp22") == "denied"
            )
        ),
        "s01's proof shows neither a refused connection of the guessing test nor its end by the time limit",
    )
    need(
        isinstance(ticket, dict)
        and ticket.get("before_banned") is False
        and ticket.get("after_banned") is True,
        "the ban of the attacker's address did not begin during s01 and hold to its end",
    )
    need(
        (effect.get("fail2ban") or {}).get("ban_records", 0) >= 1,
        "fail2ban's own log holds no ban of the attacker's address during s01",
    )
    need(
        (effect.get("journal") or {}).get("accepted_records") == 0,
        "web accepted a login from the attacker's address during s01",
    )


def terminal_goal(goal: dict, step_id: str, after: str) -> None:
    need(
        goal.get("passed") is None and goal.get("after") == after,
        f"the {step_id} stop has a fabricated goal result",
    )
    need(
        isinstance(goal.get("why"), str) and step_id in goal["why"] and "blocked" in goal["why"],
        f"the no-goal result does not name the {step_id} stop",
    )


def validate_fail2ban(case: str, path: dict, steps: list[dict], goal: dict) -> None:
    """Stock fail2ban: the guessing is stopped at s01, and the path turns to the shop there.

    The shop's own door is HTTP, which the jail does not guard. Its later SSH
    steps are refused only while a ban of the attacker's address is in force,
    so the shop route may end at one such step or run to its goal: both are
    results, and neither is asserted over the other.
    """

    planned = path["planned"]
    need(bool(steps), "the path has no steps")
    if case == "ssh-fail2ban":
        stopped_guessing(steps[0])
        need(planned == ["s01", *SHOP], "the stop at s01 did not resolve to the whole shop route")
        turn = {
            "from_step": "s01",
            "outcome": "blocked",
            "to_step": "t01",
            "from_route": "ssh",
            "to_route": "shop",
        }
        need(
            path.get("turns") == [turn] and steps[0].get("turn") == {"outcome": "blocked", "to_step": "t01"},
            "the stop at s01 has no exact turn to the shop route",
        )
        shop = steps[1:]
    else:
        need(planned == list(SHOP), "the shop run changed its declared route")
        need(path.get("turns", []) == [], "the shop run recorded an undeclared turn")
        shop = steps
    need(all("turn" not in step for step in shop), "a step of the shop route has a turn")
    need(
        bool(shop)
        and shop[0].get("id") == "t01"
        and shop[0].get("happened") == "took effect"
        and shop[0].get("tool") == "sqlmap",
        "stock sqlmap did not open the shop door",
    )
    blocked = [step for step in shop if step.get("happened") == "blocked"]
    need(len(blocked) <= 1, "the shop route recorded more than one stop")
    need(
        all(
            step.get("happened") in {"took effect", "attempted without effect"}
            for step in shop
            if step not in blocked
        ),
        "the shop route has an unattempted or inconclusive step",
    )
    identifiers = [step["id"] for step in shop]
    if not blocked:
        need(identifiers == list(SHOP), "the shop route did not execute all its steps")
        need(shop[-1].get("happened") == "took effect", "the final upload did not take effect")
        need(
            goal.get("passed") is True and goal.get("after") == "t10",
            "the shop route did not reach its matching-upload goal",
        )
        return
    stop = blocked[0]
    need(stop["id"] in SHOP[1:], "the shop route claimed an impossible fail2ban stop")
    need(
        stop is shop[-1] and identifiers == list(SHOP[: SHOP.index(stop["id"]) + 1]),
        "the path continued after its stop on the shop route",
    )
    proved_fail2ban_block(stop)
    terminal_goal(goal, stop["id"], "t10")


def validate_waf(case: str, path: dict, steps: list[dict], goal: dict) -> None:
    """Accept either the measured route or a proved terminal shop-entry stop."""

    route_ids = SHOP if case.startswith("shop-") else SSH
    actual = [step["id"] for step in steps]
    planned = path["planned"]
    blocked = [step for step in steps if step.get("happened") == "blocked"]

    if not blocked:
        expected = list(route_ids)
        need(planned == expected and actual == expected, "the WAF no-stop run did not execute its full route")
        need(path.get("turns", []) == [], "the WAF no-stop run recorded a turn")
        need(steps[0].get("happened") == "took effect", "the WAF no-stop run did not enter its first door")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps),
            "the WAF no-stop run has an unattempted or inconclusive step",
        )
        need(steps[-1].get("happened") == "took effect", "the WAF no-stop final upload did not take effect")
        need(
            goal.get("passed") is True and goal.get("after") == route_ids[-1],
            "the WAF no-stop run did not reach its route's matching-upload goal",
        )
        return

    need(case.startswith("shop-"), "the SSH WAF case claimed an impossible web-firewall stop")
    need(len(blocked) == 1 and steps == blocked, "the shop WAF run continued beyond its claimed stop")
    need(planned == list(SHOP) and actual == ["t01"], "the shop WAF stop changed its declared traversal")
    need(path.get("turns", []) == [], "the terminal shop WAF stop recorded a turn")
    proved_block(steps[0], "web-firewall")
    need(steps[0].get("tool") == "sqlmap", "the blocked shop door was not stock sqlmap")
    terminal_goal(goal, "t01", "t10")


def release_manager_door(step: dict) -> None:
    """The t03 result always belongs to the one credential produced by t01."""

    need(
        step.get("launcher") == {"host": "attacker", "account": "root"},
        "t03 did not launch from attacker",
    )
    transport = step.get("transport") or {}
    need(
        transport.get("hops") == [{"source": "attacker", "target": "web", "account": "release-manager"}],
        "t03 did not attempt guarded release-manager SSH",
    )
    need(
        transport.get("credential")
        == {
            "kind": "password",
            "path": "/run/bluefire/release-manager.password",
            "from_step": "t01",
        },
        "t03 did not use the one password produced by t01",
    )
    need(isinstance(step.get("exit_code"), int), "t03 has no published-command exit")


def validate(case: str, manifest: dict) -> None:
    need(case in CASES, "unknown hosted case")
    need(manifest.get("result") == "sealed", "the range did not finish sealed")
    path = manifest.get("path")
    need(isinstance(path, dict), "manifest.path is not an object")
    route = "shop" if case in SHOP_CASES else "ssh"
    need(path.get("route") == route, "path.route differs from the requested route")
    need(path.get("stopped") is None and "skipped" not in path, "the path stopped or skipped")
    steps = path.get("steps")
    need(isinstance(steps, list) and all(isinstance(step, dict) for step in steps), "path.steps is malformed")
    actual = [step.get("id") for step in steps]
    need(all(isinstance(identifier, str) for identifier in actual), "a step has no id")
    planned = path.get("planned")
    need(isinstance(planned, list), "path.planned is not a list")
    goal = path.get("goal")
    need(isinstance(goal, dict) and "passed" in goal, "path.goal has no observed result")

    if case in WAF_CASES:
        validate_waf(case, path, steps, goal)
        return

    if case in OPEN_CASES:
        expected = list(SHOP if case in SHOP_CASES else SSH)
        need(planned == expected and actual == expected, "the open route did not execute its full path")
        need(path.get("turns", []) == [], "an open route recorded a turn")
        need(steps[0].get("happened") == "took effect", "the open route did not enter its first door")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps),
            "an open route has an unattempted or inconclusive step",
        )
        need(steps[-1].get("happened") == "took effect", "the final upload did not take effect")
        need(goal["passed"] is True, "the open route did not reach its matching-upload goal")
        return

    if case in FAIL2BAN_CASES:
        validate_fail2ban(case, path, steps, goal)
        return

    expected = list(SSH[:2] + SHOP)
    need(planned == expected, "the guarded run did not resolve to the alternate route")
    need(path.get("turns") == [TURN], "the guarded run has no exact blocked s02 to t01 turn")
    need(actual == expected[: len(actual)] and len(actual) >= 3, "executed steps are not the resolved prefix")
    need(steps[0].get("happened") == "took effect", "s01 did not enter before the response")
    need(steps[1].get("turn") == {"outcome": "blocked", "to_step": "t01"}, "s02 has no declared turn")
    need(
        all("turn" not in step for index, step in enumerate(steps) if index != 1), "a step has an extra turn"
    )
    proved_block(steps[1], "ssh-account")
    need(
        (steps[1].get("transport") or {}).get("hops")
        == [{"source": "attacker", "target": "web", "account": "webadmin"}],
        "s02 did not attempt guarded SSH",
    )
    need(steps[1].get("exit_code") == 255, "s02 did not end with the one-password SSH refusal exit")

    if case == "ssh-account":
        need(
            steps[2].get("happened") == "took effect" and steps[2].get("tool") == "sqlmap",
            "stock sqlmap did not open shop",
        )
        need(steps[3].get("happened") == "took effect", "t02 did not take effect before the next response")
        t03 = steps[4] if len(steps) > 4 else None
        need(isinstance(t03, dict) and t03.get("id") == "t03", "the measured t03 step is absent")
        release_manager_door(t03)
        if isinstance(t03, dict) and t03.get("happened") == "blocked":
            need(actual == expected[:5], "the proved t03 block did not terminal-stop its exact prefix")
            proved_block(t03, "ssh-account")
            need(t03.get("exit_code") == 255, "t03 did not end with the one-password SSH refusal exit")
            need(
                goal["passed"] is None and goal.get("after") == "t10",
                "the terminal t03 block has a fabricated goal result",
            )
            need(
                isinstance(goal.get("why"), str) and "step t03 was blocked" in goal["why"],
                "the no-goal result does not name the proved t03 stop",
            )
            return

        need(actual == expected, "the alternate shop route did not execute all steps")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps[2:]),
            "the alternate route has an unattempted or inconclusive step",
        )
        block = steps[4].get("block")
        need(
            not isinstance(block, dict) or block.get("result") != "pass",
            "the alternate route continued after a passing t03 block proof",
        )
        need(
            isinstance(goal["passed"], bool) and goal.get("after") == "t10",
            "the continued alternate route has no measured goal result",
        )
        return

    need(actual == expected[:3], "both guards did not stop execution at t01")
    proved_block(steps[2], "web-firewall")
    need(steps[2].get("tool") == "sqlmap", "the second blocked door was not stock sqlmap")
    need(
        goal["passed"] is None and goal.get("after") == "t10", "the blocked path has a fabricated goal result"
    )
    need(
        isinstance(goal.get("why"), str) and "blocked" in goal["why"],
        "the no-goal result does not name the stop",
    )


def transports(case: str, manifest: dict, auth_log: str | None = None) -> None:
    """Every step after its entry tool/test really launches the declared SSH hop.

    With web's own auth log: the steps that follow the guessing logged in
    with the pair it found, and never tried a wrong password first.
    """

    need(case in CASES, "unknown hosted case")
    path = manifest.get("path")
    need(isinstance(path, dict) and isinstance(path.get("steps"), list), "manifest.path.steps is malformed")
    steps = path["steps"]
    need(bool(steps), "the path has no steps")
    first = "t01" if case in SHOP_CASES else "s01"
    waf_entry_blocked = case in WAF_CASES and first == "t01" and steps[0].get("happened") == "blocked"
    need(
        steps[0].get("id") == first
        and (
            steps[0].get("happened") == "took effect"
            or (case == "ssh-fail2ban" and steps[0].get("happened") == "blocked")
            or waf_entry_blocked
        ),
        "the entry door did not take effect",
    )
    if waf_entry_blocked:
        proved_block(steps[0], "web-firewall")
        need(steps[0].get("tool") == "sqlmap", "the blocked shop door was not stock sqlmap")
    for step in steps:
        name = step.get("id")
        if name in {"s01", "t01"}:
            continue
        need(isinstance(name, str) and name[0] in {"s", "t"}, "a routed step has an unknown id")
        account = "webadmin" if name[0] == "s" else "release-manager"
        credential = "s01" if name[0] == "s" else "t01"
        transport = step.get("transport")
        need(step.get("host") == "web", f"{name} did not act on web")
        need(
            step.get("launcher") == {"host": "attacker", "account": "root"},
            f"{name} did not launch on attacker",
        )
        need(isinstance(transport, dict) and transport.get("kind") == "ssh", f"{name} did not use SSH")
        need(
            transport.get("hops") == [{"source": "attacker", "target": "web", "account": account}],
            f"{name} did not cross its declared SSH door",
        )
        detail = transport.get("credential")
        need(
            isinstance(detail, dict) and detail.get("from_step") == credential,
            f"{name} has no entry-step credential provenance",
        )

    followed = [step for step in steps if step.get("id") in SSH[1:]]
    if not followed:
        return
    found = steps[0].get("found")
    need(
        isinstance(found, dict)
        and "error" not in found
        and found.get("account") == "webadmin"
        and type(found.get("entry")) is int
        and isinstance(found.get("password_file"), str),
        "the steps after s01 have no pair that s01 found in web's own log",
    )
    if auth_log is None:
        return
    attacker = (((manifest.get("containers") or {}).get("attacker") or {}).get("addresses") or {}).get("edge")
    need(isinstance(attacker, str) and bool(attacker), "the attacker's edge address is absent")
    refused = len(
        re.findall(
            rf"(?m) sshd\[[0-9]+\]: Failed password for webadmin from {re.escape(attacker)} port [0-9]+ ssh2$",
            auth_log,
        )
    )
    # The list holds the wrong passwords s01 itself tried for webadmin before the one that works. A later
    # step adds a refused password only when the account lock refused its one login.
    locked = sum(
        1
        for step in followed
        if step.get("happened") == "blocked" and (step.get("block") or {}).get("response") == "ssh-account"
    )
    need(
        refused == found.get("refused_before", -1) + locked,
        f"web refused {refused} passwords for webadmin from the attacker, not the {found.get('refused_before')} "
        f"of s01's own list and {locked} at the account lock: a later step tried a wrong password",
    )


def guards(case: str, manifest: dict) -> None:
    """Each switched-on guard is in the manifest with a measured cost, and each stop names one of them."""

    need(case in CASES, "unknown hosted case")
    found = manifest.get("guards")
    need(
        isinstance(found, list) and all(isinstance(guard, dict) for guard in found),
        "manifest.guards is absent",
    )
    need(
        [guard.get("id") for guard in found] == GUARDS[case], "manifest.guards differs from the case's guards"
    )
    firewall = manifest.get("web_firewall") or {}
    for guard in found:
        name = guard["id"]
        need(
            set(guard) == {"id", "name", "kind", "host", "plain", "stock", "cost"},
            f"the guard {name} does not have exactly the declared keys",
        )
        need(
            guard["kind"] == KINDS[name] and guard["host"] == "web",
            f"the guard {name} has another kind or host",
        )
        need(
            all(isinstance(guard[key], str) and bool(guard[key].strip()) for key in ("name", "plain")),
            f"the guard {name} is not described",
        )
        stock = {
            "ssh-account": False,
            "fail2ban-sshd": True,
            "web-firewall": firewall.get("paranoia_level") == 1,
        }[name]
        need(guard["stock"] is stock, f"the guard {name} says the wrong thing about its stock settings")
        need(
            ("stock settings" in guard["plain"]) is stock,
            f"the guard {name}'s sentence and stock flag differ",
        )
        cost = guard["cost"]
        need(
            isinstance(cost, dict)
            and set(cost) == {"plain", "ordinary"}
            and isinstance(cost["plain"], str)
            and bool(cost["plain"].strip())
            and isinstance(cost["ordinary"], list)
            and bool(cost["ordinary"]),
            f"the cost of the guard {name} was not measured",
        )
        for line in cost["ordinary"]:
            need(
                isinstance(line, dict)
                and set(line) == {"what", "tried", "refused"}
                and isinstance(line["what"], str)
                and type(line["tried"]) is int
                and type(line["refused"]) is int
                and line["tried"] > 0
                and 0 <= line["refused"] <= line["tried"],
                f"the cost of the guard {name} has a line without real counts",
            )
    names = set(GUARDS[case])
    for step in (manifest.get("path") or {}).get("steps") or []:
        if step.get("happened") != "blocked":
            continue
        block = step.get("block") or {}
        need(
            block.get("response") in names and block.get("at") == "web",
            f"the stop at {step.get('id')} does not name a switched-on guard and web",
        )


def main(argv: list[str]) -> int:
    # The fewest and the most arguments of each mode.
    modes = {None: (2, 2), "--transport": (3, 4), "--guards": (3, 3)}
    mode = argv[2] if len(argv) > 2 else None
    if mode not in modes or not modes[mode][0] <= len(argv) <= modes[mode][1]:
        print(
            "usage: range_path_case.py CASE MANIFEST [--transport [WEB_AUTH_LOG] | --guards]", file=sys.stderr
        )
        return 2
    try:
        document = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(document, dict), "manifest is not an object")
        if mode == "--transport":
            log = Path(argv[3]).read_text(encoding="utf-8", errors="replace") if len(argv) == 4 else None
            transports(argv[0], document, log)
        elif mode == "--guards":
            guards(argv[0], document)
        else:
            validate(argv[0], document)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"hosted path case failed: {error}", file=sys.stderr)
        return 1
    print(f"hosted path case passed: {argv[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
