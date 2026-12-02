"""Check the exact routed outcome of one hosted sealed range run."""

from __future__ import annotations

import json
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


def has_fail2ban_step_denial(step: dict) -> bool:
    block = step.get("block")
    evidence = block.get("evidence") if isinstance(block, dict) else None
    denial = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    return isinstance(evidence, list) and any(
        isinstance(item, dict) and item.get("ssh_denial") == denial for item in evidence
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
    """Accept the stock jail's measured stop step, including a truthful no-stop."""

    route_ids = SHOP if case == "shop-fail2ban" else SSH
    actual = [step["id"] for step in steps]
    planned = path["planned"]
    blocked = [step for step in steps if step.get("happened") == "blocked"]
    need(len(blocked) <= 2, "the stock jail produced more than two routed stops")
    for step in blocked:
        proved_fail2ban_block(step)

    if not blocked:
        expected = list(route_ids)
        need(planned == expected and actual == expected, "the no-stop run did not execute its full route")
        need(path.get("turns", []) == [], "the no-stop run recorded a turn")
        entry = steps[0].get("happened")
        if case == "ssh-fail2ban" and entry == "attempted without effect":
            need(
                all(step.get("happened") == "took effect" for step in steps[1:]),
                "the no-stop SSH route did not prove traversal after s01",
            )
        else:
            need(entry == "took effect", "the no-stop run did not enter its first door")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps),
            "the no-stop run has an unattempted or inconclusive step",
        )
        need(steps[-1].get("happened") == "took effect", "the no-stop final upload did not take effect")
        need(
            goal.get("passed") is True and goal.get("after") == route_ids[-1],
            "the no-stop run did not reach its route's matching-upload goal",
        )
        return

    first = blocked[0]
    first_id = first["id"]
    if case == "shop-fail2ban":
        need(first_id in SHOP[1:], "the shop run claimed an impossible fail2ban stop")
        index = SHOP.index(first_id)
        need(len(blocked) == 1, "the terminal shop route has more than one stop")
        need(planned == list(SHOP), "the shop run changed its declared route")
        need(actual == list(SHOP[: index + 1]), "the shop run continued after its proved stop")
        need(path.get("turns", []) == [], "the shop run recorded an undeclared turn")
        need(steps[0].get("happened") == "took effect", "stock sqlmap did not open the shop door")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps[:-1]),
            "the shop prefix has an unattempted or inconclusive step",
        )
        terminal_goal(goal, first_id, "t10")
        return

    need(first_id in SSH, "the SSH run claimed its first stop outside the SSH route")
    ssh_index = SSH.index(first_id)
    expected = list(SSH[: ssh_index + 1] + SHOP)
    need(planned == expected, "the SSH stop did not resolve to the complete alternate route")
    turn = {
        "from_step": first_id,
        "outcome": "blocked",
        "to_step": "t01",
        "from_route": "ssh",
        "to_route": "shop",
    }
    need(path.get("turns") == [turn], "the SSH stop has no exact turn to the shop route")
    need(
        first.get("turn") == {"outcome": "blocked", "to_step": "t01"},
        "the first fail2ban stop has no declared turn",
    )
    need(
        all("turn" not in step for step in steps if step is not first),
        "a fail2ban step has an extra turn",
    )
    need(
        actual == expected[: len(actual)] and len(actual) >= ssh_index + 2,
        "the executed path is not the resolved SSH-to-shop prefix",
    )
    if ssh_index:
        entry = steps[0].get("happened")
        if case == "ssh-fail2ban" and entry == "attempted without effect":
            need(first.get("prereq_passed") is True, f"{first_id} did not reach its main step")
            need(
                has_fail2ban_step_denial(first),
                f"{first_id} has no exact main-step SSH denial evidence",
            )
        else:
            need(entry == "took effect", "s01 did not enter before the later stop")
    shop_entry = steps[ssh_index + 1]
    need(
        shop_entry.get("id") == "t01"
        and shop_entry.get("happened") == "took effect"
        and shop_entry.get("tool") == "sqlmap",
        "stock sqlmap did not test the alternate shop door",
    )

    if len(blocked) == 1:
        need(actual == expected, "the alternate shop route did not execute all steps")
        need(
            all(
                step.get("happened") in {"took effect", "attempted without effect"}
                for step in steps
                if step is not first
            ),
            "the resolved path has an unattempted or inconclusive step",
        )
        need(steps[-1].get("happened") == "took effect", "the alternate final upload did not take effect")
        need(
            goal.get("passed") is True and goal.get("after") == "t10",
            "the alternate shop route did not reach its own goal",
        )
        return

    second = blocked[1]
    second_id = second["id"]
    need(second_id in SHOP[1:], "the second fail2ban stop is not an SSH step on the shop route")
    need(steps[-1] is second, "the path continued after its second proved stop")
    need(actual == expected[: expected.index(second_id) + 1], "the terminal shop stop changed traversal")
    need(
        all(
            step.get("happened") in {"took effect", "attempted without effect"}
            for step in steps
            if step not in blocked
        ),
        "the twice-stopped path has an unattempted or inconclusive intermediate step",
    )
    terminal_goal(goal, second_id, "t10")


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
    need(steps[1].get("exit_code") == 5, "s02 did not exhaust exact password denials")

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


def transports(case: str, manifest: dict) -> None:
    """Every step after its entry tool/test really launches the declared SSH hop."""

    need(case in CASES, "unknown hosted case")
    path = manifest.get("path")
    need(isinstance(path, dict) and isinstance(path.get("steps"), list), "manifest.path.steps is malformed")
    steps = path["steps"]
    need(bool(steps), "the path has no steps")
    first = "t01" if case in SHOP_CASES else "s01"
    waf_entry_blocked = case in WAF_CASES and first == "t01" and steps[0].get("happened") == "blocked"
    route_proves_entry = (
        case == "ssh-fail2ban"
        and steps[0].get("id") == "s01"
        and steps[0].get("happened") == "attempted without effect"
    )
    if route_proves_entry:
        validate(case, manifest)
    need(
        steps[0].get("id") == first
        and (
            steps[0].get("happened") == "took effect"
            or (case == "ssh-fail2ban" and steps[0].get("happened") == "blocked")
            or waf_entry_blocked
            or route_proves_entry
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


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or (len(argv) == 3 and argv[2] != "--transport"):
        print("usage: range_path_case.py CASE MANIFEST [--transport]", file=sys.stderr)
        return 2
    try:
        document = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(document, dict), "manifest is not an object")
        if len(argv) == 3:
            transports(argv[0], document)
        else:
            validate(argv[0], document)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"hosted path case failed: {error}", file=sys.stderr)
        return 1
    print(f"hosted path case passed: {argv[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
