"""Verify a hosted Wazuh response against retained alerts, action logs and auth lines."""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

PROGRAMS = {"disable-account", "end-account-sessions"}
STOCK_PROGRAM = "disable-account"
SESSION_PROGRAM = "end-account-sessions"
EVENT_FIELDS = (
    "timestamp",
    "full_log",
    "host",
    "rule_id",
    "source_ip",
    "source_port",
    "account",
    "location",
)
ACTION_LOG = Path("raw/hosts/web/var/ossec/logs/active-responses.log")
AUTH_LOG = Path("raw/hosts/web/var/log/auth.log")
ALERTS = Path("live/alerts.json")
CASES = {
    "ssh-open",
    "shop-open",
    "shop-raised-rules",
    "ssh-account",
    "both-guards",
    "ssh-fail2ban",
    "shop-fail2ban",
    "ssh-waf-pl1",
    "shop-waf-pl1",
    "ssh-waf-pl2",
    "shop-waf-pl2",
}


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def instant(value: object) -> datetime:
    need(isinstance(value, str), "response time is missing")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("response time is invalid") from error


def json_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def raw_line(lines: list[str], reference: object, path: str) -> str:
    need(isinstance(reference, dict), "response raw reference is absent")
    need(
        reference.get("host") == "web" and reference.get("path") == path,
        "response raw reference names the wrong file",
    )
    number = reference.get("line")
    need(
        isinstance(number, int) and not isinstance(number, bool) and 1 <= number <= len(lines),
        "response raw line is outside the retained file",
    )
    return lines[number - 1]


def action_payload(line: str, program: str) -> dict:
    marker = f"active-response/bin/{program}: "
    need(marker in line, f"raw response line does not name {program}")
    payload = json.loads(line.split(marker, 1)[1])
    need(isinstance(payload, dict), "raw response action is not an object")
    return payload


def event_identity(alert: object) -> dict | None:
    if not isinstance(alert, dict):
        return None
    rule, agent, data = alert.get("rule"), alert.get("agent"), alert.get("data")
    if not all(isinstance(value, dict) for value in (rule, agent, data)):
        return None
    event = {
        "timestamp": alert.get("timestamp"),
        "full_log": alert.get("full_log"),
        "host": agent.get("name"),
        "rule_id": rule.get("id"),
        "source_ip": data.get("srcip"),
        "source_port": data.get("srcport"),
        "account": data.get("dstuser"),
        "location": alert.get("location"),
    }
    return event if all(isinstance(event[field], str) for field in EVENT_FIELDS) else None


def validate_step_response(
    record: object,
    step: dict,
    account: str,
    expected_exit: int,
    source_ip: str,
    alerts: list[dict],
    action_lines: list[str],
    auth_lines: list[str],
    observed_actions: list[dict],
    *,
    require_refusal: bool = True,
) -> dict:
    name = step.get("id")
    need(isinstance(record, dict), f"{name} has no SSH response record")
    trigger = record.get("trigger")
    need(isinstance(trigger, dict), f"{name} has no Wazuh trigger")
    need(
        trigger.get("host") == "web"
        and trigger.get("rule_id") == 40112
        and trigger.get("account") == account
        and trigger.get("source_ip") == source_ip,
        f"{name} trigger has another target",
    )
    manager_alert_id = trigger.get("alert_id")
    need(isinstance(manager_alert_id, str) and bool(manager_alert_id), f"{name} trigger alert id is absent")
    trigger_event = trigger.get("event")
    need(isinstance(trigger_event, dict), f"{name} trigger event identity is absent")
    retained_alert = next((alert for alert in alerts if alert.get("id") == manager_alert_id), None)
    need(retained_alert is not None, f"{name} trigger is absent from retained Wazuh alerts")
    need(event_identity(retained_alert) == trigger_event, f"{name} retained trigger event identity differs")
    need(
        trigger.get("time") == trigger_event.get("timestamp")
        and trigger_event.get("rule_id") == "40112"
        and trigger_event.get("host") == "web"
        and trigger_event.get("account") == account
        and trigger_event.get("source_ip") == source_ip,
        f"{name} trigger event identity has another target",
    )

    selected = record.get("actions")
    need(isinstance(selected, list), f"{name} has no selected response actions")
    by_program = {}
    session_result_observed = False
    for action in selected:
        need(isinstance(action, dict), f"{name} selected response action is not an object")
        program = action.get("program")
        need(program in PROGRAMS, f"{name} selected response programs differ")
        need(program not in by_program, f"{name} repeats a selected response program")
        by_program[program] = action
        action_alert_id = action.get("alert_id")
        need(isinstance(action_alert_id, str) and bool(action_alert_id), f"{name} action alert id is absent")
        need(
            action.get("rule_id") == 40112
            and action.get("host") == "web"
            and action.get("account") == account
            and action.get("source_ip") == source_ip,
            f"{name} selected action has another target",
        )
        need(action.get("command") == "add", f"{name} selected action was not applied")
        need(action.get("event") == trigger_event, f"{name} selected action belongs to another event")
        payload = action_payload(
            raw_line(action_lines, action.get("raw"), "/var/ossec/logs/active-responses.log"), program
        )
        embedded = (payload.get("parameters") or {}).get("alert") or {}
        need(
            payload.get("command") == "add" and embedded.get("id") == action_alert_id,
            f"{name} raw action does not match its selected alert",
        )
        need(event_identity(embedded) == trigger_event, f"{name} raw action belongs to another event")
        need(
            any(
                isinstance(item, dict)
                and item.get("program") == program
                and item.get("alert_id") == action_alert_id
                and item.get("raw") == action.get("raw")
                for item in observed_actions
            ),
            f"{name} selected action is absent from the final action inventory",
        )
        if program == SESSION_PROGRAM and "result" in action:
            result = action.get("result")
            need(
                isinstance(result, dict) and result.get("alert_id") == action_alert_id,
                f"{name} session result has another alert",
            )
            need(
                result.get("status") in {"processes-ended", "no-processes"},
                f"{name} session action did not complete",
            )
            receipt = action_payload(
                raw_line(
                    action_lines,
                    action.get("result_raw"),
                    "/var/ossec/logs/active-responses.log",
                ),
                program,
            )
            need(
                ((receipt.get("parameters") or {}).get("bluefire_result")) == result,
                f"{name} raw session receipt differs",
            )
            session_result_observed = True
    need(STOCK_PROGRAM in by_program, f"{name} lacks the selected stock disable-account action")
    stock_action = by_program[STOCK_PROGRAM]
    correlation = {
        "fields": list(EVENT_FIELDS),
        "manager_alert_id": manager_alert_id,
        "stock_action_alert_id": stock_action["alert_id"],
        "alert_ids_match": manager_alert_id == stock_action["alert_id"],
    }
    need(record.get("correlation") == correlation, f"{name} response event correlation differs")

    lock = record.get("lock")
    need(
        isinstance(lock, dict)
        and lock.get("status") == "L"
        and lock.get("command") == f"passwd -S {account}"
        and lock.get("observed_at") == record.get("applied_at"),
        f"{name} account was not observed locked",
    )
    need(
        instant(trigger.get("time")) <= instant(record.get("applied_at")) <= instant(step.get("started")),
        f"{name} response was not applied before its attempt",
    )
    cursor_line = record.get("auth_line")
    need(
        isinstance(cursor_line, int) and not isinstance(cursor_line, bool) and cursor_line >= 0,
        f"{name} has no pre-attempt auth cursor",
    )
    summary = {
        "selected_programs": sorted(by_program),
        "unobserved_programs": sorted(PROGRAMS - set(by_program)),
        "session_action_observed": SESSION_PROGRAM in by_program,
        "session_result_observed": session_result_observed,
        **correlation,
    }
    if not require_refusal:
        need(record.get("effective") is not True, f"{name} continued despite an effective SSH response")
        return summary

    need(record.get("effective") is True, f"{name} response was not effective")
    effect = record.get("effect")
    need(
        isinstance(effect, dict)
        and effect.get("kind") == "ssh-password-denied"
        and effect.get("step") == name
        and effect.get("source_ip") == source_ip
        and effect.get("account") == account
        and effect.get("exit_code") == expected_exit,
        f"{name} has no exact observed SSH refusal effect",
    )
    auth = effect.get("auth") or {}
    reference = auth.get("raw")
    denied_line = raw_line(auth_lines, reference, "/var/log/auth.log")
    line_number = reference.get("line") if isinstance(reference, dict) else None
    need(isinstance(line_number, int) and line_number > cursor_line, f"{name} denial is not after its cursor")
    denied = re.fullmatch(
        rf"(?P<time>\S+) web sshd\[\d+\]: Failed password for {re.escape(account)} "
        rf"from {re.escape(source_ip)} port \d+ ssh2",
        denied_line,
    )
    need(denied is not None, f"{name} retained auth line is not its denied account")
    denied_at = denied.group("time")
    need(
        auth.get("time") == denied_at and record.get("effective_at") == denied_at,
        f"{name} refusal time differs from its retained auth line",
    )
    accepted = re.compile(
        rf"Accepted password for {re.escape(account)} from {re.escape(source_ip)} port \d+ ssh2$"
    )
    need(
        not any(accepted.search(line) for line in auth_lines[cursor_line:]),
        f"{name} accepted the guarded password after its cursor",
    )
    need(
        instant(record.get("applied_at")) <= instant(denied_at),
        f"{name} refusal preceded response application",
    )
    return summary


def validate(case: str, manifest: dict, run: Path) -> dict:
    need(case in CASES, "unknown hosted case")
    record = (manifest.get("response") or {}).get("ssh")
    need(isinstance(record, dict), "manifest has no declared SSH response")
    expected_mode = "account" if case in {"ssh-account", "both-guards"} else "off"
    need(
        record.get("id") == "ssh-account" and record.get("mode") == expected_mode,
        "SSH response mode or id differs",
    )
    need(record.get("host") == "web" and record.get("account") == "webadmin", "SSH response target differs")
    need(record.get("rule_id") == 40112, "SSH response did not use stock rule 40112")
    need(
        record.get("applies_to") == {"host": "web", "rule_id": 40112, "account_filter": None},
        "manager response scope is hidden or changed",
    )
    need(
        record.get("configured") is (expected_mode == "account"),
        "SSH manager configuration differs from case",
    )
    observed = record.get("observed")
    need(isinstance(observed, dict), "SSH response observations are absent")
    actions = observed.get("actions")
    need(
        isinstance(actions, list) and observed.get("action_count") == len(actions),
        "observed action count does not reconcile",
    )
    ordinary = observed.get("ordinary")
    need(isinstance(ordinary, dict), "ordinary response cost was not measured")
    ordinary_actions = [action for action in actions if isinstance(action, dict) and "ordinary_job" in action]
    need(ordinary.get("action_count") == len(ordinary_actions), "ordinary action count does not reconcile")
    locked = ordinary.get("locked_accounts")
    denied = ordinary.get("failed_ssh_after_action")
    need(isinstance(locked, list) and isinstance(denied, list), "ordinary lock or denial evidence is absent")
    need(
        ordinary.get("disrupted") is bool(locked or denied),
        "ordinary disruption flag differs from observed effects",
    )

    if expected_mode == "off":
        need(
            record.get("trigger") is None
            and record.get("actions") == []
            and record.get("correlation") is None,
            "an open case has response actions",
        )
        need(
            record.get("lock") is None and record.get("effect") is None and record.get("effective") is None,
            "an open case claims a response effect",
        )
        need(record.get("by_step") == {}, "an open case has per-step response evidence")
        need(actions == [] and ordinary["action_count"] == 0, "an open case has response action inventory")
        return {
            "mode": "off",
            "actions": 0,
            "ordinary_actions": 0,
            "ordinary_disrupted": False,
            "configured_programs": [],
            "selected_programs": [],
            "unobserved_programs": [],
            "session_action_observed": False,
            "session_result_observed": False,
        }

    attacker = ((manifest.get("containers") or {}).get("attacker") or {}).get("addresses") or {}
    source_ip = attacker.get("edge")
    need(isinstance(source_ip, str) and bool(source_ip), "attacker edge address is absent")
    alerts = json_lines(run / ALERTS)
    steps = (manifest.get("path") or {}).get("steps") or []
    need(len(steps) >= 2 and steps[1].get("id") == "s02", "the guarded SSH step is absent")
    action_lines = (run / ACTION_LOG).read_text(encoding="utf-8").splitlines()
    auth_lines = (run / AUTH_LOG).read_text(encoding="utf-8").splitlines()
    by_step = record.get("by_step")
    need(isinstance(by_step, dict), "SSH response per-step evidence is malformed")
    need(set(by_step) <= {"t03"}, "SSH response has evidence for an undeclared guarded step")
    if case != "ssh-account":
        need(by_step == {}, "a case that did not run t03 has t03 response evidence")
    s02 = validate_step_response(
        record,
        steps[1],
        "webadmin",
        5,
        source_ip,
        alerts,
        action_lines,
        auth_lines,
        actions,
    )
    need(ordinary.get("action_count", 0) <= observed["action_count"], "ordinary actions exceed total actions")
    t03_result = {"outcome": "not-run"}
    if case == "ssh-account":
        t03 = next((step for step in steps if step.get("id") == "t03"), None)
        need(isinstance(t03, dict), "ssh-account has no measured t03 step")
        t03_record = by_step.get("t03")
        if t03.get("happened") == "blocked":
            t03_proof = validate_step_response(
                t03_record,
                t03,
                "release-manager",
                255,
                source_ip,
                alerts,
                action_lines,
                auth_lines,
                actions,
            )
            statuses = observed.get("account_status")
            need(
                isinstance(statuses, list)
                and any(
                    isinstance(status, dict)
                    and status.get("account") == "release-manager"
                    and status.get("status") == "L"
                    for status in statuses
                ),
                "the final account inventory does not retain the t03 lock",
            )
            t03_result = {"outcome": "blocked", **t03_proof}
        else:
            need(
                t03.get("happened") in {"took effect", "attempted without effect"},
                "t03 has no exact measured continuation outcome",
            )
            t03_proof = None
            if isinstance(t03_record, dict):
                t03_proof = validate_step_response(
                    t03_record,
                    t03,
                    "release-manager",
                    255,
                    source_ip,
                    alerts,
                    action_lines,
                    auth_lines,
                    actions,
                    require_refusal=False,
                )
            t03_result = {"outcome": "continued", **(t03_proof or {})}
    return {
        "mode": "account",
        "actions": observed["action_count"],
        "ordinary_actions": ordinary["action_count"],
        "ordinary_disrupted": ordinary["disrupted"],
        "ordinary_locked_accounts": len(locked),
        "ordinary_denials": len(denied),
        "configured_programs": sorted(PROGRAMS),
        "selected_programs": s02["selected_programs"],
        "unobserved_programs": s02["unobserved_programs"],
        "stock_action_observed": True,
        "account_lock_observed": True,
        "fresh_refusal_observed": True,
        "session_action_observed": s02["session_action_observed"],
        "session_result_observed": s02["session_result_observed"],
        "manager_alert_id": s02["manager_alert_id"],
        "stock_action_alert_id": s02["stock_action_alert_id"],
        "alert_ids_match": s02["alert_ids_match"],
        "t03": t03_result,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: range_ssh_response.py CASE MANIFEST RUN_FOLDER OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(manifest, dict), "manifest is not an object")
        result = validate(argv[0], manifest, Path(argv[2]))
        Path(argv[3]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"hosted SSH response failed: {error}", file=sys.stderr)
        return 1
    summary = (
        f"SSH response: {result['mode']}; ordinary actions: {result['ordinary_actions']}; "
        f"disrupted: {result['ordinary_disrupted']}"
    )
    if result["mode"] == "account":
        session_action = "yes" if result["session_action_observed"] else "no"
        session_result = "yes" if result["session_result_observed"] else "no"
        ids_match = "yes" if result["alert_ids_match"] else "no"
        summary += (
            f"; session action observed: {session_action}; session result observed: {session_result}; "
            f"alert IDs match: {ids_match}"
        )
        if result.get("t03", {}).get("outcome") != "not-run":
            summary += f"; t03 outcome: {result['t03']['outcome']}"
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
