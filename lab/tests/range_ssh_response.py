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


def validate(case: str, manifest: dict, run: Path) -> dict:
    need(case in {"ssh-open", "shop-open", "ssh-account", "both-guards"}, "unknown hosted case")
    record = (manifest.get("response") or {}).get("ssh")
    need(isinstance(record, dict), "manifest has no declared SSH response")
    expected_mode = "off" if case in {"ssh-open", "shop-open"} else "account"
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
    trigger = record.get("trigger")
    need(isinstance(trigger, dict), "the guarded run has no Wazuh trigger")
    need(
        trigger.get("host") == "web" and trigger.get("rule_id") == 40112,
        "the trigger is not web's stock rule",
    )
    need(
        trigger.get("account") == "webadmin" and trigger.get("source_ip") == source_ip,
        "the trigger has the wrong account or source",
    )
    alert_id = trigger.get("alert_id")
    need(isinstance(alert_id, str) and bool(alert_id), "the trigger alert id is absent")
    trigger_event = trigger.get("event")
    need(isinstance(trigger_event, dict), "the trigger event identity is absent")
    alerts = json_lines(run / ALERTS)
    retained_alert = next((alert for alert in alerts if alert.get("id") == alert_id), None)
    need(retained_alert is not None, "the selected trigger is absent from retained Wazuh alerts")
    need(event_identity(retained_alert) == trigger_event, "the retained trigger event identity differs")
    need(
        trigger.get("time") == trigger_event.get("timestamp")
        and trigger_event.get("rule_id") == "40112"
        and trigger_event.get("host") == "web"
        and trigger_event.get("account") == "webadmin"
        and trigger_event.get("source_ip") == source_ip,
        "the trigger event identity has another target",
    )
    selected = record.get("actions")
    need(isinstance(selected, list), "the guarded run has no selected response actions")
    by_program = {}
    for action in selected:
        need(isinstance(action, dict), "a selected response action is not an object")
        program = action.get("program")
        need(program in PROGRAMS, "the selected response programs differ")
        need(program not in by_program, "the guarded run repeats a selected response program")
        by_program[program] = action
    need(STOCK_PROGRAM in by_program, "the guarded run lacks the selected stock disable-account action")
    selected_programs = sorted(by_program)
    unobserved_programs = sorted(PROGRAMS - set(by_program))
    lines = (run / ACTION_LOG).read_text(encoding="utf-8").splitlines()
    session_result_observed = False
    for action in selected:
        action_alert_id = action.get("alert_id")
        need(isinstance(action_alert_id, str) and bool(action_alert_id), "selected action alert id is absent")
        need(
            action.get("rule_id") == 40112 and action.get("host") == "web",
            "selected action has another rule or host",
        )
        need(
            action.get("account") == "webadmin" and action.get("source_ip") == source_ip,
            "selected action has another target",
        )
        need(action.get("command") == "add", "selected action was not applied")
        need(action.get("event") == trigger_event, "selected action belongs to another event")
        program = action["program"]
        payload = action_payload(
            raw_line(lines, action.get("raw"), "/var/ossec/logs/active-responses.log"), program
        )
        alert = (payload.get("parameters") or {}).get("alert") or {}
        need(
            payload.get("command") == "add" and alert.get("id") == action_alert_id,
            "raw action does not match selected alert",
        )
        need(event_identity(alert) == trigger_event, "raw action belongs to another event")
        if program == SESSION_PROGRAM and "result" in action:
            result = action.get("result")
            need(
                isinstance(result, dict) and result.get("alert_id") == action_alert_id,
                "session result has another alert",
            )
            need(
                result.get("status") in {"processes-ended", "no-processes"}, "session action did not complete"
            )
            receipt = action_payload(
                raw_line(lines, action.get("result_raw"), "/var/ossec/logs/active-responses.log"), program
            )
            need(
                ((receipt.get("parameters") or {}).get("bluefire_result")) == result,
                "raw session receipt differs",
            )
            session_result_observed = True
    stock_action = by_program[STOCK_PROGRAM]
    expected_correlation = {
        "fields": list(EVENT_FIELDS),
        "manager_alert_id": alert_id,
        "stock_action_alert_id": stock_action["alert_id"],
        "alert_ids_match": alert_id == stock_action["alert_id"],
    }
    need(record.get("correlation") == expected_correlation, "response event correlation differs")
    lock = record.get("lock")
    need(isinstance(lock, dict) and lock.get("status") == "L", "guarded account was not observed locked")
    steps = (manifest.get("path") or {}).get("steps") or []
    need(len(steps) >= 2 and steps[1].get("id") == "s02", "the guarded SSH step is absent")
    need(
        instant(trigger.get("time")) <= instant(record.get("applied_at")) <= instant(steps[1].get("started")),
        "response was not applied before s02",
    )
    need(record.get("effective") is True, "guarded response was not effective")
    effect = record.get("effect")
    need(
        isinstance(effect, dict) and effect.get("kind") == "ssh-password-denied",
        "no observed SSH refusal effect",
    )
    need(
        effect.get("step") == "s02"
        and effect.get("source_ip") == source_ip
        and effect.get("account") == "webadmin",
        "SSH refusal belongs to another step/source",
    )
    need(effect.get("exit_code") == 5, "SSH refusal did not exhaust exact password denials")
    auth_line = raw_line(
        (run / AUTH_LOG).read_text(encoding="utf-8").splitlines(),
        (effect.get("auth") or {}).get("raw"),
        "/var/log/auth.log",
    )
    need(
        re.search(rf"Failed password for webadmin from {re.escape(source_ip)} port \d+ ssh2$", auth_line)
        is not None,
        "retained auth line is not the denied guarded account",
    )
    need(
        instant(record.get("applied_at")) <= instant(record.get("effective_at")),
        "SSH refusal preceded response application",
    )
    need(ordinary.get("action_count", 0) <= observed["action_count"], "ordinary actions exceed total actions")
    return {
        "mode": "account",
        "actions": observed["action_count"],
        "ordinary_actions": ordinary["action_count"],
        "ordinary_disrupted": ordinary["disrupted"],
        "ordinary_locked_accounts": len(locked),
        "ordinary_denials": len(denied),
        "configured_programs": sorted(PROGRAMS),
        "selected_programs": selected_programs,
        "unobserved_programs": unobserved_programs,
        "stock_action_observed": True,
        "account_lock_observed": True,
        "fresh_refusal_observed": True,
        "session_action_observed": SESSION_PROGRAM in by_program,
        "session_result_observed": session_result_observed,
        "manager_alert_id": alert_id,
        "stock_action_alert_id": stock_action["alert_id"],
        "alert_ids_match": expected_correlation["alert_ids_match"],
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
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
