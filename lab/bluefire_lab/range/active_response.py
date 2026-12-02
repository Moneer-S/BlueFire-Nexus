"""Bounded evidence for the Wazuh account response that guards the SSH door."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

from .spec import ACTIVE_RESPONSE_LOG, SSH_ACCOUNT_RESPONSE, SshResponse

OFF = "off"
ACCOUNT = "account"
MODES = (OFF, ACCOUNT)
PROGRAMS = ("disable-account", "end-account-sessions")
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
GUARDED_SSH_STEPS = {
    "s02": {
        "source": "attacker",
        "target": "web",
        "account": "webadmin",
        "credential": {
            "kind": "password-list",
            "path": "/tmp/credstuffuserpass.txt",
            "from_step": "s01",
        },
        # One login with the pair s01 found: OpenSSH's own exit when web refuses it.
        "exit_code": 255,
    },
    "t03": {
        "source": "attacker",
        "target": "web",
        "account": "release-manager",
        "credential": {
            "kind": "password",
            "path": "/run/bluefire/release-manager.password",
            "from_step": "t01",
        },
        "exit_code": 255,
    },
}
WAIT_SECONDS = 45
_LOG = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) "
    r"active-response/bin/(?P<program>[A-Za-z0-9_-]+): (?P<message>.*)$"
)
_AUTH = re.compile(r"^(?P<time>\S+) \S+ sshd\[\d+\]: (?P<message>.*)$")


def settings(response: SshResponse | None, mode: str) -> dict | None:
    """The validated response settings copied into the manager image."""

    if mode not in MODES:
        raise ValueError(f"ssh response mode must be one of: {', '.join(MODES)}")
    if mode == OFF:
        return None
    if response is None:
        raise ValueError("ssh response mode account needs defense.wazuh.ssh_response")
    return {"id": response.id, "rule_id": response.rule_id, "account": response.account}


def initial(response: SshResponse | None, host: str | None, mode: str) -> dict | None:
    """The manifest record before any response can have fired."""

    configured = settings(response, mode)
    if response is None:
        return None
    return {
        "id": response.id,
        "mode": mode,
        "rule_id": response.rule_id,
        "account": response.account,
        "host": host,
        "configured": configured is not None,
        # ``account`` is the path account whose effect is proved.  Wazuh's
        # manager response is selected only by rule and therefore applies to
        # every account for which this rule fires on the host.
        "applies_to": {"host": host, "rule_id": response.rule_id, "account_filter": None},
        "trigger": None,
        "actions": [],
        "correlation": None,
        "lock": None,
        "auth_line": None,
        "applied_at": None,
        "by_step": {},
        "effect": None,
        "effective_at": None,
        "effective": None,
        "observed": {
            "actions": [],
            "action_count": 0,
            "by_account": [],
            "by_source": [],
            "account_status": [],
            "failed_ssh_after_action": [],
            "ordinary": {
                "jobs": [],
                "action_count": 0,
                "locked_accounts": [],
                "failed_ssh_after_action": [],
                "disrupted": False,
            },
        },
    }


def event_identity(alert: object) -> dict | None:
    """The immutable event fields shared by a manager alert and its response payload."""

    if not isinstance(alert, Mapping):
        return None
    rule, agent, data = alert.get("rule"), alert.get("agent"), alert.get("data")
    if not all(isinstance(value, Mapping) for value in (rule, agent, data)):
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


def trigger(
    alerts: Iterable[dict], response: SshResponse, host: str, source_ip: str, account: str
) -> dict | None:
    """The newest exact stock-rule alert for the guarded account and source."""

    matches = []
    for alert in alerts:
        event = event_identity(alert)
        if (
            event is not None
            and event["rule_id"] == str(response.rule_id)
            and event["host"] == host
            and event["source_ip"] == source_ip
            and event["account"] == account
            and isinstance(alert.get("id"), str)
        ):
            matches.append((alert, event))
    if not matches:
        return None
    alert, event = max(matches, key=lambda item: item[1]["timestamp"])
    return {
        "alert_id": alert["id"],
        "time": event["timestamp"],
        "host": host,
        "rule_id": response.rule_id,
        "source_ip": source_ip,
        "account": account,
        "event": event,
    }


def _time(text: str) -> str:
    parsed = datetime.strptime(text, "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return parsed.isoformat().replace("+00:00", "Z")


def inventory(text: str, host: str, rule_id: int) -> list[dict]:
    """Retain every rule-selected response action, including ordinary accounts and sources."""

    found: list[dict] = []
    results: list[dict] = []
    for number, line in enumerate(text.splitlines(), start=1):
        matched = _LOG.fullmatch(line)
        if not matched:
            continue
        try:
            message = json.loads(matched.group("message"))
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        parameters = message.get("parameters")
        if not isinstance(parameters, dict):
            continue
        program = matched.group("program")
        if message.get("command") == "result" and program == "end-account-sessions":
            result = parameters.get("bluefire_result")
            if isinstance(result, dict) and isinstance(result.get("alert_id"), str):
                results.append(
                    {
                        "line": number,
                        "logged_at": _time(matched.group("time")),
                        "result": result,
                    }
                )
            continue
        alert = parameters.get("alert")
        event = event_identity(alert)
        if (
            message.get("command") != "add"
            or program not in PROGRAMS
            or not isinstance(alert, dict)
            or not isinstance(alert.get("id"), str)
            or event is None
            or event["rule_id"] != str(rule_id)
            or event["host"] != host
        ):
            continue
        found.append(
            {
                "alert_id": alert["id"],
                "rule_id": rule_id,
                "host": event["host"],
                "source_ip": event["source_ip"],
                "source_port": event["source_port"],
                "account": event["account"],
                "program": program,
                "command": "add",
                "logged_at": _time(matched.group("time")),
                "event": event,
                "raw": {"host": host, "path": ACTIVE_RESPONSE_LOG, "line": number},
            }
        )
    for action in found:
        if action["program"] != "end-account-sessions":
            continue
        completed = next(
            (
                item
                for item in results
                if item["line"] > action["raw"]["line"]
                and item["result"].get("alert_id") == action["alert_id"]
                and item["result"].get("account") == action["account"]
            ),
            None,
        )
        if completed is not None:
            action["result"] = completed["result"]
            action["result_logged_at"] = completed["logged_at"]
            action["result_raw"] = {
                "host": host,
                "path": ACTIVE_RESPONSE_LOG,
                "line": completed["line"],
            }
    return found


def actions(
    text: str, response: SshResponse, host: str, selected_trigger: Mapping[str, object]
) -> list[dict]:
    """Read the exact available add records and custom completion for one selected alert."""

    selected_event = selected_trigger.get("event")
    if not isinstance(selected_event, Mapping):
        return []
    found: dict[str, dict] = {}
    for action in inventory(text, host, response.rule_id):
        if action["event"] == selected_event and action["account"] == selected_trigger.get("account"):
            found.setdefault(action["program"], action)
    return [found[name] for name in PROGRAMS if name in found]


def correlation(
    selected_trigger: Mapping[str, object], records: Iterable[Mapping[str, object]]
) -> dict | None:
    """Describe the immutable-event match without treating alert IDs as event identity."""

    stock = next((record for record in records if record.get("program") == "disable-account"), None)
    manager_id = selected_trigger.get("alert_id")
    action_id = stock.get("alert_id") if stock is not None else None
    if (
        stock is None
        or not isinstance(manager_id, str)
        or not isinstance(action_id, str)
        or stock.get("event") != selected_trigger.get("event")
    ):
        return None
    return {
        "fields": list(EVENT_FIELDS),
        "manager_alert_id": manager_id,
        "stock_action_alert_id": action_id,
        "alert_ids_match": manager_id == action_id,
    }


def action_counts(records: Iterable[Mapping[str, object]], field: str) -> list[dict]:
    """Stable action totals for one inventory field."""

    counted: dict[str, int] = {}
    for record in records:
        value = record.get(field)
        if isinstance(value, str):
            counted[value] = counted.get(value, 0) + 1
    return [{field: value, "actions": counted[value]} for value in sorted(counted)]


def auth_denials(text: str, host: str, records: Iterable[Mapping[str, object]]) -> list[dict]:
    """Fresh password denials after a matching account/source response action."""

    started: dict[tuple[str, str], datetime] = {}
    for record in records:
        account, source_ip, logged_at = (
            record.get("account"),
            record.get("source_ip"),
            record.get("logged_at"),
        )
        if not all(isinstance(value, str) for value in (account, source_ip, logged_at)):
            continue
        try:
            moment = datetime.fromisoformat(logged_at.replace("Z", "+00:00"))
        except ValueError:
            continue
        key = (account, source_ip)
        started[key] = min(started.get(key, moment), moment)

    denied = []
    message = re.compile(r"^Failed password for (?P<account>\S+) from (?P<source>\S+) port \d+ ssh2$")
    for number, line in enumerate(text.splitlines(), start=1):
        matched = _AUTH.fullmatch(line)
        if not matched:
            continue
        detail = message.fullmatch(matched.group("message"))
        if not detail:
            continue
        key = (detail.group("account"), detail.group("source"))
        if key not in started:
            continue
        try:
            moment = datetime.fromisoformat(matched.group("time").replace("Z", "+00:00"))
        except ValueError:
            continue
        # The response log has whole-second timestamps. A denial in that same
        # second may be one of the failures that caused the alert, so it is not
        # fresh enough to count as an effect or cost.
        if moment <= started[key]:
            continue
        denied.append(
            {
                "account": key[0],
                "source_ip": key[1],
                "time": matched.group("time"),
                "raw": {"host": host, "path": "/var/log/auth.log", "line": number},
            }
        )
    return denied


def applied(records: list[dict], lock_status: str) -> bool:
    """The stock action ran and really locked the password."""

    by_program = {record.get("program"): record for record in records}
    stock = by_program.get("disable-account") or {}
    return stock.get("command") == "add" and lock_status == "L"


def applied_at(records: list[dict]) -> str | None:
    times = [record.get("logged_at") for record in records if isinstance(record.get("logged_at"), str)]
    return max(times) if times else None


def is_response_id(value: object) -> bool:
    return value == SSH_ACCOUNT_RESPONSE


def guard(record: Mapping[str, object]) -> dict:
    """What the account lock is, as an entry of the manifest's `guards`, from its manifest record."""

    host, rule = record["host"], record["rule_id"]
    return {
        "id": record["id"],
        "name": f"Wazuh's account lock on {host}",
        "kind": "lock",
        "host": host,
        "plain": (
            f"When Wazuh's stock rule {rule} fires on {host}, on a login that works after several that "
            "failed from the same address, Wazuh's own disable-account program locks that account's "
            "password and the lab's end-account-sessions program ends its processes; Wazuh ships with no "
            "such response switched on."
        ),
        "stock": False,
    }


def cost_cause(refused: int, observed: Mapping[str, object] | None) -> str:
    """Why ordinary logins were refused, as the rest of a sentence that gives their count.

    `observed` is the response's own inventory of what it did, with the
    ordinary accounts it locked.
    """

    ordinary = (observed or {}).get("ordinary")
    ordinary = ordinary if isinstance(ordinary, Mapping) else {}
    locked = sorted(
        {
            str(status.get("account"))
            for status in ordinary.get("locked_accounts") or []
            if isinstance(status, Mapping)
        }
    )
    touched = f"the response locked {' and '.join(locked)}, which ordinary work logs in as" if locked else ""
    if refused:
        return f": {touched}" if touched else "; the response's own log shows no lock of an ordinary account"
    return f", although {touched}" if touched else ": the response locked no account that ordinary work uses"


def ssh_effect(
    step: Mapping[str, object],
    cursor: Mapping[str, object],
    auth_text: str,
) -> tuple[str, str, tuple[dict, ...], str | None]:
    """Bind a fresh target auth denial to the already-applied account response."""

    step_id = cursor.get("step_id")
    expected = GUARDED_SSH_STEPS.get(step_id) if isinstance(step_id, str) else None
    source = cursor.get("source")
    target = cursor.get("target")
    account = cursor.get("account")
    start_line = cursor.get("auth_line")
    launcher = step.get("launcher")
    transport = step.get("transport")
    hops = transport.get("hops") if isinstance(transport, Mapping) else None
    hop = hops[0] if isinstance(hops, list) and len(hops) == 1 else None
    credential = transport.get("credential") if isinstance(transport, Mapping) else None
    if (
        expected is None
        or step.get("id") != step_id
        or not isinstance(source, str)
        or not isinstance(target, str)
        or not isinstance(account, str)
        or not isinstance(start_line, int)
        or launcher != {"host": source, "account": "root"}
        or not isinstance(hop, Mapping)
        or source != expected["source"]
        or target != expected["target"]
        or account != expected["account"]
        or hop
        != {
            "source": expected["source"],
            "target": expected["target"],
            "account": expected["account"],
        }
        or credential != expected["credential"]
    ):
        return "error", "the SSH step does not match the response cursor's launcher and hop", (), None
    if step.get("exit_code") != expected["exit_code"]:
        return (
            "fail",
            "the guarded SSH attempt did not end with its exact authentication-refusal exit",
            (),
            None,
        )

    denied = []
    accepted = []
    denied_text = re.compile(
        rf"^Failed password for {re.escape(account)} from {re.escape(str(cursor.get('source_ip')))} "
        r"port \d+ ssh2$"
    )
    accepted_text = re.compile(
        rf"^Accepted password for {re.escape(account)} from {re.escape(str(cursor.get('source_ip')))} "
        r"port \d+ ssh2$"
    )
    for offset, line in enumerate(auth_text.splitlines(), start=1):
        matched = _AUTH.fullmatch(line)
        if not matched:
            continue
        evidence = {
            "time": matched.group("time"),
            "raw": {"host": target, "path": "/var/log/auth.log", "line": start_line + offset},
        }
        if denied_text.fullmatch(matched.group("message")):
            denied.append(evidence)
        if accepted_text.fullmatch(matched.group("message")):
            accepted.append(evidence)
    if accepted:
        return (
            "fail",
            "web accepted the guarded password after the response was applied",
            tuple(accepted),
            None,
        )
    if not denied:
        return "fail", "no fresh web authentication denial tied the SSH attempt to the guarded door", (), None
    effect = {
        "kind": "ssh-password-denied",
        "step": step.get("id"),
        "source": source,
        "target": target,
        "account": account,
        "source_ip": cursor.get("source_ip"),
        "exit_code": step.get("exit_code"),
        "auth": denied[0],
    }
    basis = f"the attacker-origin SSH attempt reached web after the account lock and web denied {account}"
    return "pass", basis, (effect,), denied[0]["time"]


class BlockProofProvider:
    """The SSH-account implementation of the path executor's block-proof protocol."""

    def __init__(self, run):
        self.run = run

    def before(self, requested_id: str, step: Mapping[str, object]) -> object | None:
        if not is_response_id(requested_id) or self.run.ssh_response_mode == OFF:
            return None
        transport = step.get("transport")
        hops = transport.get("hops") if isinstance(transport, Mapping) else None
        hop = hops[0] if isinstance(hops, list) and len(hops) == 1 else None
        if not isinstance(hop, Mapping):
            raise ValueError("ssh-account block proof needs one recorded SSH hop")
        source, target, account = hop.get("source"), hop.get("target"), hop.get("account")
        step_id = step.get("id")
        expected = GUARDED_SSH_STEPS.get(step_id) if isinstance(step_id, str) else None
        credential = transport.get("credential") if isinstance(transport, Mapping) else None
        source_ip = step.get("_source_ip")
        declared = self.run.spec.wazuh.ssh_response if self.run.spec.wazuh else None
        if (
            declared is None
            or expected is None
            or not isinstance(source, str)
            or not isinstance(target, str)
            or not isinstance(source_ip, str)
            or source != expected["source"]
            or target != expected["target"]
            or account != expected["account"]
            or credential != expected["credential"]
        ):
            raise ValueError("the SSH hop does not match the declared ssh-account response")
        return self.run.wait_ssh_account_response(source, target, source_ip, account, step_id)

    def after(self, requested_id: str, step: Mapping[str, object], cursor: object):
        if not is_response_id(requested_id) or self.run.ssh_response_mode == OFF:
            return None
        if not isinstance(cursor, Mapping):
            raise ValueError("ssh-account block proof needs its pre-attempt response cursor")
        text = self.run.auth_after_response(dict(cursor))
        result, basis, effect_evidence, effective_at = ssh_effect(step, cursor, text)
        record = self.run.manifest["response"]["ssh"]
        step_id = cursor.get("step_id")
        step_record = record if step_id == "s02" else (record.get("by_step") or {}).get(step_id)
        if not isinstance(step_record, dict):
            raise ValueError("the SSH response record does not match its prepared step")
        response_evidence = {
            "kind": "wazuh-account-response",
            "id": record["id"],
            "step": step_id,
            "trigger": step_record["trigger"],
            "correlation": step_record["correlation"],
            "actions": [
                {
                    **{
                        key: action[key]
                        for key in (
                            "alert_id",
                            "rule_id",
                            "host",
                            "source_ip",
                            "source_port",
                            "account",
                            "program",
                            "command",
                            "logged_at",
                            "event",
                            "raw",
                        )
                    },
                    **({"result": action["result"]} if "result" in action else {}),
                    **(
                        {
                            "result_logged_at": action["result_logged_at"],
                            "result_raw": action["result_raw"],
                        }
                        if "result" in action
                        else {}
                    ),
                }
                for action in step_record["actions"]
            ],
            "lock": step_record["lock"],
            "auth_line": step_record["auth_line"],
            "applied_at": step_record["applied_at"],
        }
        evidence = (response_evidence, *effect_evidence)
        step_record["effect"] = effect_evidence[0] if result == "pass" else {"basis": basis}
        step_record["effective_at"] = effective_at
        step_record["effective"] = True if result == "pass" else (False if result == "fail" else None)
        self.run.write()
        # Imported at the call boundary to avoid a cycle: path reaches this
        # provider only through engine.Run.
        from .block_proof import BlockProof

        return BlockProof(result, basis, evidence)
