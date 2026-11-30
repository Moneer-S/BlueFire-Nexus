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
WAIT_SECONDS = 45
ACTION_LOG_LIMIT = 1024 * 1024
AUTH_LOG_LIMIT = 8 * 1024 * 1024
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


def initial(
    response: SshResponse | None,
    host: str | None,
    mode: str,
    response_hosts: Iterable[str] = (),
) -> dict | None:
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
        # every account for which this rule fires on any enrolled agent.
        "applies_to": {
            "hosts": list(response_hosts) or ([host] if host is not None else []),
            "rule_id": response.rule_id,
            "account_filter": None,
        },
        "trigger": None,
        "actions": [],
        "lock": None,
        "applied_at": None,
        "effect": None,
        "effective_at": None,
        "effective": None,
        "evidence_error": None,
        "observed": {
            "agents": {},
            "actions": [],
            "action_count": 0,
            "by_host": [],
            "by_account": [],
            "by_source": [],
            "by_host_account_source": [],
            "account_status": [],
            "failed_ssh_after_action": [],
            "ordinary": {
                "jobs": [],
                "action_count": 0,
                "by_host": [],
                "by_account": [],
                "by_source": [],
                "by_host_account_source": [],
                "locked_accounts": [],
                "failed_ssh_after_action": [],
                "disrupted": False,
            },
        },
    }


def trigger(alerts: Iterable[dict], response: SshResponse, host: str, source_ip: str) -> dict | None:
    """The newest exact stock-rule alert for the guarded account and source."""

    matches = []
    for alert in alerts:
        rule, agent, data = alert.get("rule") or {}, alert.get("agent") or {}, alert.get("data") or {}
        if (
            str(rule.get("id")) == str(response.rule_id)
            and agent.get("name") == host
            and data.get("srcip") == source_ip
            and data.get("dstuser") == response.account
            and isinstance(alert.get("id"), str)
            and isinstance(alert.get("timestamp"), str)
        ):
            matches.append(alert)
    if not matches:
        return None
    alert = max(matches, key=lambda item: item["timestamp"])
    return {
        "alert_id": alert["id"],
        "time": alert["timestamp"],
        "host": host,
        "rule_id": response.rule_id,
        "source_ip": source_ip,
        "account": response.account,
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
        program = matched.group("program")
        if program not in PROGRAMS:
            continue
        try:
            message = json.loads(matched.group("message"))
        except ValueError as error:
            raise ValueError(f"malformed {program} response JSON on {host} line {number}") from error
        if not isinstance(message, dict):
            raise ValueError(f"malformed {program} response object on {host} line {number}")
        parameters = message.get("parameters")
        if not isinstance(parameters, dict):
            raise ValueError(f"malformed {program} response parameters on {host} line {number}")
        expected_program = f"active-response/bin/{program}"
        if parameters.get("program") != expected_program:
            raise ValueError(f"{program} response names another program on {host} line {number}")
        if message.get("command") == "result" and program == "end-account-sessions":
            result = parameters.get("bluefire_result")
            if (
                not isinstance(result, dict)
                or not isinstance(result.get("alert_id"), str)
                or not isinstance(result.get("account"), str)
                or not isinstance(result.get("status"), str)
            ):
                raise ValueError(f"malformed session response receipt on {host} line {number}")
            results.append(
                {
                    "line": number,
                    "logged_at": _time(matched.group("time")),
                    "result": result,
                }
            )
            continue
        alert = parameters.get("alert")
        data = alert.get("data") if isinstance(alert, dict) else None
        rule = alert.get("rule") if isinstance(alert, dict) else None
        agent = alert.get("agent") if isinstance(alert, dict) else None
        if (
            message.get("command") != "add"
            or not isinstance(alert, dict)
            or not isinstance(alert.get("id"), str)
            or not isinstance(agent, dict)
            or agent.get("name") != host
            or not isinstance(data, dict)
            or not isinstance(data.get("dstuser"), str)
            or not isinstance(data.get("srcip"), str)
            or not isinstance(rule, dict)
            or str(rule.get("id")) != str(rule_id)
        ):
            raise ValueError(f"malformed or mismatched {program} action on {host} line {number}")
        found.append(
            {
                "alert_id": alert["id"],
                "rule_id": rule_id,
                "host": host,
                "source_ip": data["srcip"],
                "account": data["dstuser"],
                "program": program,
                "command": "add",
                "logged_at": _time(matched.group("time")),
                "raw": {"host": host, "path": ACTIVE_RESPONSE_LOG, "line": number},
            }
        )
    for action in found:
        if action["program"] != "end-account-sessions":
            continue
        matches = [
            item
            for item in results
            if item["line"] > action["raw"]["line"]
            and item["result"].get("alert_id") == action["alert_id"]
            and item["result"].get("account") == action["account"]
        ]
        if len(matches) > 1:
            raise ValueError(f"duplicate session response receipts on {host} for {action['alert_id']}")
        if matches:
            completed = matches[0]
            action["result"] = completed["result"]
            action["result_logged_at"] = completed["logged_at"]
            action["result_raw"] = {
                "host": host,
                "path": ACTIVE_RESPONSE_LOG,
                "line": completed["line"],
            }
    return found


def actions(text: str, response: SshResponse, host: str, alert_id: str) -> list[dict]:
    """Read the two exact add records and custom completion for one selected alert."""

    found: dict[str, dict] = {}
    for action in inventory(text, host, response.rule_id):
        if action["alert_id"] == alert_id and action["account"] == response.account:
            found.setdefault(action["program"], action)
    return [found[name] for name in PROGRAMS if name in found]


def action_counts(records: Iterable[Mapping[str, object]], field: str) -> list[dict]:
    """Stable action totals for one inventory field."""

    counted: dict[str, int] = {}
    for record in records:
        value = record.get(field)
        if isinstance(value, str):
            counted[value] = counted.get(value, 0) + 1
    return [{field: value, "actions": counted[value]} for value in sorted(counted)]


def action_group_counts(records: Iterable[Mapping[str, object]]) -> list[dict]:
    """Stable action totals by the physical host, account and source together."""

    counted: dict[tuple[str, str, str], int] = {}
    for record in records:
        host, account, source_ip = record.get("host"), record.get("account"), record.get("source_ip")
        if isinstance(host, str) and isinstance(account, str) and isinstance(source_ip, str):
            key = (host, account, source_ip)
            counted[key] = counted.get(key, 0) + 1
    return [
        {"host": host, "account": account, "source_ip": source_ip, "actions": counted[key]}
        for key in sorted(counted)
        for host, account, source_ip in [key]
    ]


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
                "host": host,
                "account": key[0],
                "source_ip": key[1],
                "time": matched.group("time"),
                "raw": {"host": host, "path": "/var/log/auth.log", "line": number},
            }
        )
    return denied


def applied(records: list[dict], lock_status: str) -> bool:
    """Both actions completed and the stock response really locked the password."""

    by_program = {record.get("program"): record for record in records}
    custom = by_program.get("end-account-sessions") or {}
    custom_status = (custom.get("result") or {}).get("status")
    return (
        set(by_program) == set(PROGRAMS)
        and custom_status in {"processes-ended", "no-processes"}
        and lock_status == "L"
    )


def applied_at(records: list[dict]) -> str | None:
    times = [record.get("logged_at") for record in records if isinstance(record.get("logged_at"), str)]
    return max(times) if times else None


def is_response_id(value: object) -> bool:
    return value == SSH_ACCOUNT_RESPONSE


def ssh_effect(
    step: Mapping[str, object],
    cursor: Mapping[str, object],
    auth_text: str,
) -> tuple[str, str, tuple[dict, ...], str | None]:
    """Bind a fresh target auth denial to the already-applied account response."""

    source = cursor.get("source")
    target = cursor.get("target")
    account = cursor.get("account")
    start_line = cursor.get("auth_line")
    launcher = step.get("launcher")
    transport = step.get("transport")
    hops = transport.get("hops") if isinstance(transport, Mapping) else None
    hop = hops[0] if isinstance(hops, list) and len(hops) == 1 else None
    if (
        not isinstance(source, str)
        or not isinstance(target, str)
        or not isinstance(account, str)
        or not isinstance(start_line, int)
        or launcher != {"host": source, "account": "root"}
        or not isinstance(hop, Mapping)
        or hop.get("source") != source
        or hop.get("target") != target
        or hop.get("account") != account
    ):
        return "error", "the SSH step does not match the response cursor's launcher and hop", (), None
    if step.get("exit_code") != 5:
        return (
            "fail",
            "the password-list SSH attempt did not end by exhausting exact authentication denials",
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
    basis = "the attacker-origin SSH attempt reached web after the account lock and web denied webadmin"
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
        source_ip = step.get("_source_ip")
        declared = self.run.spec.wazuh.ssh_response if self.run.spec.wazuh else None
        if (
            declared is None
            or not isinstance(source, str)
            or not isinstance(target, str)
            or not isinstance(source_ip, str)
            or account != declared.account
        ):
            raise ValueError("the SSH hop does not match the declared ssh-account response")
        return self.run.wait_ssh_account_response(source, target, source_ip)

    def after(self, requested_id: str, step: Mapping[str, object], cursor: object):
        if not is_response_id(requested_id) or self.run.ssh_response_mode == OFF:
            return None
        if not isinstance(cursor, Mapping):
            raise ValueError("ssh-account block proof needs its pre-attempt response cursor")
        text = self.run.auth_after_response(dict(cursor))
        result, basis, effect_evidence, effective_at = ssh_effect(step, cursor, text)
        record = self.run.manifest["response"]["ssh"]
        response_evidence = {
            "kind": "wazuh-account-response",
            "id": record["id"],
            "trigger": record["trigger"],
            "actions": [
                {
                    **{
                        key: action[key]
                        for key in (
                            "alert_id",
                            "rule_id",
                            "host",
                            "source_ip",
                            "account",
                            "program",
                            "command",
                            "logged_at",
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
                for action in record["actions"]
            ],
            "lock": record["lock"],
            "applied_at": record["applied_at"],
        }
        evidence = (response_evidence, *effect_evidence)
        record["effect"] = effect_evidence[0] if result == "pass" else {"basis": basis}
        record["effective_at"] = effective_at
        record["effective"] = True if result == "pass" else (False if result == "fail" else None)
        self.run.write()
        # Imported at the call boundary to avoid a cycle: path reaches this
        # provider only through engine.Run.
        from .block_proof import BlockProof

        return BlockProof(result, basis, evidence)
