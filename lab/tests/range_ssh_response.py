"""Verify a hosted Wazuh response against retained alerts, action logs and auth lines."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml

PROGRAMS = {"disable-account", "end-account-sessions"}
ACTION_PATH = "/var/ossec/logs/active-responses.log"
AUTH_PATH = "/var/log/auth.log"
ACTION_LIMIT = 1024 * 1024
AUTH_LIMIT = 8 * 1024 * 1024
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


def retained_log(run: Path, host: str, path: str, limit: int) -> tuple[list[str], int, int]:
    file = run / "raw" / "hosts" / host / path.lstrip("/")
    need(file.is_file(), f"retained response evidence is missing: {host}:{path}")
    content = file.read_bytes()
    need(len(content) <= limit, f"retained response evidence exceeds its bound: {host}:{path}")
    return content.decode(encoding="utf-8").splitlines(), len(content), content.count(b"\n")


def raw_line(
    run: Path,
    reference: object,
    path: str,
    *,
    expected_host: str | None = None,
) -> str:
    need(isinstance(reference, dict), "response raw reference is absent")
    host = reference.get("host")
    need(
        isinstance(host, str)
        and (expected_host is None or host == expected_host)
        and reference.get("path") == path,
        "response raw reference names the wrong file",
    )
    lines, _, _ = retained_log(
        run,
        host,
        path,
        ACTION_LIMIT if path == ACTION_PATH else AUTH_LIMIT,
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


def counts(records: list[dict], field: str) -> list[dict]:
    found: dict[str, int] = {}
    for record in records:
        value = record.get(field)
        if isinstance(value, str):
            found[value] = found.get(value, 0) + 1
    return [{field: value, "actions": found[value]} for value in sorted(found)]


def group_counts(records: list[dict]) -> list[dict]:
    found: dict[tuple[str, str, str], int] = {}
    for record in records:
        host, account, source = record.get("host"), record.get("account"), record.get("source_ip")
        if isinstance(host, str) and isinstance(account, str) and isinstance(source, str):
            key = (host, account, source)
            found[key] = found.get(key, 0) + 1
    return [
        {"host": host, "account": account, "source_ip": source, "actions": found[key]}
        for key in sorted(found)
        for host, account, source in [key]
    ]


def ordinary_context(
    manifest: dict,
) -> tuple[dict[tuple[str, str, str], str], set[str], dict[str, str]]:
    """Declared SSH jobs and observed address ownership, independent of response summaries."""

    spec_record = manifest.get("spec")
    need(isinstance(spec_record, dict), "manifest has no retained spec")
    source_text = spec_record.get("text")
    digest = spec_record.get("sha256")
    need(isinstance(source_text, str) and isinstance(digest, str), "retained spec has no text or digest")
    need(
        hashlib.sha256(source_text.encode()).hexdigest() == digest, "retained spec hash differs from its text"
    )
    try:
        spec = yaml.safe_load(source_text)
    except yaml.YAMLError as error:
        raise ValueError("retained spec is malformed") from error
    need(isinstance(spec, dict), "retained spec is not an object")
    hosts = spec.get("hosts")
    need(isinstance(hosts, dict) and hosts, "retained spec has no hosts")

    containers = manifest.get("containers")
    need(
        isinstance(containers, dict) and set(containers) == set(hosts),
        "manifest containers differ from retained spec hosts",
    )
    address_hosts: dict[str, str] = {}
    for host, container in containers.items():
        addresses = container.get("addresses") if isinstance(container, dict) else None
        need(isinstance(addresses, dict) and addresses, f"manifest container {host} has no addresses")
        for address in addresses.values():
            need(isinstance(address, str) and address, f"manifest container {host} has a malformed address")
            owner = address_hosts.get(address)
            need(owner is None or owner == host, f"manifest address {address} belongs to multiple hosts")
            address_hosts[address] = host

    activity = spec.get("activity")
    jobs = activity.get("jobs") if isinstance(activity, dict) else None
    need(isinstance(jobs, list), "retained spec has no ordinary jobs")
    names = set()
    ssh_names = set()
    ssh_jobs: dict[tuple[str, str, str], str] = {}
    for job in jobs:
        need(isinstance(job, dict), "retained ordinary job is malformed")
        name = job.get("name")
        need(isinstance(name, str) and name and name not in names, "retained ordinary job names are invalid")
        names.add(name)
        if job.get("do") != "ssh":
            continue
        source_host = job.get("host")
        target_text = job.get("target")
        need(
            isinstance(source_host, str) and source_host in hosts and isinstance(target_text, str),
            f"ordinary SSH job {name} has malformed endpoints",
        )
        account, separator, target_host = target_text.partition("@")
        need(
            separator == "@" and account != "" and target_host in hosts and "@" not in target_host,
            f"ordinary SSH job {name} has a malformed target",
        )
        identity = (source_host, target_host, account)
        need(identity not in ssh_jobs, f"ordinary SSH job {name} has ambiguous attribution")
        ssh_jobs[identity] = name
        ssh_names.add(name)
    return ssh_jobs, ssh_names, address_hosts


def ordinary_job(
    record: dict,
    ssh_jobs: dict[tuple[str, str, str], str],
    ssh_names: set[str],
    address_hosts: dict[str, str],
) -> str | None:
    """Bind one response fact to a declared ordinary SSH job, if any."""

    source_host = address_hosts.get(record.get("source_ip"))
    if source_host is None:
        need("source_host" not in record, "response source host is not backed by a container address")
    else:
        need(record.get("source_host") == source_host, "response source host differs from its address")
    expected = ssh_jobs.get((source_host, record.get("host"), record.get("account")))
    claimed = record.get("ordinary_job")
    if claimed is not None:
        need(isinstance(claimed, str) and claimed in ssh_names, "response names an unknown ordinary SSH job")
    need(claimed == expected, "response ordinary job differs from its source, target, or account")
    return expected


def validate_account_state(status: dict, host: str) -> None:
    """Validate the primary passwd-status observation before using it as cost evidence."""

    account = status.get("account")
    need(
        status.get("host") == host and isinstance(account, str) and account, "response account state differs"
    )
    need(status.get("status") in {"L", "P", "NP"}, "response account state has an invalid raw status")
    need(status.get("command") == f"passwd -S {account}", "response account state names another command")
    instant(status.get("observed_at"))


def raw_inventory(agent_lines: dict[str, list[str]]) -> set[tuple[str, int, str]]:
    found = set()
    for host, lines in agent_lines.items():
        for number, line in enumerate(lines, start=1):
            for program in PROGRAMS:
                marker = f"active-response/bin/{program}: "
                if marker not in line:
                    continue
                payload = action_payload(line, program)
                parameters = payload.get("parameters") or {}
                need(
                    parameters.get("program") == f"active-response/bin/{program}",
                    "raw response payload names another program",
                )
                if payload.get("command") == "result" and program == "end-account-sessions":
                    continue
                alert = parameters.get("alert") or {}
                need(payload.get("command") == "add", "raw response line is neither an add nor a receipt")
                need(str((alert.get("rule") or {}).get("id")) == "40112", "raw action uses another rule")
                need((alert.get("agent") or {}).get("name") == host, "raw action names another agent")
                found.add((host, number, program))
    return found


def validate_observed(
    record: dict,
    manifest: dict,
    run: Path,
    agents: list[str],
    action_lines: dict[str, list[str]],
    action_bytes: dict[str, int],
    auth_lines: dict[str, list[str]],
    auth_bytes: dict[str, int],
) -> tuple[dict, dict, set[tuple[str, int, str]]]:
    ssh_jobs, ssh_names, address_hosts = ordinary_context(manifest)
    observed = record.get("observed")
    need(isinstance(observed, dict), "SSH response observations are absent")
    actions = observed.get("actions")
    need(
        isinstance(actions, list) and all(isinstance(action, dict) for action in actions),
        "observed response actions are malformed",
    )
    need(observed.get("action_count") == len(actions), "observed action count does not reconcile")
    evidence = observed.get("agents")
    need(
        isinstance(evidence, dict) and list(evidence) == agents,
        "response evidence does not cover every agent",
    )

    statuses = []
    for host in agents:
        item = evidence.get(host)
        need(isinstance(item, dict), f"response evidence for {host} is absent")
        _, _, action_line_count = retained_log(run, host, ACTION_PATH, ACTION_LIMIT)
        _, _, auth_line_count = retained_log(run, host, AUTH_PATH, AUTH_LIMIT)
        expected_action = {
            "host": host,
            "path": ACTION_PATH,
            "bytes": action_bytes[host],
            "lines": action_line_count,
        }
        expected_auth = {
            "host": host,
            "path": AUTH_PATH,
            "bytes": auth_bytes[host],
            "lines": auth_line_count,
        }
        need(item.get("action_log") == expected_action, f"response action-log receipt differs on {host}")
        need(item.get("auth_log") == expected_auth, f"response auth-log receipt differs on {host}")
        host_actions = [action for action in actions if action.get("host") == host]
        need(item.get("action_count") == len(host_actions), f"response action count differs on {host}")
        host_statuses = item.get("account_status")
        need(
            isinstance(host_statuses, list)
            and all(isinstance(status, dict) and status.get("host") == host for status in host_statuses),
            f"response account states differ on {host}",
        )
        for status in host_statuses:
            validate_account_state(status, host)
        statuses.extend(host_statuses)
    need(observed.get("account_status") == statuses, "aggregate response account states differ")

    references = set()
    ordinary_actions = []
    for action in actions:
        host = action.get("host")
        program = action.get("program")
        need(host in agents and program in PROGRAMS, "observed action names another host or program")
        need(action.get("rule_id") == 40112 and action.get("command") == "add", "observed action differs")
        account, source = action.get("account"), action.get("source_ip")
        alert_id = action.get("alert_id")
        need(
            all(isinstance(value, str) and value for value in (account, source, alert_id)),
            "observed action identity is incomplete",
        )
        reference = action.get("raw")
        line = raw_line(run, reference, ACTION_PATH, expected_host=host)
        key = (host, reference.get("line"), program)
        need(key not in references, "two observed actions use the same raw line")
        references.add(key)
        payload = action_payload(line, program)
        parameters = payload.get("parameters") or {}
        alert = parameters.get("alert") or {}
        data = alert.get("data") or {}
        need(parameters.get("program") == f"active-response/bin/{program}", "raw action program differs")
        need(payload.get("command") == "add" and alert.get("id") == alert_id, "raw action alert differs")
        need((alert.get("agent") or {}).get("name") == host, "raw action host differs")
        need(str((alert.get("rule") or {}).get("id")) == "40112", "raw action rule differs")
        need(data.get("dstuser") == account and data.get("srcip") == source, "raw action target differs")
        if ordinary_job(action, ssh_jobs, ssh_names, address_hosts) is not None:
            ordinary_actions.append(action)
        if program == "end-account-sessions":
            result = action.get("result")
            need(isinstance(result, dict) and result.get("alert_id") == alert_id, "session result differs")
            result_ref = action.get("result_raw")
            receipt_line = raw_line(run, result_ref, ACTION_PATH, expected_host=host)
            need(result_ref.get("line") > reference.get("line"), "session receipt precedes its action")
            receipt = action_payload(receipt_line, program)
            receipt_parameters = receipt.get("parameters") or {}
            need(
                receipt.get("command") == "result"
                and receipt_parameters.get("program") == "active-response/bin/end-account-sessions"
                and receipt_parameters.get("bluefire_result") == result,
                "raw session receipt differs",
            )
    need(references == raw_inventory(action_lines), "manifest response inventory differs from raw agent logs")

    affected = {(action.get("host"), action.get("account")) for action in actions}
    stated = [(status.get("host"), status.get("account")) for status in statuses]
    need(len(stated) == len(set(stated)) and set(stated) == affected, "account states do not cover actions")
    need(observed.get("by_host") == counts(actions, "host"), "response totals by host differ")
    need(observed.get("by_account") == counts(actions, "account"), "response totals by account differ")
    need(observed.get("by_source") == counts(actions, "source_ip"), "response totals by source differ")
    need(
        observed.get("by_host_account_source") == group_counts(actions),
        "response totals by host/account/source differ",
    )

    denials = observed.get("failed_ssh_after_action")
    need(isinstance(denials, list), "response denial evidence is absent")
    ordinary_denials = []
    for denial in denials:
        need(isinstance(denial, dict) and denial.get("host") in agents, "response denial host is absent")
        host = denial["host"]
        line = raw_line(run, denial.get("raw"), AUTH_PATH, expected_host=host)
        need(
            any(
                action.get("host") == host
                and action.get("account") == denial.get("account")
                and action.get("source_ip") == denial.get("source_ip")
                for action in actions
            ),
            "response denial has no matching action",
        )
        need(
            re.search(
                rf"Failed password for {re.escape(str(denial.get('account')))} from "
                rf"{re.escape(str(denial.get('source_ip')))} port \d+ ssh2$",
                line,
            )
            is not None,
            "response denial raw line differs",
        )
        if ordinary_job(denial, ssh_jobs, ssh_names, address_hosts) is not None:
            ordinary_denials.append(denial)

    ordinary = observed.get("ordinary")
    need(isinstance(ordinary, dict), "ordinary response cost was not measured")
    need(
        ordinary.get("jobs") == sorted({action["ordinary_job"] for action in ordinary_actions}),
        "ordinary response jobs differ from declared activity",
    )
    need(ordinary.get("action_count") == len(ordinary_actions), "ordinary action count does not reconcile")
    need(ordinary.get("by_host") == counts(ordinary_actions, "host"), "ordinary totals by host differ")
    need(
        ordinary.get("by_account") == counts(ordinary_actions, "account"), "ordinary totals by account differ"
    )
    need(
        ordinary.get("by_source") == counts(ordinary_actions, "source_ip"), "ordinary totals by source differ"
    )
    need(
        ordinary.get("by_host_account_source") == group_counts(ordinary_actions),
        "ordinary totals by host/account/source differ",
    )
    locked = ordinary.get("locked_accounts")
    denied = ordinary.get("failed_ssh_after_action")
    need(isinstance(locked, list) and isinstance(denied, list), "ordinary lock or denial evidence is absent")
    ordinary_pairs = {(action.get("host"), action.get("account")) for action in ordinary_actions}
    expected_locked = [
        status
        for status in statuses
        if (status.get("host"), status.get("account")) in ordinary_pairs and status.get("status") == "L"
    ]
    need(locked == expected_locked, "ordinary locked-account evidence differs")
    need(denied == ordinary_denials, "ordinary denial evidence differs")
    need(
        ordinary.get("disrupted") is bool(expected_locked or ordinary_denials),
        "ordinary disruption flag differs",
    )
    return observed, ordinary, references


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
    defense = manifest.get("defense") or {}
    agents = defense.get("agents")
    need(
        isinstance(agents, list)
        and agents
        and all(isinstance(host, str) and host for host in agents)
        and len(agents) == len(set(agents)),
        "manifest has no unique Wazuh agent inventory",
    )
    need(
        record.get("applies_to") == {"hosts": agents, "rule_id": 40112, "account_filter": None},
        "manager response scope is hidden or changed",
    )
    need(
        record.get("configured") is (expected_mode == "account"),
        "SSH manager configuration differs from case",
    )
    need(record.get("evidence_error") is None, "SSH response evidence failed during the range run")
    collected = defense.get("collected")
    need(isinstance(collected, dict), "Wazuh collection receipts are absent")
    action_lines: dict[str, list[str]] = {}
    action_bytes: dict[str, int] = {}
    auth_lines: dict[str, list[str]] = {}
    auth_bytes: dict[str, int] = {}
    for host in agents:
        receipts = collected.get(host)
        need(isinstance(receipts, dict), f"Wazuh collection receipts are absent for {host}")
        for path in (ACTION_PATH, AUTH_PATH):
            receipt = receipts.get(path)
            need(
                isinstance(receipt, dict) and receipt.get("copied") is True and not receipt.get("refused"),
                f"response evidence was not copied cleanly from {host}:{path}",
            )
        action_lines[host], action_bytes[host], _ = retained_log(run, host, ACTION_PATH, ACTION_LIMIT)
        auth_lines[host], auth_bytes[host], _ = retained_log(run, host, AUTH_PATH, AUTH_LIMIT)

    observed, ordinary, observed_references = validate_observed(
        record,
        manifest,
        run,
        agents,
        action_lines,
        action_bytes,
        auth_lines,
        auth_bytes,
    )
    actions = observed["actions"]
    locked = ordinary["locked_accounts"]
    denied = ordinary["failed_ssh_after_action"]

    if expected_mode == "off":
        need(
            record.get("trigger") is None and record.get("actions") == [], "an open case has response actions"
        )
        need(
            record.get("lock") is None and record.get("effect") is None and record.get("effective") is None,
            "an open case claims a response effect",
        )
        need(actions == [] and ordinary["action_count"] == 0, "an open case has response action inventory")
        return {"mode": "off", "actions": 0, "ordinary_actions": 0, "ordinary_disrupted": False}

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
    alerts = json_lines(run / ALERTS)
    need(
        any(
            alert.get("id") == alert_id
            and str((alert.get("rule") or {}).get("id")) == "40112"
            and (alert.get("agent") or {}).get("name") == "web"
            and (alert.get("data") or {}).get("dstuser") == "webadmin"
            and (alert.get("data") or {}).get("srcip") == source_ip
            for alert in alerts
        ),
        "the selected trigger is absent from retained Wazuh alerts",
    )
    selected = record.get("actions")
    need(isinstance(selected, list) and len(selected) == 2, "the guarded run lacks two selected actions")
    need(
        {action.get("program") for action in selected if isinstance(action, dict)} == PROGRAMS,
        "the selected response programs differ",
    )
    for action in selected:
        need(action.get("alert_id") == alert_id, "selected action belongs to another Wazuh alert")
        need(
            action.get("rule_id") == 40112 and action.get("host") == "web",
            "selected action has another rule or host",
        )
        need(
            action.get("account") == "webadmin" and action.get("source_ip") == source_ip,
            "selected action has another target",
        )
        need(action.get("command") == "add", "selected action was not applied")
        program = action["program"]
        reference = action.get("raw")
        payload = action_payload(raw_line(run, reference, ACTION_PATH, expected_host="web"), program)
        parameters = payload.get("parameters") or {}
        alert = parameters.get("alert") or {}
        need(
            payload.get("command") == "add" and alert.get("id") == alert_id,
            "raw action does not match selected alert",
        )
        need(parameters.get("program") == f"active-response/bin/{program}", "raw action program differs")
        need((alert.get("agent") or {}).get("name") == "web", "raw action names another agent")
        need(str((alert.get("rule") or {}).get("id")) == "40112", "raw action does not name stock rule")
        need(
            ("web", reference.get("line"), program) in observed_references,
            "selected action is absent from the full response inventory",
        )
        if program == "end-account-sessions":
            result = action.get("result")
            need(
                isinstance(result, dict) and result.get("alert_id") == alert_id,
                "session result has another alert",
            )
            need(
                result.get("status") in {"processes-ended", "no-processes"}, "session action did not complete"
            )
            receipt = action_payload(
                raw_line(run, action.get("result_raw"), ACTION_PATH, expected_host="web"), program
            )
            receipt_parameters = receipt.get("parameters") or {}
            need(
                receipt.get("command") == "result"
                and receipt_parameters.get("program") == "active-response/bin/end-account-sessions"
                and receipt_parameters.get("bluefire_result") == result,
                "raw session receipt differs",
            )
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
    auth_line = raw_line(run, (effect.get("auth") or {}).get("raw"), AUTH_PATH, expected_host="web")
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
    print(
        f"SSH response: {result['mode']}; ordinary actions: {result['ordinary_actions']}; disrupted: {result['ordinary_disrupted']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
