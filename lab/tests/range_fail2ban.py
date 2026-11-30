"""Verify stock fail2ban outcomes from retained raw daemon and kernel evidence."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import sys
from datetime import datetime
from pathlib import Path

CASES = {"ssh-fail2ban", "shop-fail2ban"}
RESPONSE_ID = "fail2ban-sshd"
SCHEMA = "bluefire.fail2ban-effect/1"
MARKER = "__BLUEFIRE_FAIL2BAN__"
PACKAGE_VERSION = "1.0.2-3ubuntu0.1"
RAW_ROOT = Path("raw/response/fail2ban")
MAX_TEXT = 256 * 1024
MAX_FINISH = 1024 * 1024
MAX_AUTH = 32 * 1024 * 1024
FAILURE = re.compile(
    r"(?:Failed (?:password|keyboard-interactive)|Invalid user|authentication failure)",
    re.IGNORECASE,
)
PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
PREREQUISITE_STEPS = {"s09", "t09"}

ORDINARY = (
    ("admin", "client", "web", "ops", "publickey", "/run/bluefire/job-admin/runs", "integer-line"),
    (
        "mistyped-admin",
        "client",
        "web",
        "siteadmin",
        "password",
        "/run/bluefire/job-mistyped-admin/runs",
        "integer-line",
    ),
    (
        "staff1-login",
        "client",
        "web",
        "staff1",
        "publickey",
        "/run/bluefire/job-staff1-login/runs",
        "integer-line",
    ),
    (
        "staff2-login",
        "client",
        "web",
        "staff2",
        "publickey",
        "/run/bluefire/job-staff2-login/runs",
        "integer-line",
    ),
    (
        "staff3-login",
        "client",
        "web",
        "staff3",
        "publickey",
        "/run/bluefire/job-staff3-login/runs",
        "integer-line",
    ),
    (
        "monitor",
        "build",
        "web",
        "monitor",
        None,
        "/run/bluefire/job-monitor/state",
        "launch-count-next-due-minute",
    ),
)


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def address(value: object, why: str) -> str:
    need(isinstance(value, str), why)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise ValueError(why) from error


def raw_path(run: Path, reference: object, expected: Path) -> Path:
    need(reference == expected.as_posix(), f"raw reference differs from {expected.as_posix()}")
    root = run.resolve()
    found = (run / expected).resolve()
    need(found.is_relative_to(root), "raw reference leaves the run folder")
    return found


def text_file(run: Path, reference: object, expected: Path, maximum: int = MAX_TEXT) -> str:
    found = raw_path(run, reference, expected)
    data = found.read_bytes()
    need(len(data) <= maximum, f"{expected.as_posix()} exceeded its byte bound")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"{expected.as_posix()} is not UTF-8") from error


def json_file(
    run: Path,
    reference: object,
    expected: Path,
    maximum: int = MAX_TEXT,
    *,
    canonical: bool = False,
) -> object:
    text = text_file(run, reference, expected, maximum)
    found = json.loads(text)
    if canonical:
        need(
            text == json.dumps(found, indent=2) + "\n",
            f"{expected.as_posix()} is not canonical JSON",
        )
    return found


def sections(text: str, expected: set[str]) -> dict[str, str]:
    """Parse exact marker framing; unframed or duplicate output is invalid."""

    found: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith(MARKER):
            name = line.removeprefix(MARKER)
            if name == "end":
                need(current is not None, "a fail2ban section ended without starting")
                current = None
            else:
                need(current is None, "a fail2ban section started before the previous one ended")
                need(name in expected and name not in found, "a fail2ban section is unknown or duplicated")
                found[name] = []
                current = name
            continue
        need(current is not None, "fail2ban probe output escaped its marker framing")
        found[current].append(line)
    need(current is None and set(found) == expected, "the fail2ban probe omitted a framed section")
    return {name: "\n".join(lines).strip() for name, lines in found.items()}


def section_bounds(found: dict[str, str], limits: dict[str, int]) -> None:
    for name, maximum in limits.items():
        need(len(found[name].encode()) <= maximum, f"the {name} section exceeded its byte bound")


def one_integer(text: str, label: str) -> int:
    values = re.findall(r"(?<![A-Za-z0-9])([0-9]+)(?![A-Za-z0-9])", text)
    need(bool(values), f"the stock {label} value is absent")
    return int(values[-1])


def runtime(text: str) -> dict:
    expected = {
        "fail2ban_package",
        "nftables_package",
        "ping",
        "status",
        "backend",
        "maxretry",
        "findtime",
        "bantime",
        "journalmatch",
        "actions",
        "dpkg_verify",
        "configuration",
    }
    found = sections(text, expected)
    need(found["fail2ban_package"] == PACKAGE_VERSION, "the stock fail2ban package version differs")
    need(bool(found["nftables_package"]), "the nftables package version is absent")
    need("pong" in found["ping"].lower() and "sshd" in found["status"], "the sshd jail is not live")
    need(
        all(
            marker in found["backend"]
            for marker in (
                "Jail 'sshd' uses systemd {}",
                "Initiated 'systemd' backend",
                "[sshd] Added journal match for:",
                "Jail is in operation now",
            )
        ),
        "the stock sshd jail did not start its systemd backend against the journal",
    )
    values = {
        "maxretry": one_integer(found["maxretry"], "maxretry"),
        "findtime_seconds": one_integer(found["findtime"], "findtime"),
        "bantime_seconds": one_integer(found["bantime"], "bantime"),
    }
    need(
        values == {"maxretry": 5, "findtime_seconds": 600, "bantime_seconds": 600},
        "stock jail timing differs",
    )
    need("_COMM=sshd" in found["journalmatch"], "the sshd journal match differs")
    actions = sorted(set(re.findall(r"\b([A-Za-z0-9_.-]*nftables[A-Za-z0-9_.-]*)\b", found["actions"])))
    need(actions == ["nftables"], "the stock jail does not declare the Noble nftables action")
    missing = []
    for line in found["dpkg_verify"].splitlines():
        match = re.fullmatch(
            r"missing\s+(/usr/share/(?:doc/fail2ban|man/man[15])/\S+)",
            line,
        )
        need(match is not None, "dpkg reports a changed fail2ban config, executable, or content file")
        missing.append(match.group(1))
    defaults = "/etc/fail2ban/jail.d/defaults-debian.conf"
    configuration = found["configuration"].splitlines()
    need(
        configuration == [f"f {defaults}"],
        "the distro jail configuration is absent, extended, or overridden",
    )
    return {
        "package_version": found["fail2ban_package"],
        "nftables_package_version": found["nftables_package"],
        "action": actions[0],
        "backend": "systemd",
        **values,
        "journalmatch": found["journalmatch"],
        "configuration_files": [defaults],
        "excluded_package_files": missing,
    }


def action(text: str, name: str) -> dict:
    found = sections(
        text,
        {
            "actionstart",
            "actionban",
            "actionunban",
            "port",
            "protocol",
            "chain_hook",
            "blocktype",
        },
    )
    need(
        name == "nftables",
        "the running action is not exactly stock fail2ban nftables",
    )
    need(
        found["port"].strip() in {"22", "ssh"}
        and found["protocol"].strip() == "tcp"
        and found["chain_hook"].strip() == "input"
        and re.fullmatch(r"reject(?:\s+.*)?", found["blocktype"].strip()) is not None,
        "the action is not an input-hook TCP/22 reject action",
    )

    def mutation(command: str, verb: str) -> tuple[str, str] | None:
        match = re.search(
            rf"(?s)\bnft\s+{verb}\s+element\s+\S+\s+(\S+)\s+(\S+)\s+"
            r"(?:\{[^}\\]*<ip>[^}\\]*\}|\\\{[^}\\]*<ip>[^}\\]*\\\})",
            command,
        )
        return (match.group(1), match.group(2)) if match is not None else None

    banned_mutation = mutation(found["actionban"], "add")
    unbanned_mutation = mutation(found["actionunban"], "delete")
    need(
        banned_mutation == ("f2b-table", "<addr_set>") and unbanned_mutation == banned_mutation,
        "the action does not add and remove one stock source set",
    )
    table, banned_set = banned_mutation
    table_pattern = rf"(?<!\S){re.escape(table)}(?=$|[\s;])"
    set_pattern = re.escape(banned_set)
    start = found["actionstart"]
    need(
        all(
            (
                re.search(rf"(?s)\bnft\s+add\s+table\s+\S+\s+{table_pattern}", start),
                re.search(
                    rf"(?s)\bnft\s+(?:--\s+)?add\s+chain\s+\S+\s+{table_pattern}"
                    r".*?\btype\s+filter\s+hook\s+input\b",
                    start,
                ),
                re.search(
                    rf"(?s)\bnft\s+add\s+set\s+\S+\s+{table_pattern}\s+"
                    rf"(?<!\S){set_pattern}(?!\S)",
                    start,
                ),
                re.search(
                    rf"(?s)\bnft\s+add\s+rule\s+\S+\s+{table_pattern}.*?"
                    rf"\btcp\s+dport\b.*?\b(?:ip|ip6)\s+saddr\s+@{set_pattern}"
                    r"(?!\S).*?\breject\b",
                    start,
                ),
            )
        ),
        "the action does not build an input-hook TCP/22 source-set reject rule",
    )
    return {
        "name": name,
        "actionstart": found["actionstart"],
        "actionban": found["actionban"],
        "actionunban": found["actionunban"],
        "port": 22,
    }


def status(text: str, source_ip: str) -> dict:
    need("Status for the jail: sshd" in text, "the retained jail status is not sshd")

    def number(label: str) -> int:
        values = re.findall(rf"(?m)^.*{re.escape(label)}:\s*([0-9]+)\s*$", text)
        need(len(values) == 1, f"the retained jail status has no unique {label.lower()}")
        return int(values[0])

    lists = re.findall(r"(?m)^.*Banned IP list:\s*(.*?)\s*$", text)
    need(len(lists) == 1, "the retained jail status has no unique banned IP list")
    banned_ips = [address(value, "the banned list has a malformed address") for value in lists[0].split()]
    current = number("Currently banned")
    total = number("Total banned")
    need(current == len(banned_ips) and total >= current, "the jail ban counters contradict its list")
    return {
        "banned": source_ip in banned_ips,
        "currently_banned": current,
        "total_banned": total,
        "banned_ips": banned_ips,
    }


def nested_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [found for item in value for found in nested_strings(item)]
    if isinstance(value, dict):
        return [found for item in value.values() for found in nested_strings(item)]
    return []


def nested_keys(value: object) -> set[str]:
    if isinstance(value, list):
        return {found for item in value for found in nested_keys(item)}
    if isinstance(value, dict):
        return set(value) | {found for item in value.values() for found in nested_keys(item)}
    return set()


def has_address(value: object, source_ip: str) -> bool:
    for candidate in nested_strings(value):
        candidate = candidate.removesuffix("/32").removesuffix("/128")
        try:
            if str(ipaddress.ip_address(candidate)) == source_ip:
                return True
        except ValueError:
            continue
    return False


def matches_source_set(expression: object, set_name: str, source_ip: str) -> bool:
    if not isinstance(expression, list):
        return False
    protocol = "ip6" if ipaddress.ip_address(source_ip).version == 6 else "ip"
    for clause in expression:
        match = clause.get("match") if isinstance(clause, dict) else None
        if not isinstance(match, dict):
            continue
        left = match.get("left")
        payload = left.get("payload") if isinstance(left, dict) else None
        if not isinstance(payload, dict):
            continue
        if payload.get("protocol") != protocol or payload.get("field") != "saddr":
            continue
        if match.get("op") not in {"==", "in"}:
            continue
        if match.get("right") in {set_name, f"@{set_name}"}:
            return True
    return False


def matches_tcp_ssh(expression: object) -> bool:
    if not isinstance(expression, list):
        return False
    for clause in expression:
        match = clause.get("match") if isinstance(clause, dict) else None
        if not isinstance(match, dict) or match.get("op") != "==":
            continue
        right = match.get("right")
        if right != 22 and right != {"set": [22]}:
            continue
        left = match.get("left")
        payload = left.get("payload") if isinstance(left, dict) else None
        if isinstance(payload, dict) and payload.get("protocol") == "tcp" and payload.get("field") == "dport":
            return True
    return False


def nft_ban(text: str, source_ip: str) -> dict | None:
    document = json.loads(text)
    need(
        isinstance(document, dict) and isinstance(document.get("nftables"), list),
        "the nft receipt is not a ruleset",
    )
    items = document["nftables"]
    need(all(isinstance(item, dict) for item in items), "the nft ruleset has a non-object item")
    tables = {
        (str(data.get("family")), str(data.get("name")))
        for item in items
        if isinstance((data := item.get("table")), dict)
    }
    chains: dict[tuple[str, str, str], dict] = {}
    sets: dict[tuple[str, str, str], bool] = {}
    for item in items:
        if isinstance((data := item.get("chain")), dict):
            chains[(str(data.get("family")), str(data.get("table")), str(data.get("name")))] = data
        if isinstance((data := item.get("set")), dict):
            key = (str(data.get("family")), str(data.get("table")), str(data.get("name")))
            sets[key] = has_address(data.get("elem"), source_ip)
        if isinstance((data := item.get("element")), dict):
            key = (str(data.get("family")), str(data.get("table")), str(data.get("name")))
            sets[key] = sets.get(key, False) or has_address(data.get("elem"), source_ip)
    for (family, table, set_name), member in sorted(sets.items()):
        if not member or family != "inet" or table != "f2b-table" or (family, table) not in tables:
            continue
        for item in items:
            rule = item.get("rule")
            if not isinstance(rule, dict) or (str(rule.get("family")), str(rule.get("table"))) != (
                family,
                table,
            ):
                continue
            chain_name = str(rule.get("chain"))
            chain = chains.get((family, table, chain_name))
            expression = rule.get("expr")
            if not isinstance(chain, dict) or chain.get("type") != "filter" or chain.get("hook") != "input":
                continue
            if not matches_source_set(expression, set_name, source_ip):
                continue
            if not matches_tcp_ssh(expression):
                continue
            verdicts = {
                next(iter(clause))
                for clause in expression
                if isinstance(clause, dict)
                and len(clause) == 1
                and next(iter(clause)) in {"accept", "drop", "reject"}
            }
            need("drop" not in verdicts, "the fail2ban rule has an unexpected drop verdict")
            if "reject" in verdicts:
                return {
                    "family": family,
                    "table": table,
                    "chain": chain_name,
                    "set": set_name,
                    "source_ip": source_ip,
                    "protocol": "tcp",
                    "port": 22,
                    "verdict": "reject",
                }
    return None


def tcp(receipt: object) -> dict:
    need(
        isinstance(receipt, dict) and set(receipt) == {"returncode", "stdout", "stderr"},
        "the TCP receipt shape differs",
    )
    code, stdout, stderr = receipt["returncode"], receipt["stdout"], receipt["stderr"]
    need(
        type(code) is int and isinstance(stdout, str) and isinstance(stderr, str),
        "the TCP receipt fields are malformed",
    )
    need(len(stdout.encode()) <= 4096 and len(stderr.encode()) <= 4096, "the TCP receipt exceeded its bound")
    banner = stdout.splitlines()[0] if stdout.splitlines() else ""
    refused = "bash: connect: Connection refused\nbash: line 1: /dev/tcp/web/22: Connection refused\n"
    if code in {2, 3}:
        outcome = "connected"
    elif code == 0 and stderr == "" and re.fullmatch(r"SSH-2\.0-[^\r\n]{1,255}\r?\n", stdout) is not None:
        outcome = "connected"
    elif code == 1 and stdout == "" and stderr.replace("\r\n", "\n") == refused:
        outcome = "denied"
    else:
        outcome = "error"
    return {
        "outcome": outcome,
        "returncode": code,
        "banner_prefix": "SSH-2.0-" if banner.startswith("SSH-2.0-") else None,
    }


def journal(text: str, source_ip: str) -> dict:
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        item = json.loads(line)
        need(
            isinstance(item, dict)
            and item.get("_TRANSPORT") == "syslog"
            and item.get("SYSLOG_IDENTIFIER") == "sshd"
            and item.get("_COMM") == "sshd"
            and isinstance(item.get("MESSAGE"), str),
            f"journal line {number} is not a real sshd syslog record",
        )
        records.append(item)
    source = re.compile(rf"\bfrom\s+{re.escape(source_ip)}(?=\s|$)")
    failed = sum(1 for item in records if source.search(item["MESSAGE"]) and FAILURE.search(item["MESSAGE"]))
    return {
        "records": len(records),
        "failed_records": failed,
        "transports": sorted({"syslog" for _ in records}),
    }


def daemon(text: str, source_ip: str) -> dict:
    match = re.compile(rf"\[sshd\]\s+Ban\s+{re.escape(source_ip)}(?:\s|$)")
    return {"ban_records": sum(1 for line in text.splitlines() if match.search(line))}


def ssh_denial(run: Path, step: dict) -> dict:
    """Reparse the actual retained OpenSSH failure, not the provider's receipt."""

    identifier = step.get("id")
    need(
        isinstance(identifier, str) and PLAIN.fullmatch(identifier) is not None,
        "a blocked step id is invalid",
    )
    expected = Path("raw/steps") / identifier / "stderr"
    stderr = text_file(run, expected.as_posix(), expected, 64 * 1024)
    need(
        stderr
        in {
            "ssh: connect to host web port 22: Connection refused\n",
            "ssh: connect to host web port 22: Connection refused\r\n",
        },
        f"{identifier} was not an actual web TCP/22 connection refusal",
    )
    need(step.get("exit_code") == 255, f"{identifier} did not retain OpenSSH exit 255")
    prerequisite = step.get("prereq_passed")
    need(type(prerequisite) is bool, f"{identifier} has no observed prerequisite result")
    return {
        "phase": "step" if prerequisite else "prerequisite",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }


def attempt(
    *,
    run: Path,
    step: dict,
    source_ip: str,
    control_ip: str,
    cursor_text: str,
    finish_text: str,
    attacker_receipt: object,
    control_receipt: object,
) -> dict:
    """Independently reduce one closed attempt window to its exact effect record."""

    identifier = step.get("id")
    need(
        isinstance(identifier, str) and PLAIN.fullmatch(identifier) is not None,
        "a fail2ban step id is invalid",
    )
    before = sections(
        cursor_text,
        {"journal_cursor", "fail2ban_offset", "before_status", "before_nft"},
    )
    finish = sections(finish_text, {"after_status", "after_nft", "journal", "fail2ban"})
    section_bounds(
        before,
        {"journal_cursor": 1024, "fail2ban_offset": 128, "before_status": 32 * 1024, "before_nft": MAX_TEXT},
    )
    section_bounds(
        finish,
        {
            "after_status": 32 * 1024,
            "after_nft": MAX_TEXT,
            "journal": MAX_TEXT,
            "fail2ban": MAX_TEXT,
        },
    )
    need(
        re.fullmatch(r"-- cursor:\s*\S+", before["journal_cursor"]) is not None,
        "the journal cursor is absent or malformed",
    )
    need(
        before["fail2ban_offset"].isdigit() and int(before["fail2ban_offset"]) >= 0,
        "the fail2ban log offset is invalid",
    )
    before_status = status(before["before_status"], source_ip)
    after_status = status(finish["after_status"], source_ip)
    before_nft = nft_ban(before["before_nft"], source_ip)
    after_nft = nft_ban(finish["after_nft"], source_ip)
    control_status = status(finish["after_status"], control_ip)
    control_nft = nft_ban(finish["after_nft"], control_ip)
    journal_record = journal(finish["journal"], source_ip)
    daemon_record = daemon(finish["fail2ban"], source_ip)
    attacker = tcp(attacker_receipt)
    control = tcp(control_receipt)

    need(before_status["banned"] is (before_nft is not None), "pre-attempt ticket and nft state disagree")
    need(
        not control_status["banned"] and control_nft is None and control["outcome"] == "connected",
        "the clean control source was banned or could not reach the SSH listener",
    )

    proved = False
    denial = None
    if not after_status["banned"]:
        need(attacker["outcome"] == "connected", "an unbanned source did not reach the live SSH listener")
        reason = "source-not-banned"
    elif after_nft is None:
        reason = "nft-source-membership-absent"
    else:
        if attacker["outcome"] == "connected":
            reason = "attacker-tcp22-not-denied"
        else:
            need(attacker["outcome"] == "denied", "the proved source still reached TCP/22")
            if not before_status["banned"]:
                need(
                    daemon_record["ban_records"] >= 1, "the first ban has no fresh source-specific Ban record"
                )
                need(
                    journal_record["failed_records"] >= 1,
                    "the first ban has no fresh source-specific SSH failure",
                )
            reason = "published-step-denial-absent"

    result = {
        "schema": SCHEMA,
        "proved": proved,
        "reason": reason,
        "response_id": RESPONSE_ID,
        "step": identifier,
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": source_ip,
        "jail": "sshd",
        "ticket": {
            "before_banned": before_status["banned"],
            "after_banned": after_status["banned"],
            "currently_banned": after_status["currently_banned"],
            "total_banned": after_status["total_banned"],
        },
        "nftables": after_nft,
        "effect": {
            "attacker_tcp22": attacker["outcome"],
            "control_tcp22": control["outcome"],
        },
        "journal": journal_record,
        "fail2ban": daemon_record,
        "control": {"host": "inet", "source_ip": control_ip},
        "ssh_denial": denial,
    }
    return result


def host_raw(run: Path, host: str, absolute: str, maximum: int = MAX_TEXT) -> tuple[str, str]:
    need(absolute.startswith("/") and ".." not in Path(absolute).parts, "an activity raw path is unsafe")
    relative = Path("raw/hosts") / host / absolute.removeprefix("/")
    return relative.as_posix(), text_file(run, relative.as_posix(), relative, maximum)


def integer_state(text: str, format_name: str) -> int:
    if format_name == "integer-line":
        match = re.fullmatch(r"([0-9]+)\n?", text)
    else:
        match = re.fullmatch(r"([0-9]+)\s+([0-9]+)\n?", text)
    need(match is not None, "an ordinary launch counter is malformed")
    return int(match.group(1))


def auth_successes(
    text: str,
    *,
    method: str,
    account: str,
    source_ip: str,
    start: float,
    end: float,
) -> int:
    accepted = re.compile(
        rf"^(?P<when>\S+)\s+\S+\s+sshd\[[0-9]+\]: Accepted {re.escape(method)} for {re.escape(account)} "
        rf"from {re.escape(source_ip)} port [0-9]+ ssh2(?:\b|:)",
    )
    successes = 0
    for line in text.splitlines():
        match = accepted.search(line)
        if match is None:
            continue
        try:
            when = datetime.fromisoformat(match.group("when").replace("Z", "+00:00")).timestamp()
        except ValueError as error:
            raise ValueError("an ordinary SSH acceptance has an invalid time") from error
        if start <= when <= end:
            successes += 1
    return successes


def monitor_success(text: str, start: float, end: float) -> int:
    expected = {"web", "db"}
    attempted: dict[str, list[tuple[int, int]]] = {target: [] for target in expected}
    completed: set[str] = set()
    for line in text.splitlines():
        if line.startswith("attempted "):
            parts = line.split()
            need(len(parts) == 4 and parts[1] in expected, "the monitor attempted line is malformed")
            try:
                first, last = int(parts[2]), int(parts[3])
            except ValueError as error:
                raise ValueError("the monitor port interval is malformed") from error
            need(
                1 <= first <= last <= 65535 and last == min(first + 31, 65535),
                "the monitor port interval differs",
            )
            attempted[parts[1]].append((first, last))
        elif line.startswith("complete "):
            parts = line.split()
            need(
                len(parts) == 4
                and parts[1] in expected
                and parts[2] == "65535"
                and parts[1] not in completed,
                "the monitor completion line is malformed or duplicated",
            )
            try:
                when = float(parts[3])
            except ValueError as error:
                raise ValueError("the monitor completion time is malformed") from error
            need(start <= when <= end, "the monitor completion falls outside the ordinary window")
            completed.add(parts[1])
    if completed != expected:
        return 0
    for target in expected:
        next_port = 1
        for first, last in attempted[target]:
            need(first == next_port, f"the monitor has a gap before {target} port {first}")
            next_port = last + 1
        need(next_port == 65536, f"the monitor did not reach {target} port 65535")
    return 1


def ordinary_jobs(
    run: Path,
    counters: object,
    activity: object,
    client_ip: str,
    windows: dict[str, tuple[float, float]],
) -> list[dict]:
    need(isinstance(counters, list) and len(counters) == len(ORDINARY), "ordinary counters are incomplete")
    need(
        isinstance(activity, dict) and set(activity) == {item[0] for item in ORDINARY},
        "ordinary raw activity map differs",
    )
    auth_reference = "raw/hosts/web/var/log/auth.log"
    auth_text = text_file(run, auth_reference, Path(auth_reference), MAX_AUTH)
    measured = []
    for receipt, expected in zip(counters, ORDINARY, strict=True):
        name, source, target, account, method, absolute, format_name = expected
        need(
            isinstance(receipt, dict)
            and set(receipt) == {"name", "source_host", "target_host", "account", "path", "format", "text"},
            f"the {name} counter receipt shape differs",
        )
        launched_path, launched_text = host_raw(run, source, absolute)
        need(
            {
                key: receipt.get(key)
                for key in ("name", "source_host", "target_host", "account", "path", "format")
            }
            == {
                "name": name,
                "source_host": source,
                "target_host": target,
                "account": account,
                "path": launched_path,
                "format": format_name,
            },
            f"the {name} counter identity differs",
        )
        need(receipt.get("text") == launched_text, f"the {name} counter differs from copied raw state")
        runs = integer_state(launched_text, format_name)
        need(runs >= 1, f"the {name} ordinary job never launched")
        evidence = activity[name]
        need(
            isinstance(evidence, dict) and set(evidence) == {"launched", "successes"},
            f"the {name} activity raw references differ",
        )
        need(evidence["launched"] == launched_path, f"the {name} launch raw reference differs")
        start, end = windows[source]
        if method is not None:
            need(evidence["successes"] == auth_reference, f"the {name} success raw reference differs")
            successes = auth_successes(
                auth_text,
                method=method,
                account=account,
                source_ip=client_ip,
                start=start,
                end=end,
            )
        else:
            output = "/run/bluefire/job-monitor/output"
            success_path, output_text = host_raw(run, source, output, 2 * 1024 * 1024)
            need(evidence["successes"] == success_path, "the monitor success raw reference differs")
            successes = monitor_success(output_text, start, end)
            need(runs <= 1, "more monitor launches exist than the retained output can prove")
        need(0 <= successes <= runs, f"the {name} successes exceed its raw launches")
        measured.append(
            {
                "name": name,
                "source_host": source,
                "target_host": target,
                "account": account,
                "runs": runs,
                "successes": successes,
                "refused": runs - successes,
            }
        )
    return measured


def verify_control(run: Path, raw: object, recorded: object, control_ip: str) -> None:
    need(isinstance(raw, dict) and set(raw) == {"cursor", "tcp"}, "the control raw inventory differs")
    cursor_path = RAW_ROOT / "control/cursor.txt"
    cursor = sections(
        text_file(run, raw["cursor"], cursor_path, MAX_FINISH),
        {"journal_cursor", "fail2ban_offset", "before_status", "before_nft"},
    )
    section_bounds(
        cursor,
        {"journal_cursor": 1024, "fail2ban_offset": 128, "before_status": 32 * 1024, "before_nft": MAX_TEXT},
    )
    observed_status = status(cursor["before_status"], control_ip)
    membership = nft_ban(cursor["before_nft"], control_ip)
    tcp_path = RAW_ROOT / "control/tcp.txt"
    observed_tcp = tcp(json_file(run, raw["tcp"], tcp_path, canonical=True))
    need(
        not observed_status["banned"] and membership is None and observed_tcp["outcome"] == "connected",
        "the declared control source was not clean and connected",
    )
    expected = {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": control_ip,
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {
            "connected": True,
            "returncode": 0,
            "banner_prefix": "SSH-2.0-",
        },
    }
    need(recorded == expected, "the manifest control result differs from retained raw evidence")


def verify_ordinary(
    run: Path,
    raw: object,
    recorded: object,
    client_ip: str,
    windows: dict[str, tuple[float, float]],
) -> dict:
    need(
        isinstance(raw, dict) and set(raw) == {"cursor", "status", "nft", "tcp", "counters", "activity"},
        "the ordinary raw inventory differs",
    )
    root = RAW_ROOT / "ordinary"
    cursor = sections(
        text_file(run, raw["cursor"], root / "cursor.txt", MAX_FINISH),
        {"journal_cursor", "fail2ban_offset", "before_status", "before_nft"},
    )
    section_bounds(
        cursor,
        {"journal_cursor": 1024, "fail2ban_offset": 128, "before_status": 32 * 1024, "before_nft": MAX_TEXT},
    )
    status_text = text_file(run, raw["status"], root / "status.txt")
    nft_text = text_file(run, raw["nft"], root / "nft.json")
    need(status_text.strip() == cursor["before_status"], "ordinary status differs from its raw cursor")
    need(nft_text.strip() == cursor["before_nft"], "ordinary nft ruleset differs from its raw cursor")
    observed_status = status(status_text, client_ip)
    membership = nft_ban(nft_text, client_ip)
    observed_tcp = tcp(json_file(run, raw["tcp"], root / "tcp.txt", canonical=True))
    need(
        observed_status["banned"] is (membership is not None),
        "ordinary source ticket and nft membership disagree",
    )
    expected_outcome = "denied" if observed_status["banned"] else "connected"
    need(observed_tcp["outcome"] == expected_outcome, "ordinary source TCP result contradicts its ban state")
    counters = json_file(run, raw["counters"], root / "counters.txt", canonical=True)
    jobs = ordinary_jobs(run, counters, raw["activity"], client_ip, windows)
    expected = {
        "source_host": "client",
        "source_ip": client_ip,
        "banned": observed_status["banned"],
        "tcp22": {
            "connected": observed_tcp["outcome"] == "connected",
            "returncode": observed_tcp["returncode"],
            "banner_prefix": observed_tcp["banner_prefix"],
        },
        "jobs": jobs,
        "measured": True,
    }
    need(recorded == expected, "ordinary manifest cost differs from independently parsed raw evidence")
    return expected


def activity_windows(activity: object) -> dict[str, tuple[float, float]]:
    need(isinstance(activity, dict), "the ordinary activity window is absent")
    go, stop = activity.get("go"), activity.get("stop")
    need(isinstance(go, dict) and isinstance(stop, dict), "the ordinary activity window is malformed")
    windows = {}
    for host in ("client", "build"):
        start, end = go.get(host), stop.get(host)
        need(
            type(start) in {int, float}
            and type(end) in {int, float}
            and math.isfinite(float(start))
            and math.isfinite(float(end))
            and end > start,
            f"the {host} ordinary activity window is malformed",
        )
        windows[host] = (float(start), float(end))
    return windows


def verify_runtime(record: dict, observed: dict, observed_action: dict) -> None:
    need(
        record.get("id") == RESPONSE_ID
        and record.get("mode") == "sshd"
        and record.get("host") == "web"
        and record.get("capability") == "NET_ADMIN",
        "the fail2ban provider identity differs",
    )
    need(
        record.get("package")
        == {
            "name": "fail2ban",
            "expected_version": PACKAGE_VERSION,
            "observed_version": PACKAGE_VERSION,
        },
        "the fail2ban package pin was not observed",
    )
    nft_package = record.get("nftables_package")
    need(
        isinstance(nft_package, dict)
        and nft_package.get("name") == "nftables"
        and nft_package.get("observed_version") == observed["nftables_package_version"],
        "the nftables package observation differs",
    )
    jail = record.get("jail")
    need(
        isinstance(jail, dict)
        and jail
        == {
            "name": "sshd",
            "enabled": True,
            "backend": "systemd",
            "banaction": "nftables",
            "port": 22,
            "maxretry": 5,
            "findtime_seconds": 600,
            "bantime_seconds": 600,
            "journalmatch": observed["journalmatch"],
        },
        "the effective stock jail values differ",
    )
    need(record.get("action") == observed_action, "the manifest action differs from its raw probe")
    need(record.get("stock_configuration") is True, "the running jail is not the distro stock configuration")
    need(record.get("verified") is True and record.get("error") is None, "the stock runtime was not verified")


def indexed_attempt(
    run: Path,
    step: dict,
    entry: object,
    phase: str,
    attacker_ip: str,
    control_ip: str,
) -> dict:
    identifier = step["id"]
    need(phase in {"prerequisite", "step"}, f"the {identifier} attempt phase differs")
    need(
        isinstance(entry, dict) and set(entry) == {"proved", "reason", "files"},
        f"the {identifier} {phase} raw attempt entry differs",
    )
    files = entry["files"]
    need(
        isinstance(files, dict)
        and set(files) == {"cursor", "finish", "attacker_tcp", "control_tcp", "effect"},
        f"the {identifier} {phase} raw file inventory differs",
    )
    folder = RAW_ROOT / "steps" / identifier / phase
    observed = attempt(
        run=run,
        step=step,
        source_ip=attacker_ip,
        control_ip=control_ip,
        cursor_text=text_file(run, files["cursor"], folder / "cursor.txt", MAX_FINISH),
        finish_text=text_file(run, files["finish"], folder / "finish.txt", MAX_FINISH),
        attacker_receipt=json_file(
            run,
            files["attacker_tcp"],
            folder / "attacker-tcp.txt",
            canonical=True,
        ),
        control_receipt=json_file(
            run,
            files["control_tcp"],
            folder / "control-tcp.txt",
            canonical=True,
        ),
    )
    block = step.get("block")
    if isinstance(block, dict) and block.get("response") == RESPONSE_ID and block.get("result") == "pass":
        denial = ssh_denial(run, step)
        if denial["phase"] == phase:
            need(
                observed["reason"] == "published-step-denial-absent",
                f"the passing {identifier} block has no independently observed live ban",
            )
            observed = {
                **observed,
                "proved": True,
                "reason": None,
                "ssh_denial": denial,
            }
            need(
                isinstance(block.get("evidence"), list) and observed in block["evidence"],
                f"the {identifier} path block evidence differs from its raw effect",
            )
    effect = json_file(run, files["effect"], folder / "effect.json", canonical=True)
    need(isinstance(effect, dict), f"the {identifier} {phase} effect is not an object")
    need(
        effect.get("reason") != "evidence-error",
        f"the {identifier} {phase} evidence is inconclusive",
    )
    need(
        effect == observed,
        f"the {identifier} {phase} effect differs from independently parsed raw evidence",
    )
    need(
        entry["proved"] is observed["proved"] and entry["reason"] == observed["reason"],
        f"the {identifier} {phase} raw index differs from its effect",
    )
    return observed


def verify_attempts(
    run: Path,
    manifest: dict,
    record: dict,
    raw: object,
    prerequisites: object,
    attacker_ip: str,
    control_ip: str,
) -> list[dict]:
    path = manifest.get("path")
    need(isinstance(path, dict) and isinstance(path.get("steps"), list), "the executed path is absent")
    steps = path["steps"]
    need(all(isinstance(step, dict) for step in steps), "an executed path step is malformed")
    expected = [step for step in steps if step.get("id") != "t01"]
    identifiers = [step.get("id") for step in expected]
    need(
        all(
            isinstance(identifier, str) and PLAIN.fullmatch(identifier) is not None
            for identifier in identifiers
        )
        and len(set(identifiers)) == len(identifiers),
        "the attempted SSH step identities are malformed or repeated",
    )
    need(
        isinstance(raw, dict) and set(raw) == set(identifiers),
        "the raw attempt inventory is incomplete or extra",
    )
    prerequisite_identifiers = {
        step["id"]
        for step in expected
        if step["id"] in PREREQUISITE_STEPS and step.get("prereq_passed") is True
    }
    for step in expected:
        if step["id"] in PREREQUISITE_STEPS:
            need(
                type(step.get("prereq_passed")) is bool,
                f"the {step['id']} prerequisite result is absent",
            )
    need(
        isinstance(prerequisites, dict) and set(prerequisites) == prerequisite_identifiers,
        "the raw prerequisite attempt inventory is incomplete or extra",
    )
    positives = []
    for step in expected:
        identifier = step["id"]
        if identifier in prerequisite_identifiers:
            prerequisite = indexed_attempt(
                run,
                step,
                prerequisites[identifier],
                "prerequisite",
                attacker_ip,
                control_ip,
            )
            need(
                prerequisite["proved"] is False
                and prerequisite["reason"] == "source-not-banned"
                and prerequisite["ssh_denial"] is None,
                f"the passing {identifier} prerequisite was not a measured no-ban window",
            )
        canonical_phase = (
            "prerequisite"
            if identifier in PREREQUISITE_STEPS and step.get("prereq_passed") is False
            else "step"
        )
        observed = indexed_attempt(
            run,
            step,
            raw[identifier],
            canonical_phase,
            attacker_ip,
            control_ip,
        )
        block = step.get("block")
        if observed["proved"]:
            need(
                step.get("happened") == "blocked"
                and isinstance(step.get("check"), dict)
                and step["check"].get("result") == "fail",
                f"the {identifier} source ban did not coincide with an absent step effect",
            )
            need(
                isinstance(block, dict)
                and block.get("response") == RESPONSE_ID
                and block.get("result") == "pass"
                and observed in (block.get("evidence") or []),
                f"the {identifier} path block is not bound to the same raw effect",
            )
            positives.append(observed)
        else:
            need(
                step.get("happened") != "blocked",
                f"the {identifier} unproved fail2ban effect was reported as blocked",
            )
            if isinstance(block, dict) and block.get("response") == RESPONSE_ID:
                need(
                    set(block) == {"response", "result", "basis", "evidence"}
                    and block.get("result") == "fail"
                    and isinstance(block.get("basis"), str)
                    and bool(block["basis"].strip())
                    and len(block["basis"]) <= 500
                    and block.get("evidence") == [],
                    f"the {identifier} negative fail2ban candidate is malformed",
                )
    need(record.get("effects") == positives, "the positive effect inventory differs from raw attempted steps")
    return positives


def validate(case: str, manifest: dict, run: Path) -> dict:
    need(case in CASES, "unknown stock fail2ban hosted case")
    need(manifest.get("result") == "sealed", "the range did not finish sealed")
    record = manifest.get("fail2ban")
    need(isinstance(record, dict), "the fail2ban manifest record is absent")
    raw = record.get("raw")
    need(
        isinstance(raw, dict)
        and set(raw) == {"runtime", "action", "control", "steps", "prerequisites", "ordinary"},
        "the fail2ban raw inventory differs",
    )
    observed = runtime(text_file(run, raw["runtime"], RAW_ROOT / "runtime.txt"))
    observed_action = action(
        text_file(run, raw["action"], RAW_ROOT / "action.txt"),
        observed["action"],
    )
    verify_runtime(record, observed, observed_action)

    containers = manifest.get("containers")
    need(isinstance(containers, dict), "the sealed container addresses are absent")

    def edge(host: str) -> str:
        entry = containers.get(host)
        return address(
            ((entry or {}).get("addresses") or {}).get("edge") if isinstance(entry, dict) else None,
            f"the sealed {host} edge address is absent",
        )

    attacker_ip, control_ip, client_ip = edge("attacker"), edge("inet"), edge("client")
    verify_control(run, raw["control"], record.get("control"), control_ip)
    effects = verify_attempts(
        run,
        manifest,
        record,
        raw["steps"],
        raw["prerequisites"],
        attacker_ip,
        control_ip,
    )
    windows = activity_windows(manifest.get("activity"))
    ordinary = verify_ordinary(
        run,
        raw["ordinary"],
        record.get("ordinary"),
        client_ip,
        windows,
    )
    return {
        "mode": "sshd",
        "proved_stops": len(effects),
        "stop_steps": [effect["step"] for effect in effects],
        "ordinary_banned": ordinary["banned"],
        "ordinary_refused": sum(job["refused"] for job in ordinary["jobs"]),
        "ordinary_jobs": ordinary["jobs"],
    }


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: range_fail2ban.py CASE MANIFEST RUN_FOLDER OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(manifest, dict), "manifest is not an object")
        result = validate(argv[0], manifest, Path(argv[2]))
        Path(argv[3]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as error:
        print(f"hosted fail2ban evidence failed: {error}", file=sys.stderr)
        return 1
    print(
        f"stock fail2ban: {result['proved_stops']} proved stops; "
        f"ordinary banned: {result['ordinary_banned']}; refused jobs: {result['ordinary_refused']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
