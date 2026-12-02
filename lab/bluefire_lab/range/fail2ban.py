"""Stock Ubuntu fail2ban sshd jail setup and bounded runtime evidence.

The range does not write a jail override. A guarded run installs the pinned
Ubuntu package, starts its distro-enabled sshd jail against the real journal,
and verifies the effective values before ordinary work or a path starts.

`guard` says what the jail is, and `ordinary_bans` and `cost_cause` why it
refused ordinary SSH logins of a run, for the manifest's `guards`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from .spec import Spec, SpecError

OFF = "off"
SSHD = "sshd"
MODES = (OFF, SSHD)
RESPONSE_ID = "fail2ban-sshd"
HOST = "web"
CAPABILITY = "NET_ADMIN"
PACKAGE = "fail2ban"
PACKAGE_VERSION = "1.0.2-3ubuntu0.1"
NFTABLES_PACKAGE = "nftables"
JAIL = "sshd"
LOG = "/var/log/fail2ban.log"
PORT = 22
MAX_RETRY = 5
FIND_TIME_SECONDS = 10 * 60
BAN_TIME_SECONDS = 10 * 60
MAX_RUNTIME_BYTES = 256 * 1024
CONTROL_HOST = "inet"
EFFECT_SCHEMA = "bluefire.fail2ban-effect/1"
MAX_STATUS_BYTES = 32 * 1024
MAX_NFT_BYTES = 256 * 1024
MAX_JOURNAL_BYTES = 256 * 1024
MAX_FAIL2BAN_BYTES = 256 * 1024
MAX_CURSOR_BYTES = MAX_STATUS_BYTES + MAX_NFT_BYTES + 16 * 1024
MAX_FINISH_BYTES = MAX_STATUS_BYTES + MAX_NFT_BYTES + MAX_JOURNAL_BYTES + MAX_FAIL2BAN_BYTES + 32 * 1024
_MARKER = "__BLUEFIRE_FAIL2BAN__"
_ACTION = re.compile(r"(?<![A-Za-z0-9_.-])(nftables)(?![A-Za-z0-9_.-])")
_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


class EvidenceError(ValueError):
    """The live fail2ban state does not close the requested proof."""


@dataclass(frozen=True)
class Cursor:
    """The exact live state just before one real SSH transport attempt."""

    step: str
    source_host: str
    target_host: str
    source_ip: str
    journal_cursor: str
    fail2ban_offset: int
    before_status: str
    before_nft: str


RSYSLOG_CONF = """\
# This host gives sshd's real syslog records to journald. Rsyslog follows the
# same journal concurrently so the existing /var/log/auth.log Wazuh feed stays
# in place.
module(load="imjournal" StateFile="/run/rsyslog/imjournal.state")

if $programname == "snoopy" then {
    action(type="omfile" file="/var/log/snoopy.log")
    stop
}

auth,authpriv.*                 /var/log/auth.log
*.*;auth,authpriv.none          /var/log/syslog
"""


def enabled(mode: str) -> bool:
    if mode not in MODES:
        raise ValueError(f"fail2ban mode must be one of: {', '.join(MODES)}")
    return mode == SSHD


def host_for(spec: Spec, mode: str) -> str | None:
    """Return the one responding host after validating the closed setup."""

    if not enabled(mode):
        return None
    host = spec.hosts.get(HOST)
    if host is None or "sshd" not in host.services or host.sshd is None:
        raise SpecError(f"fail2ban mode {SSHD} needs hosts.{HOST} to run sshd")
    if not host.sshd.password_auth:
        raise SpecError(f"fail2ban mode {SSHD} needs password authentication on {HOST}")
    return HOST


def initial(spec: Spec, mode: str) -> dict | None:
    """The manifest record before the running stock jail is observed."""

    host = host_for(spec, mode)
    if host is None:
        return None
    return {
        "id": RESPONSE_ID,
        "mode": mode,
        "host": host,
        "capability": CAPABILITY,
        "package": {"name": PACKAGE, "expected_version": PACKAGE_VERSION, "observed_version": None},
        "nftables_package": {"name": NFTABLES_PACKAGE, "observed_version": None},
        "jail": {
            "name": JAIL,
            "enabled": None,
            "backend": None,
            "banaction": None,
            "port": None,
            "maxretry": None,
            "findtime_seconds": None,
            "bantime_seconds": None,
            "journalmatch": None,
        },
        "action": None,
        "control": None,
        "stock_configuration": None,
        "verified": False,
        "effects": [],
        "raw": {},
        "error": None,
    }


def journald_start_lines() -> list[str]:
    """Start the journal daemon without systemd as PID 1 and wait for dev-log."""

    return [
        "install -d -m 0755 /run/systemd/journal /run/log/journal /run/rsyslog",
        "/lib/systemd/systemd-journald &",
        "tries=0",
        "while [ ! -S /run/systemd/journal/dev-log ]; do "
        'tries=$((tries + 1)); [ "$tries" -lt 100 ] || exit 1; sleep 0.1; done',
        "ln -sfn /run/systemd/journal/dev-log /dev/log",
    ]


def server_start_lines() -> list[str]:
    """Start the package's server and wait for its control socket."""

    return [
        "fail2ban-client -x start",
        "tries=0",
        "until fail2ban-client ping >/dev/null 2>&1; do "
        'tries=$((tries + 1)); [ "$tries" -lt 100 ] || exit 1; sleep 0.1; done',
    ]


def _section(key: str, command: str, *, tolerate_failure: bool = False) -> str:
    suffix = " || :" if tolerate_failure else ""
    return f"printf '{_MARKER}{key}\\n'; {command}{suffix}; printf '{_MARKER}end\\n'"


def runtime_probe() -> str:
    """A bounded, marker-delimited probe of the installed and effective jail."""

    commands = [
        _section("fail2ban_package", "dpkg-query -W fail2ban | cut -f2"),
        _section("nftables_package", "dpkg-query -W nftables | cut -f2"),
        _section("ping", "fail2ban-client ping"),
        _section("status", "fail2ban-client status sshd"),
        _section(
            "backend",
            "grep -F "
            "-e \"Jail 'sshd' uses systemd {}\" "
            "-e \"Initiated 'systemd' backend\" "
            '-e "Added journal match" '
            '-e "Jail is in operation now" /var/log/fail2ban.log',
        ),
        _section("maxretry", "fail2ban-client get sshd maxretry"),
        _section("findtime", "fail2ban-client get sshd findtime"),
        _section("bantime", "fail2ban-client get sshd bantime"),
        _section("journalmatch", "fail2ban-client get sshd journalmatch"),
        _section("actions", "fail2ban-client get sshd actions"),
        _section("dpkg_verify", "dpkg --verify fail2ban", tolerate_failure=True),
        _section(
            "configuration",
            "find /etc/fail2ban \\( -type f -o -type l \\) "
            "\\( -name '*.local' -o -path '/etc/fail2ban/jail.d/*' \\) "
            "-printf '%y %p\\n' | sort",
        ),
    ]
    return "; ".join(commands)


def _sections(text: str, maximum: int = MAX_RUNTIME_BYTES) -> dict[str, str]:
    if len(text.encode()) > maximum:
        raise ValueError("the fail2ban runtime probe exceeded its byte bound")
    found: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith(_MARKER):
            key = line.removeprefix(_MARKER)
            current = None if key == "end" else key
            if current is not None:
                found.setdefault(current, [])
            continue
        if current is not None:
            found[current].append(line)
    return {key: "\n".join(lines).strip() for key, lines in found.items()}


def _integer(sections: Mapping[str, str], key: str) -> int:
    text = sections.get(key, "")
    values = re.findall(r"(?<![A-Za-z0-9])([0-9]+)(?![A-Za-z0-9])", text)
    if not values:
        raise ValueError(f"the fail2ban {key} probe returned no integer")
    return int(values[-1])


def _allowed_dpkg_verify(text: str) -> list[str]:
    """Accept only files omitted by Noble's base-image path exclusions."""

    allowed = re.compile(
        r"missing\s+"
        r"(?:/usr/share/doc/fail2ban(?:/[^/\s]+)+|"
        r"/usr/share/man/man(?:1|5)(?:/[^/\s]+)+)\s*\Z"
    )
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if any(allowed.fullmatch(line) is None for line in lines):
        raise ValueError("dpkg reports a changed file in the fail2ban package")
    return lines


def parse_runtime(text: str) -> dict:
    """Validate the package and stock jail values observed in the container."""

    sections = _sections(text)
    required = {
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
    if not required.issubset(sections):
        raise ValueError("the fail2ban runtime probe omitted a required section")
    if sections["fail2ban_package"] != PACKAGE_VERSION:
        raise ValueError(f"fail2ban package version is not {PACKAGE_VERSION}")
    if not sections["nftables_package"]:
        raise ValueError("the explicit nftables package version is absent")
    if "pong" not in sections["ping"].lower() or JAIL not in sections["status"]:
        raise ValueError("the fail2ban sshd jail is not running")
    backend_markers = (
        "Jail 'sshd' uses systemd {}",
        "Initiated 'systemd' backend",
        "Added journal match",
        "Jail is in operation now",
    )
    if not all(marker in sections["backend"] for marker in backend_markers):
        raise ValueError("the fail2ban sshd jail backend is not systemd")
    backend = "systemd"
    maxretry = _integer(sections, "maxretry")
    findtime = _integer(sections, "findtime")
    bantime = _integer(sections, "bantime")
    if (maxretry, findtime, bantime) != (MAX_RETRY, FIND_TIME_SECONDS, BAN_TIME_SECONDS):
        raise ValueError("the fail2ban sshd jail retry or time settings differ from stock")
    actions = sorted(set(_ACTION.findall(sections["actions"])))
    if actions != ["nftables"]:
        raise ValueError("the fail2ban sshd jail does not have exactly the stock nftables action")
    if "_COMM=sshd" not in sections["journalmatch"]:
        raise ValueError("the fail2ban sshd jail does not match sshd's journal records")
    _allowed_dpkg_verify(sections["dpkg_verify"])
    defaults = "/etc/fail2ban/jail.d/defaults-debian.conf"
    observed_configuration = sections["configuration"].splitlines()
    if observed_configuration != [f"f {defaults}"]:
        raise ValueError("the stock distro jail file is absent or a fail2ban override exists")
    listed = [defaults]
    return {
        "package_version": sections["fail2ban_package"],
        "nftables_package_version": sections["nftables_package"],
        "action": actions[0],
        "backend": backend,
        "maxretry": maxretry,
        "findtime_seconds": findtime,
        "bantime_seconds": bantime,
        "journalmatch": sections["journalmatch"],
        "configuration_files": listed,
        "stock_configuration": True,
    }


def action_probe(action: str) -> str:
    """Read the selected action's effective start, ban and unban commands."""

    action = shlex.quote(action)
    return "; ".join(
        [
            _section("actionstart", f"fail2ban-client get sshd action {action} actionstart"),
            _section("actionban", f"fail2ban-client get sshd action {action} actionban"),
            _section("actionunban", f"fail2ban-client get sshd action {action} actionunban"),
            _section("port", f"fail2ban-client get sshd action {action} port"),
            _section("protocol", f"fail2ban-client get sshd action {action} protocol"),
            _section("chain_hook", f"fail2ban-client get sshd action {action} chain_hook"),
            _section("blocktype", f"fail2ban-client get sshd action {action} blocktype"),
        ]
    )


def parse_action(text: str, action: str) -> dict:
    """Prove the running action is nftables, source-set based, and scoped to SSH."""

    if action != "nftables":
        raise ValueError("the fail2ban action is not exactly the stock nftables action")
    sections = _sections(text)
    required = {
        "actionstart",
        "actionban",
        "actionunban",
        "port",
        "protocol",
        "chain_hook",
        "blocktype",
    }
    if set(sections) != required:
        raise ValueError("the fail2ban nftables action probe is incomplete")
    if sections["port"].strip() not in {"22", "ssh"} or sections["protocol"].strip() != "tcp":
        raise ValueError("the fail2ban action is not scoped to TCP port 22")
    if (
        sections["chain_hook"].strip() != "input"
        or re.fullmatch(r"reject(?:\s+.*)?", sections["blocktype"].strip()) is None
    ):
        raise ValueError("the fail2ban action is not an input-hook reject action")

    def mutation(command: str, verb: str) -> tuple[str, str] | None:
        match = re.search(
            rf"(?s)\bnft\s+{verb}\s+element\s+\S+\s+(\S+)\s+(\S+)\s+"
            r"(?:\{[^}]*<ip>[^}\\]*\}|\\\{[^}]*<ip>[^}]*\\\})",
            command,
        )
        return (match.group(1), match.group(2)) if match is not None else None

    banned_mutation = mutation(sections["actionban"], "add")
    unbanned_mutation = mutation(sections["actionunban"], "delete")
    if banned_mutation != ("f2b-table", "<addr_set>") or unbanned_mutation != banned_mutation:
        raise ValueError("the fail2ban action does not add and remove its stock source set")
    table, banned_set = banned_mutation

    start = sections["actionstart"]
    table_token = rf"(?<!\S){re.escape(table)}(?!\S)"
    set_token = rf"(?<!\S){re.escape(banned_set)}(?!\S)"
    start_checks = (
        re.search(r"(?s)\bnft\s+(?:--\s+)?add\s+chain\b.*?\btype\s+filter\s+hook\s+input\b", start),
        re.search(rf"(?s)\bnft\s+add\s+set\b.*?{table_token}\s+{set_token}", start),
        re.search(
            rf"(?s)\bnft\s+add\s+rule\b.*?{table_token}.*?\bdport\b.*?"
            rf"\bsaddr\s+@{re.escape(banned_set)}(?!\S).*?\breject\b",
            start,
        ),
    )
    if not all(start_checks):
        raise ValueError("the fail2ban action does not build an input-hook TCP/22 f2b reject rule")
    return {
        "name": action,
        "actionstart": sections["actionstart"],
        "actionban": sections["actionban"],
        "actionunban": sections["actionunban"],
        "port": PORT,
    }


def _plain(value: str, what: str) -> str:
    if not isinstance(value, str) or not _PLAIN.fullmatch(value):
        raise EvidenceError(f"{what} is not a plain identifier")
    return value


def _address(value: str, what: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise EvidenceError(f"{what} is not an IP address") from error


def _bounded(text: str, maximum: int, what: str) -> str:
    if not isinstance(text, str) or len(text.encode()) > maximum:
        raise EvidenceError(f"the fail2ban {what} exceeded its byte bound")
    return text


def parse_status(text: str, source_ip: str) -> dict:
    """Read one live sshd jail status without treating a ticket as enforcement."""

    text = _bounded(text, MAX_STATUS_BYTES, "status")
    source_ip = _address(source_ip, "fail2ban status source")
    if "Status for the jail: sshd" not in text:
        raise EvidenceError("the fail2ban status is not for the sshd jail")

    def number(label: str) -> int:
        match = re.search(rf"(?m)^.*{re.escape(label)}:\s*([0-9]+)\s*$", text)
        if match is None:
            raise EvidenceError(f"the fail2ban status omitted {label.lower()}")
        return int(match.group(1))

    match = re.search(r"(?m)^.*Banned IP list:\s*(.*?)\s*$", text)
    if match is None:
        raise EvidenceError("the fail2ban status omitted its banned IP list")
    banned_ips = []
    for value in match.group(1).split():
        banned_ips.append(_address(value, "fail2ban banned-list entry"))
    currently = number("Currently banned")
    total = number("Total banned")
    if currently != len(banned_ips) or total < currently:
        raise EvidenceError("the fail2ban status ban counters contradict its IP list")
    return {
        "banned": source_ip in banned_ips,
        "currently_banned": currently,
        "total_banned": total,
        "banned_ips": banned_ips,
    }


def control_identity(spec: Spec, addresses: Mapping[str, Mapping[str, str]]) -> dict:
    """Select the declared clean edge host used to distinguish a ban from dead sshd."""

    target = spec.hosts.get(HOST)
    control = spec.hosts.get(CONTROL_HOST)
    if target is None or control is None:
        raise EvidenceError("the fail2ban proof needs declared web and inet hosts")
    common = [network for network in control.networks if network in target.networks]
    if common != ["edge"]:
        raise EvidenceError("the fail2ban control must have exactly the declared edge route to web")
    source_ip = (addresses.get(CONTROL_HOST) or {}).get("edge")
    if source_ip is None:
        raise EvidenceError("the fail2ban control address was not recorded by the seal")
    return {
        "host": CONTROL_HOST,
        "target_host": HOST,
        "network": "edge",
        "source_ip": _address(source_ip, "fail2ban control source"),
    }


def tcp_probe(target_host: str) -> str:
    """Make one bounded fresh TCP/22 connection and require an SSH banner."""

    target_host = _plain(target_host, "fail2ban TCP target")
    inner = (
        f"exec 3<>/dev/tcp/{target_host}/{PORT} || exit 1; "
        "IFS= read -r -t 3 banner <&3 || exit 2; "
        'printf "%s\\n" "$banner"; '
        'case "$banner" in SSH-2.0-*) exit 0 ;; *) exit 3 ;; esac'
    )
    return f"timeout --signal=KILL 6s bash -c {shlex.quote(inner)}"


def parse_tcp(returncode: int, stdout: str, stderr: str = "") -> dict:
    """Reduce one real TCP probe without mistaking a command error for a connection."""

    if type(returncode) is not int:
        raise EvidenceError("the TCP probe return code is not an integer")
    stdout = _bounded(stdout, 4096, "TCP output")
    stderr = _bounded(stderr, 4096, "TCP error output")
    banner = stdout.splitlines()[0] if stdout.splitlines() else ""
    if returncode == 0 and not banner.startswith("SSH-2.0-"):
        raise EvidenceError("the successful TCP probe returned no SSH banner")
    connected = returncode in {0, 2, 3}
    refused = (
        returncode == 1
        and stdout == ""
        and stderr.splitlines()
        == [
            "bash: connect: Connection refused",
            f"bash: line 1: /dev/tcp/{HOST}/{PORT}: Connection refused",
        ]
    )
    return {
        "connected": connected,
        "returncode": returncode,
        "banner_prefix": "SSH-2.0-" if banner.startswith("SSH-2.0-") else None,
        "refusal": "connection-refused" if refused else None,
    }


def verify_control(identity: Mapping[str, str], status_text: str, nft_text: str, tcp: Mapping) -> dict:
    """Fail closed unless the clean declared source reaches the same live SSH listener."""

    source_ip = _address(str(identity.get("source_ip", "")), "fail2ban control source")
    status = parse_status(status_text, source_ip)
    membership = nft_ban(nft_text, source_ip)
    connected = tcp.get("connected") is True and tcp.get("returncode") == 0
    if status["banned"] or membership is not None or not connected:
        raise EvidenceError("the declared fail2ban control source is banned or cannot reach TCP/22")
    return {
        "host": identity.get("host"),
        "target_host": identity.get("target_host"),
        "network": identity.get("network"),
        "source_ip": source_ip,
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {
            "connected": True,
            "returncode": 0,
            "banner_prefix": tcp.get("banner_prefix"),
        },
    }


def cursor_probe() -> str:
    """Read the exact jail, journal and nft state immediately before an SSH attempt."""

    return "; ".join(
        [
            _section("journal_cursor", "journalctl --quiet --no-pager -n 0 --show-cursor"),
            _section("fail2ban_offset", "stat -c %s -- /var/log/fail2ban.log"),
            _section("before_status", "fail2ban-client status sshd"),
            _section("before_nft", "nft --json list ruleset"),
        ]
    )


def parse_cursor(
    text: str,
    *,
    step: str,
    source_host: str,
    target_host: str,
    source_ip: str,
) -> Cursor:
    """Bind a bounded pre-attempt observation to one declared SSH edge."""

    sections = _sections(text, MAX_CURSOR_BYTES)
    if set(sections) != {
        "journal_cursor",
        "fail2ban_offset",
        "before_status",
        "before_nft",
    }:
        raise EvidenceError("the fail2ban cursor probe is incomplete")
    step = _plain(step, "fail2ban step")
    source_host = _plain(source_host, "fail2ban source host")
    target_host = _plain(target_host, "fail2ban target host")
    if target_host != HOST:
        raise EvidenceError("the stock fail2ban jail can prove only SSH attempts to web")
    source_ip = _address(source_ip, "fail2ban attempt source")
    match = re.search(r"(?m)^-- cursor:\s*(\S+)\s*$", sections["journal_cursor"])
    if match is None or len(match.group(1)) > 512:
        raise EvidenceError("the journal did not return one bounded cursor")
    try:
        offset = int(sections["fail2ban_offset"])
    except ValueError as error:
        raise EvidenceError("the fail2ban log cursor is not an integer") from error
    if offset < 0:
        raise EvidenceError("the fail2ban log cursor is negative")
    before_status = _bounded(sections["before_status"], MAX_STATUS_BYTES, "before status")
    before_nft = _bounded(sections["before_nft"], MAX_NFT_BYTES, "before nft ruleset")
    parse_status(before_status, source_ip)
    parse_nft(before_nft)
    return Cursor(
        step=step,
        source_host=source_host,
        target_host=target_host,
        source_ip=source_ip,
        journal_cursor=match.group(1),
        fail2ban_offset=offset,
        before_status=before_status,
        before_nft=before_nft,
    )


def finish_probe(cursor: Cursor) -> str:
    """Close the pre-attempt cursor with bounded raw daemon and kernel state."""

    if not isinstance(cursor, Cursor):
        raise EvidenceError("the fail2ban finish cursor has the wrong type")
    journal_cursor = shlex.quote(cursor.journal_cursor)
    return "; ".join(
        [
            _section("after_status", "fail2ban-client status sshd"),
            _section("after_nft", "nft --json list ruleset"),
            _section(
                "journal",
                "journalctl --quiet --no-pager --output=json "
                f"--after-cursor={journal_cursor} "
                "_TRANSPORT=syslog SYSLOG_IDENTIFIER=sshd _COMM=sshd "
                f"| head -c {MAX_JOURNAL_BYTES + 1}",
            ),
            _section(
                "fail2ban",
                "dd if=/var/log/fail2ban.log bs=1 "
                f"skip={cursor.fail2ban_offset} count={MAX_FAIL2BAN_BYTES + 1} status=none",
            ),
        ]
    )


def _finish_sections(text: str) -> dict[str, str]:
    sections = _sections(text, MAX_FINISH_BYTES)
    if set(sections) != {"after_status", "after_nft", "journal", "fail2ban"}:
        raise EvidenceError("the fail2ban finish probe is incomplete")
    bounds = {
        "after_status": MAX_STATUS_BYTES,
        "after_nft": MAX_NFT_BYTES,
        "journal": MAX_JOURNAL_BYTES,
        "fail2ban": MAX_FAIL2BAN_BYTES,
    }
    for name, maximum in bounds.items():
        _bounded(sections[name], maximum, name.replace("_", " "))
    return sections


def finish_journal(text: str) -> str:
    """The sshd journal records of the window that a finish probe closed."""

    return _finish_sections(text)["journal"]


def parse_nft(text: str) -> list[dict]:
    """Parse one bounded nft JSON ruleset without accepting text-mode guesses."""

    text = _bounded(text, MAX_NFT_BYTES, "nft ruleset")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise EvidenceError("the nft ruleset is not JSON") from error
    if not isinstance(document, dict) or not isinstance(document.get("nftables"), list):
        raise EvidenceError("the nft JSON document has no ruleset")
    items = document["nftables"]
    if not all(isinstance(item, dict) for item in items):
        raise EvidenceError("the nft JSON ruleset has a non-object item")
    return items


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [found for item in value for found in _strings(item)]
    if isinstance(value, dict):
        return [found for item in value.values() for found in _strings(item)]
    return []


def _keys(value) -> set[str]:
    if isinstance(value, list):
        return {found for item in value for found in _keys(item)}
    if isinstance(value, dict):
        return set(value) | {found for item in value.values() for found in _keys(item)}
    return set()


def _contains_address(value, source_ip: str) -> bool:
    for candidate in _strings(value):
        candidate = candidate.removesuffix("/32").removesuffix("/128")
        try:
            if str(ipaddress.ip_address(candidate)) == source_ip:
                return True
        except ValueError:
            continue
    return False


def _source_set_match(expression, set_name: str) -> bool:
    """Require one nft match to bind the named set to an IP source address."""

    if isinstance(expression, list):
        return any(_source_set_match(item, set_name) for item in expression)
    if not isinstance(expression, dict):
        return False
    match = expression.get("match")
    if isinstance(match, dict):
        sides = ((match.get("left"), match.get("right")), (match.get("right"), match.get("left")))
        for address_side, set_side in sides:
            if not isinstance(address_side, dict):
                continue
            payload = address_side.get("payload")
            if (
                isinstance(payload, dict)
                and payload.get("protocol") in {"ip", "ip6"}
                and payload.get("field") == "saddr"
                and any(value in {set_name, f"@{set_name}"} for value in _strings(set_side))
            ):
                return True
    return any(_source_set_match(value, set_name) for value in expression.values())


def nft_ban(text: str, source_ip: str) -> dict | None:
    """Return only concrete input-hook TCP/22 rejection of this exact source."""

    source_ip = _address(source_ip, "nft source")
    items = parse_nft(text)
    tables = {
        (str(data.get("family")), str(data.get("name")))
        for item in items
        if isinstance((data := item.get("table")), dict)
    }
    chains = {}
    sets = {}
    for item in items:
        data = item.get("chain")
        if isinstance(data, dict):
            key = (str(data.get("family")), str(data.get("table")), str(data.get("name")))
            chains[key] = data
        data = item.get("set")
        if isinstance(data, dict):
            key = (str(data.get("family")), str(data.get("table")), str(data.get("name")))
            sets[key] = _contains_address(data.get("elem"), source_ip)
        data = item.get("element")
        if isinstance(data, dict):
            key = (str(data.get("family")), str(data.get("table")), str(data.get("name")))
            sets[key] = sets.get(key, False) or _contains_address(data.get("elem"), source_ip)

    for (family, table, set_name), member in sorted(sets.items()):
        if not member or "f2b" not in f"{table} {set_name}".lower():
            continue
        if (family, table) not in tables:
            continue
        for item in items:
            rule = item.get("rule")
            if not isinstance(rule, dict):
                continue
            if str(rule.get("family")) != family or str(rule.get("table")) != table:
                continue
            chain_name = str(rule.get("chain"))
            chain = chains.get((family, table, chain_name))
            if not isinstance(chain, dict) or chain.get("hook") != "input":
                continue
            expression = rule.get("expr")
            strings = set(_strings(expression))
            if not any(value in {set_name, f"@{set_name}"} for value in strings):
                continue
            if not _source_set_match(expression, set_name):
                continue
            rendered = json.dumps(expression, sort_keys=True, separators=(",", ":"))
            if '"tcp"' not in rendered or '"dport"' not in rendered:
                continue
            if not re.search(r"(?<![0-9])22(?![0-9])", rendered) and '"ssh"' not in rendered:
                continue
            keys = _keys(expression)
            verdict = "reject" if "reject" in keys else ("drop" if "drop" in keys else None)
            if verdict != "reject":
                continue
            return {
                "family": family,
                "table": table,
                "chain": chain_name,
                "set": set_name,
                "source_ip": source_ip,
                "protocol": "tcp",
                "port": PORT,
                "verdict": verdict,
            }
    return None


_FAILURE = re.compile(
    r"(?:Failed (?:password|keyboard-interactive)|Invalid user|authentication failure)",
    re.IGNORECASE,
)


def journal_summary(text: str, source_ip: str) -> dict:
    """Validate and count the untouched JSON journal records in one attempt window."""

    text = _bounded(text, MAX_JOURNAL_BYTES, "journal window")
    source_ip = _address(source_ip, "journal source")
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise EvidenceError(f"journal line {number} is not JSON") from error
        if not isinstance(record, dict):
            raise EvidenceError(f"journal line {number} is not an object")
        if (
            record.get("_TRANSPORT") != "syslog"
            or record.get("SYSLOG_IDENTIFIER") != "sshd"
            or record.get("_COMM") != "sshd"
            or not isinstance(record.get("MESSAGE"), str)
        ):
            raise EvidenceError(f"journal line {number} is not a real sshd syslog record")
        records.append(record)
    source_token = re.compile(rf"\bfrom\s+{re.escape(source_ip)}(?=\s|$)")
    failed = sum(
        1
        for record in records
        if source_token.search(record["MESSAGE"]) and _FAILURE.search(record["MESSAGE"])
    )
    accepted = re.compile(rf"Accepted \S+ for \S+ from {re.escape(source_ip)} port [0-9]+\b")
    return {
        "records": len(records),
        "failed_records": failed,
        # Logins that sshd accepted from the source in the window, by any method and for any account.
        "accepted_records": sum(1 for record in records if accepted.match(record["MESSAGE"])),
        "transports": sorted({record["_TRANSPORT"] for record in records}),
    }


def first_failed_login(text: str, source_ip: str) -> str | None:
    """The end of the auth.log line of the window's first refused password from the source.

    sshd's journal record and rsyslog's line of it share the process and the
    message, so `sshd[<pid>]: <message>` finds the one line in auth.log.
    """

    source_ip = _address(source_ip, "journal source")
    wanted = re.compile(
        rf"Failed password for (?:invalid user )?\S+ from {re.escape(source_ip)} port [0-9]+ ssh2\Z"
    )
    for line in _bounded(text, MAX_JOURNAL_BYTES, "journal window").splitlines():
        try:
            record = json.loads(line) if line.strip() else None
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            continue
        message, pid = record.get("MESSAGE"), record.get("SYSLOG_PID") or record.get("_PID")
        if isinstance(message, str) and wanted.match(message) and isinstance(pid, str) and pid.isdigit():
            return f"sshd[{pid}]: {message}"
    return None


def failed_login_probe(ending: str) -> str:
    """Find the auth.log line that ends with one sshd process and message, with its line number."""

    if not isinstance(ending, str) or not ending or len(ending) > 512 or "\n" in ending or "\x00" in ending:
        raise EvidenceError("the refused login to look for is not one bounded line")
    return f"grep -n -F -- {shlex.quote(ending)} /var/log/auth.log | head -c 4096; exit 0"


def failed_login_line(text: str, ending: str, host: str) -> dict | None:
    """The raw place and rsyslog time of the one auth.log line `failed_login_probe` printed, or None."""

    lines = _bounded(text, 4096, "auth.log match").splitlines()
    if len(lines) != 1:
        return None
    found = re.fullmatch(rf"([0-9]+):(\S+) {re.escape(host)} {re.escape(ending)}", lines[0])
    if found is None:
        return None
    return {
        "time": found.group(2),
        "raw": {"host": host, "path": "/var/log/auth.log", "line": int(found.group(1))},
    }


def fail2ban_summary(text: str, source_ip: str) -> dict:
    """Count fresh source-specific Ban records in the bounded daemon log slice."""

    text = _bounded(text, MAX_FAIL2BAN_BYTES, "daemon log window")
    source_ip = _address(source_ip, "fail2ban log source")
    ban = re.compile(rf"\[sshd\]\s+Ban\s+{re.escape(source_ip)}(?:\s|$)")
    records = [line for line in text.splitlines() if ban.search(line)]
    return {"ban_records": len(records)}


def _tcp_outcome(result: Mapping) -> str:
    returncode = result.get("returncode")
    if result.get("connected") is True:
        return "connected"
    if returncode == 1 and result.get("refusal") == "connection-refused":
        return "denied"
    return "error"


def parse_attempt(
    cursor: Cursor,
    text: str,
    *,
    attacker_tcp: Mapping,
    control_tcp: Mapping,
    control: Mapping,
) -> dict:
    """Derive one fail-closed effect record from the closed real attempt window."""

    if not isinstance(cursor, Cursor):
        raise EvidenceError("the fail2ban attempt cursor has the wrong type")
    sections = _finish_sections(text)
    before_status = parse_status(cursor.before_status, cursor.source_ip)
    before_nft = nft_ban(cursor.before_nft, cursor.source_ip)
    after_status = parse_status(sections["after_status"], cursor.source_ip)
    after_nft = nft_ban(sections["after_nft"], cursor.source_ip)
    journal = journal_summary(sections["journal"], cursor.source_ip)
    daemon = fail2ban_summary(sections["fail2ban"], cursor.source_ip)

    control_source = _address(str(control.get("source_ip", "")), "fail2ban control source")
    if (
        control.get("host") != CONTROL_HOST
        or control.get("target_host") != HOST
        or control.get("network") != "edge"
    ):
        raise EvidenceError("the fail2ban attempt does not use the declared control edge")
    control_status = parse_status(sections["after_status"], control_source)
    control_nft = nft_ban(sections["after_nft"], control_source)
    attacker_outcome = _tcp_outcome(attacker_tcp)
    control_outcome = _tcp_outcome(control_tcp)

    reason = None
    before_banned = before_status["banned"]
    if before_banned != (before_nft is not None):
        reason = "pre-attempt-ticket-and-nft-disagree"
    elif not after_status["banned"]:
        reason = "source-not-banned"
    elif after_nft is None:
        reason = "nft-source-membership-absent"
    elif attacker_outcome != "denied":
        reason = "attacker-tcp22-not-denied"
    elif control_status["banned"] or control_nft is not None:
        reason = "control-source-banned"
    elif control_outcome != "connected":
        reason = "control-tcp22-not-connected"
    elif not before_banned and daemon["ban_records"] < 1:
        reason = "fresh-ban-record-absent"
    elif not before_banned and journal["failed_records"] < 1:
        reason = "fresh-failure-record-absent"
    if reason is None:
        reason = "published-step-denial-absent"

    return {
        "schema": EFFECT_SCHEMA,
        "proved": False,
        "reason": reason,
        "ssh_denial": None,
        "response_id": RESPONSE_ID,
        "step": cursor.step,
        "source_host": cursor.source_host,
        "target_host": cursor.target_host,
        "source_ip": cursor.source_ip,
        "jail": JAIL,
        "ticket": {
            "before_banned": before_banned,
            "after_banned": after_status["banned"],
            "currently_banned": after_status["currently_banned"],
            "total_banned": after_status["total_banned"],
        },
        "nftables": after_nft,
        "effect": {
            "attacker_tcp22": attacker_outcome,
            "control_tcp22": control_outcome,
        },
        "journal": journal,
        "fail2ban": daemon,
        "control": {"host": CONTROL_HOST, "source_ip": control_source},
    }


_SSH_DENIAL_KEYS = {"phase", "target_host", "target_port", "exit_code", "reason"}
_GUESSING_KEYS = {"phase", "target_host", "target_port", "reason", "refused_connections"}
# The reason of a guessing test's receipt whose output holds no refused connection.
GUESSING_TIME_LIMIT = "ended-by-time-limit"


def guessing(ssh_denial: object) -> bool:
    """True for the receipt of a published test that tries many logins itself: it counts refusals."""

    return isinstance(ssh_denial, Mapping) and "refused_connections" in ssh_denial


def published_ssh_denial(value: Mapping) -> dict:
    """The receipt of the step's own refused SSH, in one of its exact forms.

    The lab's SSH hop ends with one refusal and OpenSSH's exit code 255. A
    published test that tries many logins itself prints one line for each, so
    its receipt counts the refused connections in its own output. When a ban
    begins while one of its connections is open, that connection gets no
    further answer and the output holds no refusal: the receipt then says that
    the lab's time limit ended the test, with a count of 0.
    """

    if not isinstance(value, Mapping) or set(value) not in (_SSH_DENIAL_KEYS, _GUESSING_KEYS):
        raise EvidenceError("the published SSH denial receipt has the wrong fields")
    phase = value.get("phase")
    reason = value.get("reason")
    if (
        phase not in {"step", "prerequisite"}
        or value.get("target_host") != HOST
        or type(value.get("target_port")) is not int
        or value.get("target_port") != PORT
        or reason not in ("connection-refused", GUESSING_TIME_LIMIT)
    ):
        raise EvidenceError("the published SSH denial receipt is not an exact web TCP/22 refusal")
    found = {"phase": phase, "target_host": HOST, "target_port": PORT, "reason": reason}
    if guessing(value):
        refused = value.get("refused_connections")
        if (
            phase != "step"
            or type(refused) is not int
            or (refused < 1 if reason == "connection-refused" else refused != 0)
        ):
            raise EvidenceError("the guessing test's receipt counts no refused connection of its own")
        return {**found, "refused_connections": refused}
    if (
        reason != "connection-refused"
        or type(value.get("exit_code")) is not int
        or value.get("exit_code") != 255
    ):
        raise EvidenceError("the published SSH denial receipt is not an exact web TCP/22 refusal")
    return {
        "phase": phase,
        "target_host": HOST,
        "target_port": PORT,
        "exit_code": 255,
        "reason": "connection-refused",
    }


def prove_attempt(
    attempt: Mapping,
    *,
    step: str,
    source_host: str,
    target_host: str,
    source_ip: str,
    ssh_denial: Mapping,
) -> dict | None:
    """Return only a matching positive proof; truthful no-ban attempts stay None."""

    expected = {
        "step": _plain(step, "fail2ban proof step"),
        "source_host": _plain(source_host, "fail2ban proof source host"),
        "target_host": _plain(target_host, "fail2ban proof target host"),
        "source_ip": _address(source_ip, "fail2ban proof source"),
    }
    if attempt.get("schema") != EFFECT_SCHEMA or attempt.get("response_id") != RESPONSE_ID:
        raise EvidenceError("the fail2ban effect has the wrong schema or response")
    if any(attempt.get(key) != value for key, value in expected.items()):
        raise EvidenceError("the fail2ban proof identity differs from its SSH attempt")
    proved = attempt.get("proved")
    if type(proved) is not bool:
        raise EvidenceError("the fail2ban effect has no boolean proof result")
    if proved:
        raise EvidenceError("the finish-time fail2ban effect was already marked proved")
    if attempt.get("reason") != "published-step-denial-absent":
        return None
    denial = published_ssh_denial(ssh_denial)
    ticket = attempt.get("ticket")
    nftables = attempt.get("nftables")
    effect = attempt.get("effect")
    if (
        not isinstance(ticket, Mapping)
        or ticket.get("after_banned") is not True
        or not isinstance(nftables, Mapping)
        or nftables.get("source_ip") != expected["source_ip"]
        or nftables.get("protocol") != "tcp"
        or nftables.get("port") != PORT
        or nftables.get("verdict") != "reject"
        or not isinstance(effect, Mapping)
        or effect.get("attacker_tcp22") != "denied"
        or effect.get("control_tcp22") != "connected"
    ):
        raise EvidenceError("the positive fail2ban effect is internally inconsistent")
    if guessing(denial):
        # A test that tries many logins is stopped by the ban only when the ban began while it ran, was
        # still in force when it ended, and web accepted no login from the address in between.
        journal = attempt.get("journal")
        daemon = attempt.get("fail2ban")
        if (
            ticket.get("before_banned") is not False
            or not isinstance(journal, Mapping)
            or journal.get("accepted_records") != 0
            or not isinstance(daemon, Mapping)
            or type(daemon.get("ban_records")) is not int
            or daemon["ban_records"] < 1
        ):
            return None
    proved_attempt = dict(attempt)
    proved_attempt["proved"] = True
    proved_attempt["reason"] = None
    proved_attempt["ssh_denial"] = denial
    return proved_attempt


_BAN_LINE = re.compile(
    r"(?P<when>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}),[0-9]{3} fail2ban\.actions\s+"
    r"\[[0-9]+\]: NOTICE\s+\[sshd\] Ban (?P<address>\S+)\s*\Z"
)
_FAILED_PASSWORD = re.compile(
    r"(?P<when>\S+) \S+ sshd\[[0-9]+\]: Failed password for (?:invalid user )?(?P<account>\S+) "
    r"from (?P<address>\S+) port [0-9]+ ssh2\Z"
)


def guard() -> dict:
    """What this guard is, as an entry of the manifest's `guards`, before its cost is measured.

    The values are the stock ones: a run whose jail has any other is refused
    before its ordinary day or its path starts (`parse_runtime`).
    """

    return {
        "id": RESPONSE_ID,
        "name": f"fail2ban on {HOST}'s SSH server",
        "kind": "ban",
        "host": HOST,
        "plain": (
            f"Refuses every SSH connection from an address for {BAN_TIME_SECONDS // 60} minutes once "
            f"{MAX_RETRY} logins from it have failed within {FIND_TIME_SECONDS // 60} minutes; stock settings."
        ),
        "stock": True,
    }


def ordinary_bans(log_text: str, auth_lines: list[str], sources: Mapping[str, str]) -> list[dict]:
    """The bans of ordinary sources in fail2ban's own log, each with the refused passwords that led to it.

    `sources` gives the plain name of each ordinary source by its address.
    fail2ban's host keeps UTC, as its log's times are read here. A ban is
    given the passwords that sshd on the same host refused from the address
    in the jail's find time before it, counted by account.
    """

    failed = []
    for line in auth_lines:
        found = _FAILED_PASSWORD.fullmatch(line)
        if found is None or found.group("address") not in sources:
            continue
        try:
            when = datetime.fromisoformat(found.group("when")).timestamp()
        except ValueError:
            continue
        failed.append((when, found.group("address"), found.group("account")))
    bans = []
    for line in log_text.splitlines():
        found = _BAN_LINE.fullmatch(line)
        if found is None or found.group("address") not in sources:
            continue
        moment = datetime.strptime(found.group("when"), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        # fail2ban writes its ban a moment after the last refused password, to the second above.
        end = moment.timestamp() + 1
        accounts: dict[str, int] = {}
        for when, address, account in failed:
            if address == found.group("address") and end - FIND_TIME_SECONDS <= when <= end:
                accounts[account] = accounts.get(account, 0) + 1
        bans.append(
            {
                "source": sources[found.group("address")],
                "time": f"{moment:%H:%M:%S}",
                "failed_logins": sum(accounts.values()),
                "accounts": accounts,
            }
        )
    return bans


def cost_cause(refused: int, bans: list[dict], jobs: Mapping[str, tuple[str, bool]]) -> str:
    """Why ordinary logins were refused, as the rest of a sentence that gives their count.

    `bans` is `ordinary_bans`. `jobs` gives, for an account, the ordinary job
    that logs in as it and whether that job types wrong passwords on purpose.
    """

    causes = []
    for ban in bans:
        typed = []
        for account, count in sorted(ban["accounts"].items()):
            job, mistypes = jobs.get(account, (None, False))
            words = f"{count} for {account}"
            if job and mistypes:
                words += f", wrong passwords that the ordinary job {job} types on purpose"
            elif job:
                words += f", the account of the ordinary job {job}"
            typed.append(words)
        causes.append(
            f"fail2ban banned the address of {ban['source']} at {ban['time']} after {ban['failed_logins']} "
            f"refused passwords from it within {FIND_TIME_SECONDS // 60} minutes"
            + (f" ({'; '.join(typed)})" if typed else "")
        )
    if refused:
        return f": {'; '.join(causes)}" if causes else "; fail2ban's own log shows no ban of their source"
    return f", although {'; '.join(causes)}" if causes else ""
