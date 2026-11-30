"""Stock Ubuntu fail2ban sshd jail setup and bounded runtime evidence.

The range does not write a jail override. A guarded run installs the pinned
Ubuntu package, starts its distro-enabled sshd jail against the real journal,
and verifies the effective values before ordinary work or a path starts.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping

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
PORT = 22
MAX_RETRY = 5
FIND_TIME_SECONDS = 10 * 60
BAN_TIME_SECONDS = 10 * 60
MAX_RUNTIME_BYTES = 256 * 1024
_MARKER = "__BLUEFIRE_FAIL2BAN__"
_ACTION = re.compile(r"\b([A-Za-z0-9_.-]*nftables[A-Za-z0-9_.-]*)\b")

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
        "ordinary": None,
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
            "grep -F \"Added logfile: 'systemd-journal'\" /var/log/fail2ban.log | tail -n 1",
        ),
        _section("maxretry", "fail2ban-client get sshd maxretry"),
        _section("findtime", "fail2ban-client get sshd findtime"),
        _section("bantime", "fail2ban-client get sshd bantime"),
        _section("journalmatch", "fail2ban-client get sshd journalmatch"),
        _section("actions", "fail2ban-client get sshd actions"),
        _section("dpkg_verify", "dpkg --verify fail2ban", tolerate_failure=True),
        _section(
            "configuration",
            "find /etc/fail2ban -type f "
            "\\( -name '*.local' -o -path '/etc/fail2ban/jail.d/*' \\) -print | sort",
        ),
    ]
    return "; ".join(commands)


def _sections(text: str) -> dict[str, str]:
    if len(text.encode()) > MAX_RUNTIME_BYTES:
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
    backend = "systemd" if "systemd-journal" in sections["backend"] else None
    if backend != "systemd":
        raise ValueError("the fail2ban sshd jail backend is not systemd")
    maxretry = _integer(sections, "maxretry")
    findtime = _integer(sections, "findtime")
    bantime = _integer(sections, "bantime")
    if (maxretry, findtime, bantime) != (MAX_RETRY, FIND_TIME_SECONDS, BAN_TIME_SECONDS):
        raise ValueError("the fail2ban sshd jail retry or time settings differ from stock")
    actions = sorted(set(_ACTION.findall(sections["actions"])))
    if len(actions) != 1:
        raise ValueError("the fail2ban sshd jail does not have one nftables action")
    if "_COMM=sshd" not in sections["journalmatch"]:
        raise ValueError("the fail2ban sshd jail does not match sshd's journal records")
    if sections["dpkg_verify"]:
        raise ValueError("dpkg reports a changed file in the fail2ban package")
    listed = sections["configuration"].splitlines()
    defaults = "/etc/fail2ban/jail.d/defaults-debian.conf"
    if defaults not in listed or any(path.endswith(".local") for path in listed):
        raise ValueError("the distro jail file is absent or a local fail2ban override exists")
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
        ]
    )


def parse_action(text: str, action: str) -> dict:
    """Prove the running action is nftables, source-set based, and scoped to SSH."""

    sections = _sections(text)
    if set(sections) != {"actionstart", "actionban", "actionunban", "port"}:
        raise ValueError("the fail2ban nftables action probe is incomplete")
    combined = "\n".join(sections.values())
    if "nft " not in combined or "f2b" not in combined:
        raise ValueError("the fail2ban action does not build an nftables f2b ruleset")
    if "<ip>" not in sections["actionban"] or "<ip>" not in sections["actionunban"]:
        raise ValueError("the fail2ban action does not add and remove the banned source")
    if sections["port"].strip() not in {"22", "ssh"}:
        raise ValueError("the fail2ban action is not scoped to TCP port 22")
    return {"name": action, **sections, "port": PORT}
