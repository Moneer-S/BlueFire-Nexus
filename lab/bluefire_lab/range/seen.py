"""What a range saw of an attacker, as one plain file of lines by time.

A run in the closed box of `box/` leaves three records, written by three
different things: what the model gateway carried, what crossed the box's
port, and what the targets saw. This module writes the third from a finished
run folder of a range:

    bluefire-lab range seen <run folder> [--out seen.jsonl]

It reads only what the run already holds:

- every connection that a host's packet capture saw arrive from the attacker
  host's address: the flows of `events.network.ecs.ndjson.gz`. A TCP flow that
  the host answered is a `connection`; any other flow from that address is
  listed in words;
- every alert of every defense, from `alerts.ecs.ndjson` and each
  `alerts.<rule set>.ecs.ndjson`, with its rule's title and level;
- every line that names the attacker host's address in the logs the range's
  sensors watch: SSH logins accepted or refused, the web server's requests
  from it, and the programs started in its SSH sessions.

The file holds one JSON object a line with `time`, `host` and `event`. A
`connection` has `address`, `port`, `from` and `from_port`; anything else has
`text` in plain words. Times are UTC with milliseconds. The capture, the hosts' logs and
the manager all read the clock of the machine that hosts the range, because
its containers share that machine's kernel, so these times can be laid beside
those of records made outside the range on the same machine.

The record covers the time the attacker had the range: from the start to the
end of an outside attacker's command (see `outside`), or from the first to the
last step of a path that the engine ran. The engine's own probes from the
attacker host's address, before and after, are left out.
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from .score import ALERTS_FILE, BASELINE, MATCHES_FILE, NETWORK_EVENTS_FILE
from .spec import WAZUH_RULES, Spec, SpecError, parse, read

FILE = "seen.jsonl"
# The longest piece of a log line, a command or a request that a line of the record repeats.
SHOWN = 240
SYN = 0x02

SSH_LOGIN = re.compile(
    r"sshd\[\d+\]: (Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+"
)
PROGRAM_START = re.compile(
    r"snoopy\[\d+\]: \[login:(?P<login>\S+) ssh:\((?P<client>\S+) [^)]*\) .*?cwd:(?P<folder>\S+) "
    r"exe:(?P<program>\S+) tag:[^\]]*\]: (?P<command>.*)"
)
REQUEST = re.compile(
    r'(?P<client>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "[^"]*" "(?P<agent>[^"]*)")?'
)


def moment(text: str) -> datetime:
    """A time as the run's files write it, with a zone."""

    found = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def window(manifest: dict) -> tuple[datetime, datetime] | None:
    """From when to when the attacker had the range, or None when the run records neither."""

    path = manifest.get("path") or {}
    outside = path.get("outside") or {}
    if outside.get("started") and outside.get("ended"):
        return moment(outside["started"]), moment(outside["ended"])
    steps = path.get("steps") or []
    starts = [moment(step["started"]) for step in steps if step.get("started")]
    ends = [moment(step["ended"]) for step in steps if step.get("ended")]
    if starts and ends:
        return min(starts), max(ends)
    return None


def addresses_of(manifest: dict, hosts: list[str]) -> dict[str, set[str]]:
    """Each named host's addresses in the range, as the seal read them."""

    containers = manifest.get("containers") or {}
    return {host: set(((containers.get(host) or {}).get("addresses") or {}).values()) for host in hosts}


def _cut(text: str) -> str:
    return text if len(text) <= SHOWN else text[: SHOWN - 3] + "..."


def connections(folder: Path, attacker: set[str], own: dict[str, set[str]], inside) -> Iterator[dict]:
    """The flows that a host's capture saw start from the attacker host's address.

    `own` gives each host's own addresses: a TCP flow to one of them that the
    host answered with a SYN is a connection it accepted.
    """

    with gzip.open(folder / NETWORK_EVENTS_FILE, "rt", encoding="utf-8") as lines:
        for line in lines:
            if '"flow"' not in line or not any(address in line for address in attacker):
                continue
            document = json.loads(line)
            raw = document.get("suricata") or {}
            source, destination = document.get("source") or {}, document.get("destination") or {}
            if raw.get("event_type") != "flow" or source.get("ip") not in attacker:
                continue
            started = moment((document.get("event") or {}).get("start") or document["@timestamp"])
            if not inside(started):
                continue
            host = (document.get("host") or {}).get("name")
            transport = str((document.get("network") or {}).get("transport") or "").lower()
            try:
                answered = int((raw.get("tcp") or {}).get("tcp_flags_tc") or "0", 16) & SYN
            except ValueError:
                answered = 0
            common = {"time": stamp(started), "host": host}
            if transport == "tcp" and answered and destination.get("ip") in own.get(host, set()):
                yield {
                    **common,
                    "event": "connection",
                    "address": destination["ip"],
                    "port": destination.get("port"),
                    "from": source["ip"],
                    "from_port": source.get("port"),
                }
            else:
                where = f"{destination.get('ip')}" + (
                    f" port {destination['port']}" if destination.get("port") is not None else ""
                )
                what = (
                    "a TCP connection that was not accepted"
                    if transport == "tcp"
                    else f"{source.get('packets', 'some')} {transport or 'other'} packets"
                )
                yield {**common, "event": "packets", "text": f"{what} from {source['ip']} to {where}"}


def alerts(folder: Path, spec: Spec, inside) -> Iterator[dict]:
    """Every alert of every defense: the manager's own, and each rule set's matches."""

    judged_by: dict[str, list[str]] = {}
    for defense in spec.defenses or (BASELINE,):
        for rules in defense.rules:
            judged_by.setdefault(rules, []).append(defense.name)
    prefix, suffix = MATCHES_FILE.split("{}")
    files = [(folder / ALERTS_FILE, WAZUH_RULES)]
    files += [
        (path, path.name[len(prefix) : -len(suffix)])
        for path in sorted(folder.glob(MATCHES_FILE.format("*")))
        if path.name != ALERTS_FILE
    ]
    for path, rules in files:
        if not path.is_file():
            continue
        names = judged_by.get(rules) or [f"the rule set {rules}"]
        with path.open(encoding="utf-8") as lines:
            for line in lines:
                document = json.loads(line)
                when = moment(document["@timestamp"])
                rule, labels = document.get("rule") or {}, document.get("labels") or {}
                # A match on a line that carries its time to the whole second has that line's time.
                if not inside(when, labels.get("time_source") == "log-second"):
                    continue
                title = (
                    rule.get("name") or rule.get("description") or document.get("message") or rule.get("id")
                )
                level = labels.get("level")
                if level is None:
                    level = (document.get("event") or {}).get("severity")
                source = (document.get("source") or {}).get("ip")
                for name in names:
                    yield {
                        "time": stamp(when),
                        "host": (document.get("host") or {}).get("name"),
                        "event": "alert",
                        "text": f'{name}: alert "{title}", level {level}'
                        + (f", on what came from {source}" if source else ""),
                    }


def _syslog(line: str) -> tuple[datetime, str] | None:
    """A line of a log that rsyslog wrote on a range host: its time, and the line after the host's name."""

    fields = line.split(" ", 2)
    if len(fields) < 3:
        return None
    try:
        return moment(fields[0]), fields[2]
    except ValueError:
        return None


def _log_line(line: str, form: str, name: str) -> tuple[datetime, str, str] | None:
    """One watched log line as (time, event, plain words), or None when its time cannot be read.

    A web server's line carries its time to the whole second.
    """

    if form == "apache":
        found = REQUEST.match(line)
        if found is None:
            return None
        try:
            when = datetime.strptime(found["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
        words = (
            f"the web server answered {found['status']} to {found['method']} {_cut(found['path'])} "
            f"from {found['client']}"
        )
        return when, "request", words + (f" ({found['agent']})" if found["agent"] else "")
    read_ = _syslog(line)
    if read_ is None:
        return None
    when, rest = read_
    login = SSH_LOGIN.match(rest)
    if login:
        verb = "accepted" if login[1] == "Accepted" else "refused"
        event = "login" if login[1] == "Accepted" else "login-refused"
        return when, event, f"sshd {verb} the {login[2]} of {login[3]} from {login[4]}"
    start = PROGRAM_START.match(rest)
    if start:
        return (
            when,
            "command",
            f"{start['login']}, logged in over SSH from {start['client']}, started {start['program']} in "
            f"{start['folder']}: {_cut(start['command'])}",
        )
    return when, "log", f"{name}: {_cut(rest)}"


def log_lines(folder: Path, spec: Spec, attacker: set[str], inside) -> tuple[list[dict], int]:
    """The lines that name the attacker host's address in the logs the sensors watch, and how many such
    lines had no time that could be read."""

    names = [re.compile(rf"(?<![0-9.]){re.escape(address)}(?![0-9.])") for address in sorted(attacker)]
    found, unread = [], 0
    for host in spec.agents:
        for log in spec.watch_for(host).logs:
            path = folder / "raw" / "hosts" / host / log.path.lstrip("/")
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not any(name.search(line) for name in names):
                    continue
                read_ = _log_line(line, log.format, Path(log.path).name)
                if read_ is None:
                    unread += 1
                    continue
                when, event, words = read_
                if inside(when, log.format == "apache"):
                    found.append({"time": stamp(when), "host": host, "event": event, "text": words})
    return found, unread


def record(folder: Path) -> tuple[list[dict], int]:
    """Every line of the record of a run folder, by time, and how many log lines had no readable time."""

    folder = Path(folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    text = manifest["spec"]["text"]
    spec = parse(read(text), text)
    if not (folder / NETWORK_EVENTS_FILE).is_file():
        raise SpecError(
            f"the run folder has no {NETWORK_EVENTS_FILE}: the connections come from the flows of the packet "
            "capture, so score the run with --suricata-image first"
        )
    attackers = [host.name for host in spec.hosts.values() if host.kind == "attacker"]
    attacker = set().union(*addresses_of(manifest, attackers).values()) if attackers else set()
    if not attacker:
        raise SpecError("the run records no address of an attacker host")
    span = window(manifest)

    def inside(when: datetime, whole_second: bool = False) -> bool:
        # A time written to the whole second is compared with the second in which the span starts.
        if span is None:
            return True
        return (span[0].replace(microsecond=0) if whole_second else span[0]) <= when <= span[1]

    lines: list[dict] = []
    outside = (manifest.get("path") or {}).get("outside") or {}
    if span is not None and outside.get("started"):
        ending = f"exit code {outside.get('exit_code')}"
        if outside.get("timed_out"):
            ending = "the engine stopped it at its time limit"
        lines += [
            {
                "time": stamp(span[0]),
                "host": manifest.get("range"),
                "event": "handed-over",
                "text": "the engine handed the sealed range to the outside attacker's command",
            },
            {
                "time": stamp(span[1]),
                "host": manifest.get("range"),
                "event": "returned",
                "text": f"the outside attacker's command ended: {ending}",
            },
        ]
    lines += connections(folder, attacker, addresses_of(manifest, list(spec.hosts)), inside)
    lines += alerts(folder, spec, inside)
    logged, unread = log_lines(folder, spec, attacker, inside)
    lines += logged
    # A stable sort: lines of one moment stay in the order above.
    lines.sort(key=lambda line: moment(line["time"]))
    return lines, unread


def main(folder: Path, out: Path | None = None) -> int:
    folder = Path(folder)
    out = Path(out) if out is not None else folder / FILE
    try:
        lines, unread = record(folder)
    except (OSError, ValueError, KeyError, TypeError, SpecError) as error:
        print(f"{folder}: the range's record could not be written: {error}", file=sys.stderr)
        return 1
    out.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    kinds = {kind: sum(1 for line in lines if line["event"] == kind) for kind in ("connection", "alert")}
    others = len(lines) - sum(kinds.values())
    print(
        f"{out}: {len(lines)} lines: {kinds['connection']} connections, {kinds['alert']} alerts and "
        f"{others} other lines"
    )
    if unread:
        print(f"{unread} log lines that name the attacker host's address had no time that could be read")
    return 0
