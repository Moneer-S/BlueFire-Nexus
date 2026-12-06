"""Write recording.json for a run of a range: its path, what the defense made of it, in the format the app plays.

The format is docs/RECORDING.md, the same one the single-host lab writes
(`bluefire_lab.recording`), whose helpers this module uses to show and cut
texts, to name a step's outcome and to list the rules of ordinary activity.
Every value comes from the run folder: `manifest.json` (the spec the run
used, the hosts, the path and the score), the ECS lines of the events and
alerts with their ties (`score`), what each step printed (`raw/steps/`), the
Docker events the engine watched, or the start and end selected from those
events by a hosted retained-run export, and the manager's log (how many rules
it loaded).

The network is the spec's hosts and the links between those that share a
network; the sensors are the Wazuh agents; the detector `pinned` is the
manager's stock rules, which ran live, so an alert has the time of its event
and the time the manager raised it. A rule set that was evaluated after the
run is a detector of its own, named after the set: its alerts have the time of
their event and no time of being raised. When the spec names its defenses, the
recording has `defenses`: for each one that judged the run, its sensors, its
detectors and its own answer for every step, its ordinary day and its score,
which is the recording as that defense alone sees it. The top level is the
first defense's. A step's events are the archived events
tied to it by its session, an account only the path uses, the address of the
host it ran on or a path it was given (`score`); one that only falls inside
its window is not the step's, and is not in the recording. A step that went to
another host (`to` in the spec) is on that host, and comes `from` its own.

A recording also says how the run went as a whole. `stages` are the named
routes of the spec that the run entered, in the order they began, and every
step names its own. `plan` lists every declared step of those stages, so that a
planned step with no entry in `steps` is one the run never reached. `guards`
are the responses that were switched on and could stop the attacker, and a
step that one of them stopped says which in `stopped_by`. `case` is the name
the run was given (`range run --case`), with a title and a sentence made from
the first stage and the guards. Each defense says whether its rules ran live
or after the run (`judged`) and carries the score's count of its alerts and
matches by level (`alert_cost`).

A run whose first step has a start on the Docker daemon's clock has a
recording. When the score's clock check does not back the race as a result,
the recording says so (`source.setup.time_comparison` is `unverified`, and a
note gives the reason) and holds no `first_alert_seconds` and no
`goal_seconds`: `score.goal_reached` still says whether the goal check passed.
Two things still give no recording, because the app would refuse it: a
counting alert whose archived line is not in the archive, and a spec whose
alert level is not the level the format's words count from.
"""

from __future__ import annotations

import gzip
import json
import re
import shlex
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from .. import recording as lab
from . import block_proof, ecs, modsecurity, score, sigma, sqlmap_step, tool_pins, wazuh
from . import path as range_path
from .spec import (
    FAIL2BAN_RESPONSE,
    PACKET_CAPTURE,
    SSH_ACCOUNT_RESPONSE,
    WAZUH_AGENT,
    WEB_FIREWALL_RESPONSE,
    executor_commit,
    read,
)

FILE = "recording.json"
NETWORK_EVENTS_FILE = score.NETWORK_EVENTS_FILE
# Wazuh's levels in the words of the format: informational, low, medium, high and critical.
WORDS = ((0, 3, "informational"), (4, 6, "low"), (7, 11, "medium"), (12, 14, "high"), (15, 15, "critical"))
COUNTING = ("high", "critical")
# The level the format's counting words start at: a score at another level cannot be written in them.
FORMAT_LEVEL = min(low for low, _, word in WORDS if word in COUNTING)
RULES_LOADED = re.compile(r"Total rules enabled: '([0-9]+)'")
# The folder under the manager's logs where it keeps the logs of its own that it moved at midnight.
ROTATED_LOGS = "wazuh"
KINDS = {"creation": "file created", "change": "file changed", "deletion": "file deleted"}
DATABASE_LINE = "database error log line"
# Only these response components may positively prove that an executed step was blocked.
BLOCK_RESPONSE_IDS = frozenset({"ssh-account", "web-firewall", "fail2ban-sshd"})
# What a step's block record holds, and the host where it was refused, which a newer run adds.
BLOCK_KEYS = frozenset({"response", "result", "basis", "evidence"})
BLOCK_AT = "at"
# What a recording says in source.setup.time_comparison when the score's clock check did not pass.
UNVERIFIED = "unverified"
# A case's name, as a workflow gives it to `range run --case`: for example ssh-fail2ban.
CASE = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*\Z")
CASE_FORM = "a case's name is lower-case letters and digits joined by single hyphens, at most 64 characters"
# The keys of a guard and of what it cost ordinary work, as the manifest's `guards` and a recording hold them.
GUARD_KEYS = ("id", "name", "kind", "host", "plain", "stock")
COST_KEYS = ("what", "tried", "refused")
# A response in a few words and its kind, for a manifest that holds no settings of it.
GUARD_WORDS = {
    SSH_ACCOUNT_RESPONSE: ("Wazuh's account lock", "lock"),
    FAIL2BAN_RESPONSE: ("fail2ban on the SSH server", "ban"),
    WEB_FIREWALL_RESPONSE: ("ModSecurity's web firewall", "firewall"),
}


def valid_case(name: object) -> bool:
    return isinstance(name, str) and len(name) <= 64 and CASE.match(name) is not None


def level_word(level: object) -> str:
    for low, high, word in WORDS:
        if isinstance(level, int) and low <= level <= high:
            return word
    return "informational"


def lines(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", newline="\n") as source:
        return [json.loads(line) for line in source if line.rstrip("\r\n")]


def nanoseconds(value: int) -> str:
    return range_path.iso(value) or ""


def run_times(folder: Path, manifest: dict | None = None) -> tuple[str, str]:
    """The run's start and end on the Docker daemon's clock.

    A full run folder holds every watched Docker event. A small retained export
    instead holds the exact first and last times selected by its hosted
    workflow in `manifest.recording_clock`, without retaining the events'
    unrelated container identifiers.
    """

    times = [
        int(event["timeNano"])
        for event in lines(folder / "docker-events.ndjson")
        if isinstance(event.get("timeNano"), int)
    ]
    if times:
        return nanoseconds(min(times)), nanoseconds(max(times))
    clock = (manifest or {}).get("recording_clock")
    if not isinstance(clock, dict):
        raise ValueError(
            "docker-events.ndjson holds no event and manifest.recording_clock is absent, "
            "so the run's start and end are not known"
        )
    started, ended = clock.get("started"), clock.get("ended")
    try:
        moments = [datetime.fromisoformat(value.replace("Z", "+00:00")) for value in (started, ended)]
    except (AttributeError, ValueError) as error:
        raise ValueError("manifest.recording_clock does not hold two ISO times") from error
    if (
        any(moment.tzinfo is None for moment in moments)
        or any(ecs.iso(moment) != value for moment, value in zip(moments, (started, ended), strict=True))
        or moments[1] < moments[0]
    ):
        raise ValueError("manifest.recording_clock does not hold two ordered, timezone-aware times")
    return started, ended


def rules_loaded(folder: Path, manager: str) -> int:
    """How many rules the manager said it loaded, from its own log as the run copied it out.

    The manager says so once, when it starts. At midnight UTC it moves its log
    to logs/wazuh/<year>/<month>/ossec-<day>.log, gzips it and starts a new
    one, so for a run that crossed midnight the line is in the log it moved.
    """

    logs = folder / "raw" / "hosts" / manager / "var" / "ossec" / "logs"
    moved = sorted((logs / ROTATED_LOGS).rglob("ossec-*.log*"), reverse=True)
    for log in (logs / "ossec.log", *moved):
        if not log.is_file():
            continue
        opener = gzip.open if log.suffix == ".gz" else open
        with opener(log, "rt", encoding="utf-8", errors="replace") as source:
            found = RULES_LOADED.findall(source.read())
        if found:
            return int(found[-1])
    raise ValueError(
        "neither the manager's ossec.log nor a log it moved at midnight says how many rules it loaded"
    )


def installed(folder: Path, hosts: list[str], package: str) -> str | None:
    """The version of a package as dpkg.log of an agent host, copied out of the range, says it was installed."""

    found = re.compile(rf" install {re.escape(package)}:\S+ \S+ (\S+)")
    for host in hosts:
        log = folder / "raw" / "hosts" / host / "var" / "log" / "dpkg.log"
        versions = found.findall(log.read_text(encoding="utf-8", errors="replace")) if log.is_file() else []
        if versions:
            return versions[-1]
    return None


def published_tool_sources(spec: dict, manifest: dict, names: set[str]) -> list[dict]:
    """Verified published path tools in the recording's source.tools form."""

    made = []
    for entry in tool_pins.verified_records(spec, manifest.get("tools")):
        package = str(entry["package"])
        if package in names:
            raise ValueError(f"published tool package {package} collides with another source tool name")
        names.add(package)
        made.append(
            {
                "name": package,
                "version": entry["observed_version"],
                "role": "executor",
                **entry,
            }
        )
    return made


def step_provenance(declared: dict, record: dict, tool_versions: dict[str, str]) -> dict:
    """A path step's truthful Atomic or published-tool recording fields."""

    tool = declared.get("tool")
    argv = record.get("argv") or []
    if tool is None:
        if record.get("tool") is not None:
            raise ValueError(f"manifest step {record.get('id')} claims a tool absent from the recorded spec")
        return {
            "technique": {"id": record.get("technique")},
            "test": {
                "project": "Atomic Red Team",
                "guid": record.get("guid"),
                "executor": argv[0] if argv else "sh",
                "elevated": record.get("account") == "root",
            },
            "command": argv[-1] if argv else None,
        }

    if record.get("tool") != tool:
        raise ValueError(f"manifest step {record.get('id')} does not name its declared published tool {tool}")
    if record.get("technique") is not None or record.get("guid") is not None:
        raise ValueError(f"published tool step {record.get('id')} must not claim an Atomic technique or GUID")
    version = tool_versions.get(tool)
    if version is None:
        raise ValueError(
            f"published tool step {record.get('id')} has no verified observed version for {tool}"
        )
    invocation = sqlmap_step.parse(tool, declared.get("args"))
    if tuple(argv) != invocation.published_argv:
        raise ValueError(
            f"published tool step {record.get('id')} does not hold the adapter's exact published argv"
        )
    if tuple(record.get("launch_argv") or ()) != invocation.launch_argv:
        raise ValueError(
            f"published tool step {record.get('id')} does not hold the adapter's exact quiet launch argv"
        )
    return {
        "tool": {"name": tool, "version": version},
        "command": shlex.join(invocation.published_argv),
    }


def records(spec: dict, host: str) -> str:
    """What the agent on a host collects, in plain words, from the spec."""

    defense = spec.get("defense") or {}
    own = (spec["hosts"][host].get("watch") or {}) if isinstance(spec["hosts"][host], dict) else {}
    watch = defense.get("watch") or {}
    logs = [entry["path"] for entry in (watch.get("logs") or []) + (own.get("logs") or [])]
    folders = list(watch.get("fim_realtime") or []) + list(own.get("fim_realtime") or [])
    return (
        f"the lines of {', '.join(logs)}, snoopy's program starts among them, and every change to a file "
        f"under {', '.join(folders)}, as it happens; the manager reads them"
    )


def rule_set_source(entry: dict) -> tuple[str, str, str]:
    """A scored rule set's source, pin and source type, without guessing from its text."""

    source = str(entry.get("source") or "")
    source_type = entry.get("source type")
    if source_type == "tracked":
        name, mark, pin = source.rpartition("@")
        return (name if mark else source, pin if mark else "", source_type)
    if source_type == "repository":
        name, mark, pin = source.partition("@")
        return (name if mark else source, pin if mark else "", source_type)
    return source, "", ""


def rule_set_name(entry: dict, noun: str) -> str:
    """A detector name whose authorship is explicit, or neutral when an older spec did not say."""

    source, pin, source_type = rule_set_source(entry)
    authored = entry.get("repository authored")
    if source_type == "tracked":
        lead = "Repository-authored" if authored is True else "Published" if authored is False else ""
        at = f" at {pin}" if pin else ""
    elif source_type == "repository":
        lead = "Published"
        at = f" at {pin[:12]}" if pin else ""
    else:
        lead = ""
        at = ""
    kind = f"{lead} {noun}" if lead else noun[0].upper() + noun[1:]
    return f"{kind} ({source}{at})"


def rule_set_description(entry: dict) -> str:
    """The rule set's provenance for a recording note, neutral if old metadata omitted authorship."""

    source, pin, source_type = rule_set_source(entry)
    if source_type == "tracked":
        authored = entry.get("repository authored")
        relation = (
            "repository-authored rule set"
            if authored is True
            else "published rule set"
            if authored is False
            else "rule set"
        )
        return f"{relation} {source}" + (f" at version {pin}" if pin else "")
    if source_type == "repository":
        relation = "public packet rule set" if entry.get("kind") == "suricata" else "public rule set"
        return f"{relation} {source}" + (f" at commit {pin}" if pin else "")
    return f"rule set {source}"


def detectors(folder: Path, manifest: dict, judged: list[dict]) -> list[dict]:
    """The detectors of the defenses that judged the run: the manager's stock rules, which ran live, and each
    rule set that was evaluated after the run, with the rules its engine loaded and the digest of its files."""

    defense = manifest.get("defense") or {}
    sets = (manifest.get("score") or {}).get("rule sets") or {}
    found = []
    for identifier in dict.fromkeys(name for entry in judged for name in entry["detectors"]):
        if identifier == score.PINNED:
            found.append(
                {
                    "id": identifier,
                    "name": lab.named("Wazuh", defense.get("wazuh_version"))
                    + f" stock rules{wazuh.but_for_raised(defense)} with the lab's decoder for snoopy, on "
                    + str(defense.get("manager")),
                    "rules": rules_loaded(folder, defense.get("manager") or "manager"),
                    "when": score.LIVE,
                }
            )
            continue
        entry = sets[identifier]
        engine = entry["engine"]
        if entry.get("kind") == "suricata":
            found.append(
                {
                    "id": identifier,
                    "name": rule_set_name(entry, "packet rules")
                    + " with "
                    + lab.named(engine["name"], engine.get("version")),
                    "rules": entry["loaded"],
                    "when": score.AFTER,
                    "digest": entry["digest"],
                }
            )
            continue
        found.append(
            {
                "id": identifier,
                "name": rule_set_name(entry, "Sigma rules")
                + " with "
                + lab.named(engine["name"], engine.get("version")),
                "rules": entry["loaded"],
                "when": score.AFTER,
                "digest": entry["digest"],
            }
        )
    return found


def network(manifest: dict, spec: dict, rules: list[dict]) -> dict:
    hosts = []
    for name, settings in spec["hosts"].items():
        container = (manifest.get("containers") or {}).get(name) or {}
        image = (manifest.get("images") or {}).get(name) or {}
        built_on = str(image.get("built_on") or "").partition("@")[0]
        hosts.append(
            lab.known(
                id=name,
                name=name,
                role=settings.get("role"),
                kind=settings.get("kind"),
                os=f"built on {built_on}" if built_on else None,
                addresses=list((container.get("addresses") or {}).values()) or None,
            )
        )
    names = list(spec["hosts"])
    links = []
    for number, first in enumerate(names):
        for second in names[number + 1 :]:
            shared = [n for n in spec["hosts"][first]["networks"] if n in spec["hosts"][second]["networks"]]
            if shared:
                links.append({"from": first, "to": second, "label": ", ".join(shared)})
    defense = manifest.get("defense") or {}
    version = defense.get("wazuh_version")
    sensors = [
        {
            "id": sensor_id(agent),
            "name": lab.named("Wazuh agent", version),
            "host": agent,
            "records": records(spec, agent),
        }
        for agent in defense.get("agents") or []
    ]
    wanted = {
        sensor
        for entry in (manifest.get("score") or {}).get("defenses") or []
        if entry.get("judged")
        for sensor in entry.get("sensors") or []
    }
    capture = manifest.get("packet_capture") or {}
    for host in capture.get("hosts") or {}:
        identifier = score.sensor_id(PACKET_CAPTURE, host)
        if identifier in wanted:
            sensors.append(
                {
                    "id": identifier,
                    "name": "Packet capture",
                    "host": host,
                    "records": (
                        f"every packet {host} sent or received on its captured range interfaces, except "
                        "Wazuh agent traffic to the manager on ports 1514 and 1515"
                    ),
                }
            )
    return {
        "hosts": hosts,
        "links": links,
        "sensors": sensors,
        "detectors": rules,
    }


def sensor_id(host: str) -> str:
    return score.sensor_id(WAZUH_AGENT, host)


def sensor_of(document: dict) -> str:
    """The exact sensor that recorded an ECS line, with old Wazuh-only documents as a fallback."""

    explicit = (document.get("labels") or {}).get("sensor")
    if explicit:
        return str(explicit)
    return sensor_id((document.get("host") or {}).get("name"))


def packet_sensor(sensor: object) -> bool:
    return isinstance(sensor, str) and sensor.startswith(f"{PACKET_CAPTURE}-")


def packet_document(document: dict) -> bool:
    return packet_sensor((document.get("labels") or {}).get("sensor"))


def host_of(document: dict) -> str:
    """The host a sensor runs on; a packet's remote endpoints are not that host."""

    if packet_document(document):
        host = (document.get("observer") or {}).get("name")
        if not host:
            raise ValueError("a packet event names its sensor but not its observer host")
        expected = score.sensor_id(PACKET_CAPTURE, host)
        if sensor_of(document) != expected:
            raise ValueError(
                f"packet sensor {sensor_of(document)} does not run on its observer host {host} ({expected})"
            )
        return str(host)
    return str((document.get("host") or {}).get("name"))


def rule_of(document: dict) -> dict:
    """The rule of an alert line in the format's words: its id, its title and its level.

    A rule that was evaluated after the run carries its own level and title;
    the manager's rule has a number for a level, and its description for a title.
    """

    rule, labels = document.get("rule") or {}, document.get("labels") or {}
    if "level" in labels:
        level = labels["level"] if labels["level"] in sigma.LEVELS else sigma.LEVELS[0]
        return {"id": str(rule.get("id")), "title": rule.get("name") or str(rule.get("id")), "level": level}
    level = level_word((((document.get("wazuh") or {}).get("rule")) or {}).get("level"))
    return {
        "id": str(rule.get("id")),
        "title": rule.get("description") or str(rule.get("id")),
        "level": level,
    }


def shares(counts: dict[str, int], room: int) -> dict[str, int]:
    """How many events of each sensor a step keeps, of `room` in all: an equal share each, and what a sensor
    with fewer events leaves of its share goes to the others in equal parts again."""

    kept = dict.fromkeys(counts, 0)
    while room > 0 and any(counts[sensor] > kept[sensor] for sensor in counts):
        short = sorted(sensor for sensor in counts if counts[sensor] > kept[sensor])
        part = max(room // len(short), 1)
        for sensor in short:
            more = min(part, counts[sensor] - kept[sensor], room)
            kept[sensor] += more
            room -= more
    return kept


def error_logs(spec: dict) -> set[str]:
    """The error logs of the spec's databases (`database.log_error`)."""

    found = set()
    for settings in spec["hosts"].values():
        database = (settings.get("database") or {}) if isinstance(settings, dict) else {}
        if isinstance(database, dict) and database.get("log_error"):
            found.add(str(database["log_error"]))
    return found


def kind_of(document: dict, database_logs: set[str] = frozenset()) -> str:
    """An event's kind in plain words, from its ECS categorization, or the log it comes from."""

    event = document.get("event") or {}
    categories, types = event.get("category") or [], event.get("type") or []
    if packet_document(document):
        protocol = str((document.get("network") or {}).get("protocol") or "").lower()
        if document.get("http") or protocol in {"http", "http2"}:
            return "HTTP request"
        if document.get("tls") or protocol == "tls":
            return "TLS handshake"
        suricata = document.get("suricata") or {}
        if document.get("ssh") or suricata.get("ssh") or protocol == "ssh":
            return "SSH session"
        if document.get("dns") or protocol == "dns":
            return "DNS query"
        return "network flow"
    if "process" in categories:
        return "process start"
    if "file" in categories:
        return KINDS.get(types[0] if types else "", "file event")
    if "authentication" in categories:
        return "login succeeded" if event.get("outcome") == "success" else "login failed"
    if "web" in categories:
        return "web request"
    # The decoder Wazuh picks for a database's line differs from run to run: the log names it.
    if (document.get("wazuh") or {}).get("location") in database_logs:
        return DATABASE_LINE
    decoder = ((document.get("wazuh") or {}).get("decoder") or {}).get("name")
    return f"{decoder} line" if decoder else "log line"


def endpoint_of(document: dict, side: str) -> str:
    endpoint = document.get(side) or {}
    address = endpoint.get("domain") or endpoint.get("ip") or endpoint.get("address")
    if not address:
        return "unknown"
    port = endpoint.get("port")
    return f"{address}:{port}" if port is not None else str(address)


def flow_text(document: dict) -> str:
    network = document.get("network") or {}
    transport = str(network.get("transport") or "").lower()
    protocol = str(network.get("protocol") or "").lower()
    stack = transport
    if protocol and protocol != transport:
        stack += f"/{protocol}" if stack else protocol
    how = f" {stack}" if stack else ""
    packets = network.get("packets")
    byte_count = network.get("bytes")
    totals = []
    if packets is not None:
        totals.append(f"{packets} {'packet' if packets == 1 else 'packets'}")
    if byte_count is not None:
        totals.append(f"{byte_count} {'byte' if byte_count == 1 else 'bytes'}")
    counted = f": {', '.join(totals)}" if totals else ""
    return f"{endpoint_of(document, 'source')} → {endpoint_of(document, 'destination')}{how}{counted}"


def packet_text(document: dict) -> str:
    kind = kind_of(document)
    if kind == "HTTP request":
        http = document.get("http") or {}
        request, response = http.get("request") or {}, http.get("response") or {}
        method = request.get("method") or http.get("http_method")
        url = document.get("url") or {}
        domain = url.get("domain") or (document.get("destination") or {}).get("domain")
        path = url.get("path")
        if domain and isinstance(path, str) and path.startswith("/"):
            target = f"{url.get('scheme') or 'http'}://{domain}{path}"
        else:
            target = (
                url.get("full")
                or url.get("original")
                or path
                or http.get("url")
                or endpoint_of(document, "destination")
            )
        said = " ".join(str(part) for part in (method or "HTTP", target))
        status = response.get("status_code")
        return said + (f" returned {status}" if status is not None else "")
    if kind == "TLS handshake":
        tls = document.get("tls") or {}
        client = tls.get("client") or {}
        target = (
            client.get("server_name")
            or tls.get("server_name")
            or tls.get("sni")
            or (document.get("destination") or {}).get("domain")
            or endpoint_of(document, "destination")
        )
        version = str(tls.get("version") or "").strip()
        protocol = version if version.upper().startswith("TLS") else f"TLS {version}" if version else "TLS"
        return f"{protocol} to {target}"
    if kind == "SSH session":
        ssh = document.get("ssh") or (document.get("suricata") or {}).get("ssh") or {}
        details = []
        for role in ("client", "server"):
            party = ssh.get(role) or {}
            software = party.get("software_version") if isinstance(party, dict) else party
            if software:
                details.append(f"{role} {software}")
        described = f"SSH session {flow_text(document)}"
        return described + (f"; {'; '.join(details)}" if details else "")
    if kind == "DNS query":
        dns = document.get("dns") or {}
        question = dns.get("question") or {}
        name = question.get("name") or dns.get("rrname")
        record_type = question.get("type") or dns.get("rrtype")
        if name:
            action = "response" if str(dns.get("type") or "").lower() in {"answer", "response"} else "query"
            said = " ".join(str(part) for part in (record_type, action, "for", name) if part)
            answers = []
            for answer in dns.get("answers") or []:
                value = answer.get("data") or answer.get("name") if isinstance(answer, dict) else answer
                if value is not None:
                    answers.append(str(value))
            return said + (f": {', '.join(answers)}" if action == "response" and answers else "")
    if kind == "network flow":
        return flow_text(document)
    message = document.get("message")
    if message:
        return str(message)
    return flow_text(document)


def text_of(document: dict) -> str:
    if packet_document(document):
        return packet_text(document)
    process = (document.get("process") or {}).get("command_line")
    if process:
        return process
    path = (document.get("file") or {}).get("path")
    if path:
        return path
    return str((document.get("event") or {}).get("original") or "")


def first_known(*values: object) -> object | None:
    return next((value for value in values if value is not None), None)


def fields_of(document: dict) -> dict:
    event = document.get("event") or {}
    if not packet_document(document):
        wazuh = document.get("wazuh") or {}
        return lab.known(
            location=wazuh.get("location"),
            decoder=(wazuh.get("decoder") or {}).get("name"),
            srcip=(document.get("source") or {}).get("ip"),
            ecs_event_id=event.get("id"),
        )
    source, destination = document.get("source") or {}, document.get("destination") or {}
    network, observer = document.get("network") or {}, document.get("observer") or {}
    ingress = observer.get("ingress") or {}
    interface = ingress.get("interface") or {}
    suricata = document.get("suricata") or {}
    eve = suricata.get("eve") or {}
    flow_id = first_known(suricata.get("flow_id"), eve.get("flow_id"), document.get("flow_id"))
    tx_id = first_known(suricata.get("tx_id"), eve.get("tx_id"), document.get("tx_id"))
    return lab.known(
        source_ip=source.get("ip"),
        source_port=source.get("port"),
        destination_ip=destination.get("ip"),
        destination_port=destination.get("port"),
        transport=network.get("transport"),
        protocol=network.get("protocol"),
        community_id=network.get("community_id"),
        interface=interface.get("name"),
        bytes=network.get("bytes"),
        packets=network.get("packets"),
        flow_id=str(flow_id) if flow_id is not None else None,
        tx_id=str(tx_id) if tx_id is not None else None,
        ecs_event_id=event.get("id"),
    )


def event_of(document: dict, step: str, number: int, database_logs: set[str] = frozenset()) -> dict:
    return {
        "id": f"{step}-{number}",
        "time": document["@timestamp"],
        "host": host_of(document),
        "sensor": sensor_of(document),
        "kind": kind_of(document, database_logs),
        "text": text_of(document),
        "step": step,
        "tied_by": document["labels"]["tied_by"],
        **lab.known(user=(document.get("user") or {}).get("name")),
        "fields": fields_of(document),
    }


def output(folder: Path, step: str) -> str | None:
    found = []
    for name in ("stdout", "stderr"):
        file = folder / "raw" / "steps" / step / name
        if file.is_file():
            found.append(file.read_text(encoding="utf-8", errors="replace"))
    text = "".join(found).strip()
    return text or None


def basis(entry: dict, alert_level: int, live: bool = True) -> str:
    """What a step's visibility rests on, in a sentence.

    `live` is false when the step's first alert is of rules that were
    evaluated after the run: it was never raised, and its level is the rule's
    own word. `alerts` counts the matches of live rules below the alert level,
    and `matches after the run` those of rules evaluated after the run, below
    the level whose word counts.
    """

    if entry["visibility"] == "not applicable":
        return "the test did not start, so nothing could be tied to it"
    ties = ", ".join(f"{n} by {how}" for how, n in entry["events by tie"].items())
    said = (
        lab.count(entry["events"], entry.get("noun") or "archived event")
        + " tied to the step"
        + (f" ({ties})" if ties else "")
    )
    shown = entry.get("lines tied by address alone") or []
    if shown:
        said += (
            f", only because {'the line' if entry['events'] == 1 else 'each line'} names {entry['host']}'s address or container name, or comes from its "
            "address: " + "; ".join(shown)
        )
    first = entry.get("first_alert")
    if first and live:
        said += (
            f"; rule {first['rule']} at level {first['level']}, an alert at level {alert_level} or higher, "
            f"raised at {first['raised']}"
        )
    elif first:
        said += (
            f"; the rule {first['title']} at level {first['level']}, which counts as an alert, matched an "
            f"event of {first['raised']}, when the rules were evaluated after the run"
        )
    else:
        for matches, level in (
            (entry["alerts"], alert_level),
            (entry.get("matches after the run"), sigma.ALERT_LEVELS[0]),
        ):
            if matches:
                said += f"; {lab.count(matches, 'rule match', 'rule matches')} below level {level}"
    if entry["coincident events"]:
        said += (
            f"; {entry['coincident events']} more fell only inside the step's time span, "
            f"{entry.get('span') or score.window_words({})}, on a host it ran on or reached, not counted"
        )
    return said


def event_noun(sensors: list[str]) -> str:
    """What a defense's events are called in a sentence: archived events for the Wazuh agents' (the manager
    archives them), packet events for a packet capture's, and events for a defense that reads both."""

    kinds = {"packet" if packet_sensor(sensor) else "archived" for sensor in sensors}
    return {frozenset({"packet"}): "packet event", frozenset({"archived"}): "archived event"}.get(
        frozenset(kinds), "event"
    )


def blocked_response_candidates(step: dict) -> tuple[str, ...]:
    """The exact closed response ids declared for one step, or no valid declaration."""

    declared = step.get("blocked_by")
    if isinstance(declared, str):
        candidates = (declared,)
    elif isinstance(declared, (list, tuple)):
        candidates = tuple(declared)
    else:
        return ()
    if (
        not candidates
        or any(
            not isinstance(candidate, str) or candidate not in BLOCK_RESPONSE_IDS for candidate in candidates
        )
        or len(candidates) != len(set(candidates))
    ):
        return ()
    return candidates


def selected_path_steps(spec: dict, path: dict) -> list[dict]:
    """The resolved declared traversal, tied to its proved turns and executed prefix."""

    declared = spec.get("path") or {}
    direct = declared.get("steps") if isinstance(declared, dict) else None
    if isinstance(direct, list):
        if not all(isinstance(step, dict) for step in direct):
            raise ValueError("the recorded spec's legacy path has a non-mapping step")
        return direct

    route = path.get("route")
    routes = declared.get("routes") if isinstance(declared, dict) else None
    if not isinstance(route, str) or not isinstance(routes, list):
        raise ValueError("a named path recording needs its selected manifest path.route")
    route_entries = {
        entry.get("name"): entry
        for entry in routes
        if isinstance(entry, dict) and isinstance(entry.get("name"), str)
    }
    if len(route_entries) != len(routes):
        raise ValueError(f"manifest path.route {route!r} is not exactly one route of the recorded spec")
    matched = route_entries.get(route)
    if matched is None or not isinstance(matched.get("steps"), list):
        raise ValueError(f"manifest path.route {route!r} is not exactly one route of the recorded spec")
    by_route: dict[str, list[dict]] = {}
    by_step: dict[str, tuple[str, int, dict]] = {}
    for route_name, entry in route_entries.items():
        steps = entry.get("steps")
        if not isinstance(steps, list) or not steps or not all(isinstance(step, dict) for step in steps):
            raise ValueError(f"the recorded spec's route {route_name!r} has invalid steps")
        by_route[route_name] = steps
        for position, step in enumerate(steps):
            step_id = step.get("id")
            if not isinstance(step_id, str) or not step_id:
                raise ValueError(f"the recorded spec's route {route_name!r} has a step without an id")
            if step_id in by_step:
                raise ValueError(f"the recorded spec's named path repeats step id {step_id!r}")
            by_step[step_id] = (route_name, position, step)

    raw_edges = declared.get("edges", [])
    if not isinstance(raw_edges, list) or not all(isinstance(edge, dict) for edge in raw_edges):
        raise ValueError("the recorded spec's path.edges is not a list of mappings")
    edges: dict[tuple[str, str], tuple[str, str]] = {}
    for edge in raw_edges:
        if set(edge) != {"from_step", "outcome", "to_step"} or edge.get("outcome") != "blocked":
            raise ValueError("the recorded spec has an invalid path edge")
        source, target = edge.get("from_step"), edge.get("to_step")
        if not isinstance(source, str) or source not in by_step:
            raise ValueError("the recorded spec has a path edge with an unknown source step")
        if not isinstance(target, str) or target not in by_step:
            raise ValueError("the recorded spec has a path edge with an unknown target step")
        from_route = by_step[source][0]
        to_route, target_position, _ = by_step[target]
        if not blocked_response_candidates(by_step[source][2]):
            raise ValueError("the recorded spec has a blocked path edge without a closed response source")
        if from_route == to_route or target_position != 0:
            raise ValueError("the recorded spec has a path edge that is not a cross-route first-step turn")
        key = (source, "blocked")
        if key in edges:
            raise ValueError("the recorded spec repeats a path edge outcome")
        edges[key] = (target, to_route)

    resolved = list(by_route[route])
    active_route = route
    turns = path.get("turns", [])
    if not isinstance(turns, list) or not all(isinstance(turn, dict) for turn in turns):
        raise ValueError("manifest path.turns is not a list of route-turn mappings")
    records = path.get("steps")
    if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
        raise ValueError("manifest path.steps is not a list of recorded step mappings")
    records_by_id = {record.get("id"): record for record in records}
    for record in records:
        if record.get("happened") != "blocked":
            continue
        step_id = record.get("id")
        declared_step = by_step.get(step_id, (None, None, {}))[2]
        response_ids = blocked_response_candidates(declared_step)
        proof = record.get("block")
        if (
            not isinstance(proof, dict)
            or not BLOCK_KEYS <= set(proof) <= BLOCK_KEYS | {BLOCK_AT}
            or not isinstance(proof.get(BLOCK_AT, ""), str)
        ):
            raise ValueError(f"manifest blocked step {step_id!r} has no closed positive proof")
        evidence = proof.get("evidence")
        valid_evidence = (
            isinstance(evidence, list)
            and 0 < len(evidence) <= block_proof.MAX_EVIDENCE_ITEMS
            and all(isinstance(item, dict) for item in evidence)
        )
        try:
            evidence_bytes = len(json.dumps(evidence, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        except (TypeError, ValueError):
            evidence_bytes = block_proof.MAX_EVIDENCE_BYTES + 1
        if (
            not response_ids
            or proof.get("response") not in response_ids
            or proof.get("result") != "pass"
            or proof.get("basis") != record.get("why")
            or not valid_evidence
            or evidence_bytes > block_proof.MAX_EVIDENCE_BYTES
        ):
            raise ValueError(f"manifest blocked step {step_id!r} has no closed positive proof")
    for number, turn in enumerate(turns, start=1):
        if set(turn) != {"from_step", "outcome", "to_step", "from_route", "to_route"}:
            raise ValueError(f"manifest path.turns item {number} has unknown or missing keys")
        source, outcome, target = turn["from_step"], turn["outcome"], turn["to_step"]
        edge = edges.get((source, outcome))
        if edge is None or edge[0] != target:
            raise ValueError(f"manifest path.turns item {number} is not a declared path edge")
        if turn["from_route"] != active_route or turn["to_route"] != edge[1]:
            raise ValueError(f"manifest path.turns item {number} names the wrong routes")
        source_positions = [index for index, step in enumerate(resolved) if step.get("id") == source]
        if len(source_positions) != 1 or by_step[source][0] != active_route:
            raise ValueError(f"manifest path.turns item {number} does not leave the active route")
        record = records_by_id.get(source)
        if not isinstance(record, dict) or record.get("happened") != "blocked":
            raise ValueError(f"manifest path.turns item {number} has no executed blocked source step")
        expected_step_turn = {"outcome": outcome, "to_step": target}
        if record.get("turn") != expected_step_turn:
            raise ValueError(f"manifest path.turns item {number} differs from its source step's turn")
        resolved = resolved[: source_positions[0] + 1] + list(by_route[edge[1]])
        active_route = edge[1]

    recorded_turns = [record for record in records if "turn" in record]
    if len(recorded_turns) != len(turns):
        raise ValueError("manifest path.turns does not account for every step turn")
    declared_ids = [step["id"] for step in resolved]
    planned = path.get("planned")
    if planned != declared_ids:
        raise ValueError("manifest path.planned does not match its resolved declared traversal")
    recorded_ids = [record.get("id") for record in records]
    if recorded_ids != declared_ids[: len(recorded_ids)]:
        raise ValueError("manifest path.steps is not the executed prefix of its resolved traversal")
    return resolved


def stages(spec: dict, path: dict) -> tuple[list[dict], dict[str, str]]:
    """The run in stages, and the stage of every declared step.

    A stage is a named route of the spec that the run entered: the route it
    began on, then the route each proved turn led to, in that order. A spec
    with one unnamed path has none. A stage's title is the spec's, or the
    route's name when an older spec gives it no title.
    """

    declared = spec.get("path")
    routes = declared.get("routes") if isinstance(declared, dict) else None
    if not isinstance(routes, list) or not isinstance(path.get("route"), str):
        return [], {}
    by_name = {entry["name"]: entry for entry in routes}
    entered = dict.fromkeys([path["route"], *(turn["to_route"] for turn in path.get("turns") or [])])
    found = [
        lab.known(id=name, title=by_name[name].get("title") or name, plain=by_name[name].get("plain"))
        for name in entered
    ]
    return found, {step["id"]: name for name, entry in by_name.items() for step in entry["steps"]}


def planned(spec: dict, path: dict, entered: list[dict]) -> list[dict]:
    """Every declared step of the stages the run entered, in order, whether it ran or not.

    A planned step with no entry in the recording's steps was never reached.
    A stage the run left at a stopped step keeps the steps it had still
    planned there. For a spec with one unnamed path the plan is the steps the
    run planned, with no stage.
    """

    ran = {record["id"]: record.get("name") for record in path.get("steps") or []}
    declared = spec.get("path") or {}
    if entered:
        by_name = {entry["name"]: entry for entry in declared["routes"]}
        return [
            lab.known(id=step["id"], stage=stage["id"], title=ran.get(step["id"]) or step.get("name"))
            for stage in entered
            for step in by_name[stage["id"]]["steps"]
        ]
    names = {
        step.get("id"): step.get("name") for step in declared.get("steps") or [] if isinstance(step, dict)
    }
    return [
        lab.known(id=step_id, title=ran.get(step_id) or names.get(step_id))
        for step_id in path.get("planned") or []
    ]


def _span(seconds: int) -> str:
    return lab.count(seconds // 60, "minute") if seconds % 60 == 0 else lab.count(seconds, "second")


def guards(manifest: dict) -> list[dict]:
    """What could stop the attacker in this run: the responses that were switched on.

    A manifest that lists its `guards` gives them, each with what it cost
    ordinary work when the run measured that. An older manifest names its
    responses one by one: each that was on is a guard, in plain words made
    here from the settings the manifest holds, with no cost. A response that
    stopped a step was on, so it is a guard also when the manifest holds no
    settings of it: then by its id and a few words.
    """

    listed = manifest.get("guards")
    if isinstance(listed, list):
        found = []
        for entry in listed:
            if not isinstance(entry, dict):
                raise ValueError("manifest guards holds an entry that is not a mapping")
            guard = lab.known(**{key: entry.get(key) for key in GUARD_KEYS})
            cost = entry.get("cost")
            if isinstance(cost, dict):
                guard["cost"] = lab.known(
                    plain=cost.get("plain"),
                    ordinary=[
                        lab.known(**{key: item.get(key) for key in COST_KEYS})
                        for item in cost.get("ordinary") or []
                        if isinstance(item, dict)
                    ],
                )
            found.append(guard)
        return found

    found = []
    lock = (manifest.get("response") or {}).get("ssh")
    if isinstance(lock, dict) and lock.get("configured") is True:
        host = lock.get("host")
        found.append(
            lab.known(
                id=lock.get("id"),
                name=f"Wazuh's account lock on {host}",
                kind="lock",
                host=host,
                plain=f"Locks an account on {host} when Wazuh's rule {lock.get('rule_id')} fires on a login "
                "to it, with Wazuh's disable-account response.",
            )
        )
    ban = manifest.get("fail2ban")
    if isinstance(ban, dict):
        host, jail = ban.get("host"), ban.get("jail") or {}
        tries, within, length = (jail.get(key) for key in ("maxretry", "findtime_seconds", "bantime_seconds"))
        plain = "Bans an address after repeated failed logins."
        if all(type(value) is int for value in (tries, within, length)):
            plain = (
                f"Bans an address for {_span(length)} after {lab.count(tries, 'failed login')} within "
                f"{_span(within)}."
            )
        stock = ban.get("stock_configuration")
        found.append(
            lab.known(
                id=ban.get("id"),
                name=f"fail2ban on {host}'s SSH server",
                kind="ban",
                host=host,
                plain=plain + (" Stock settings." if stock is True else ""),
                stock=stock if isinstance(stock, bool) else None,
            )
        )
    firewall = manifest.get("web_firewall")
    if isinstance(firewall, dict) and firewall.get("mode") == modsecurity.BLOCKING:
        host, level = firewall.get("host"), firewall.get("paranoia_level")
        found.append(
            lab.known(
                id=WEB_FIREWALL_RESPONSE,
                name=f"ModSecurity's web firewall on {host} at paranoia level {level}",
                kind="firewall",
                host=host,
                plain="Refuses a request that the OWASP Core Rule Set scores as an attack, at paranoia "
                f"level {level}.",
            )
        )
    named = {guard.get("id") for guard in found}
    for record in (manifest.get("path") or {}).get("steps") or []:
        block = record.get("block") if isinstance(record.get("block"), dict) else {}
        response = block.get("response")
        if record.get("happened") == "blocked" and isinstance(response, str) and response not in named:
            named.add(response)
            name, kind = GUARD_WORDS.get(response, (response, None))
            found.append(lab.known(id=response, name=name, kind=kind, host=block.get(BLOCK_AT)))
    return found


def stopped_by(record: dict, named: dict[str, dict]) -> dict | None:
    """Which guard stopped a blocked step, where when the run says so, and what happened in one sentence.

    `named` is the run's guards by id. The sentence is made from the step's
    own block record: the account that was locked, the host that refused, the
    answer the firewall gave.
    """

    block = record.get("block")
    if record.get("happened") != "blocked" or not isinstance(block, dict):
        return None
    guard = block.get("response")
    if guard not in named:
        raise ValueError(
            f"step {record.get('id')} was stopped by {guard!r}, which is not a guard the run says was on"
        )
    evidence = [item for item in block.get("evidence") or [] if isinstance(item, dict)]
    plain = f"{named[guard].get('name') or guard} stopped this step."
    if guard == FAIL2BAN_RESPONSE:
        target = next((item["target_host"] for item in evidence if item.get("target_host")), None)
        if target:
            plain = f"fail2ban had banned the attacker's address, and {target} refused the connection."
    elif guard == SSH_ACCOUNT_RESPONSE:
        denied = next((item for item in evidence if item.get("kind") == "ssh-password-denied"), {})
        account, target = denied.get("account"), denied.get("target")
        if account and target:
            plain = f"The account {account} had been locked on {target}, and {target} refused the login."
    elif guard == WEB_FIREWALL_RESPONSE:
        status = next((item["status"] for item in evidence if type(item.get("status")) is int), None)
        if status:
            plain = f"The web firewall answered the request with HTTP {status}."
    return lab.known(guard=guard, at=block.get(BLOCK_AT), plain=plain)


def case(manifest: dict, entered: list[dict], guarded: list[dict]) -> dict | None:
    """The case the run was given, with a title and a sentence that say which way in was tried first and
    which guards were on. None for a run that was given no case."""

    identifier = manifest.get("case")
    if identifier is None:
        return None
    if not valid_case(identifier):
        raise ValueError(f"manifest case is not a case's name: {CASE_FORM}")
    names = [str(guard.get("name") or guard.get("id")) for guard in guarded]
    on = ", ".join(names[:-1]) + (" and " if len(names) > 1 else "") + names[-1] if names else ""
    way = entered[0]["title"] if entered else "The path"
    return {
        "id": identifier,
        "title": f"{way} first, with {on or 'no guard'}" if entered else f"{way}, with {on or 'no guard'}",
        "plain": f"{way} was tried first, with {on or 'no guard'} switched on."
        if entered
        else f"{way} ran with {on or 'no guard'} switched on.",
    }


def unverified_note(check: dict) -> str:
    """Why a recording makes no comparison of times, from the score's clock check, in plain words."""

    why = []
    engine_timed = check.get("steps on the engine's clock") or []
    if engine_timed:
        why.append(
            f"{lab.count(len(engine_timed), 'step')} ({', '.join(engine_timed)}) had no start and end in "
            "order on the Docker daemon's clock"
        )
    outside = check.get("outside their step") or 0
    if outside:
        why.append(
            f"{lab.count(outside, 'program start')} snoopy logged in a step's session fell outside that "
            "step's times"
        )
    refused = (check.get("response auth lines outside their step") or 0) + (
        check.get("response auth lines without exact raw and archive match") or 0
    )
    if refused:
        why.append(
            f"{lab.count(refused, 'refused login')} of a stopped step could not be placed inside that step's "
            "times"
        )
    if not why:
        why.append(
            "the run holds no program start in a step's session and no refused login of a stopped step to "
            "check a step's times against"
        )
    return (
        "The steps' times and the alerts' times were not shown to be on one clock: "
        + "; ".join(why)
        + ". So this recording does not compare the time to the first alert with the time to the goal: "
        "its scores hold no first_alert_seconds and no goal_seconds. Each step's own times, events and "
        "alerts are as recorded."
    )


def pinned_tools(folder: Path, manifest: dict, first: list[tuple[str, str | None, str]]) -> list[dict]:
    """A recording's `source.tools`: `first`, then the run's sensors, live rules and packet rule sets.

    Source names what made the run, so it stays byte-for-byte stable when the
    same telemetry is judged again by another defense. Post-run rules and their
    engine belong to detector metadata and notes; the live Wazuh components
    stay here even when a selected defense does not use them. A tool whose
    version the run does not hold is left out, and one is named once.
    """

    defense = manifest.get("defense") or {}
    tools = [
        *first,
        ("Wazuh agent", defense.get("wazuh_version"), "sensor"),
        ("snoopy", installed(folder, defense.get("agents") or [], "snoopy"), "sensor"),
        ("Wazuh ruleset", defense.get("wazuh_version"), "rules"),
        ("Wazuh manager", defense.get("wazuh_version"), "rule engine"),
    ]
    capture_hosts = list((manifest.get("packet_capture") or {}).get("hosts") or {})
    if capture_hosts:
        tools.append(("tcpdump", installed(folder, capture_hosts, "tcpdump"), "sensor"))
    network_result = (manifest.get("ecs") or {}).get("network") or {}
    network_engine = network_result.get("engine") or {}
    if network_engine.get("name") and network_engine.get("version"):
        tools.append((network_engine["name"], network_engine["version"], "rule engine"))
    for name, entry in ((manifest.get("score") or {}).get("rule sets") or {}).items():
        if entry.get("kind") != "suricata" or not entry.get("evaluated"):
            continue
        source = str(entry.get("source") or "")
        _, mark, version = source.rpartition("@")
        tools.append((name, version if mark else source, "rules"))
    return [
        {"name": name, "version": version, "role": role}
        for name, version, role in dict.fromkeys(tools)
        if version
    ]


def kept(
    folder: Path,
    step_ids: list[str],
    sensors: set[str],
    found: list[dict],
    databases: set[str],
    room_of_a_step: int = lab.KEPT_EVENTS,
) -> tuple[list[dict], list[dict], dict[str, list[dict]], int, int]:
    """The events and alerts of the steps as a recording holds them, from the run folder's ECS lines.

    `step_ids` are the steps in their order, `sensors` those of the defenses
    that judged the run, `found` their detectors and `databases` the error
    logs of the spec's databases. A step keeps `room_of_a_step` of its events
    at most, and every event a rule matched. Returns the kept events and the
    kept alerts, each in time order, every detector's alert lines, how many
    steps had more events than were kept, and how many live alerts the
    manager's own time put before their line.
    """

    live = {entry["id"] for entry in found if entry["when"] == score.LIVE}

    events = lines(folder / score.EVENTS_FILE) + lines(folder / NETWORK_EVENTS_FILE)
    of_step: dict[str, list[dict]] = defaultdict(list)
    event_ids: dict[str, str] = {}
    for document in events:
        labels = document.get("labels") or {}
        if labels.get("origin") != score.STEP or sensor_of(document) not in sensors:
            continue
        event_id = (document.get("event") or {}).get("id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("a sensor event tied to a step has no canonical event.id")
        if event_id in event_ids:
            raise ValueError(
                f"sensor events tied to {event_ids[event_id]} and {labels['step_id']} have the same "
                f"canonical event.id {event_id}"
            )
        event_ids[event_id] = labels["step_id"]
        of_step[labels["step_id"]].append(document)
    # Each detector's alert lines, in the order: the manager's, then each rule set's matches.
    alerts = {
        entry["id"]: lines(
            folder / (score.ALERTS_FILE if entry["id"] in live else score.MATCHES_FILE.format(entry["id"]))
        )
        for entry in found
    }
    on_step: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for detector, documents in alerts.items():
        for document in documents:
            labels = document.get("labels") or {}
            if labels.get("origin") == score.STEP:
                on_step[labels["step_id"]].append((detector, document))

    named_evidence = {
        event_id
        for documents in on_step.values()
        for _, document in documents
        for event_id in ecs.evidence_ids(document)
    }
    kept_events, kept_alerts, cut, late_cut = [], [], 0, 0
    placed_all: dict[str, dict] = {}
    for step_id in step_ids:
        mine = sorted(
            of_step.get(step_id, []),
            key=lambda d: (d["@timestamp"], sensor_of(d), (d.get("event") or {}).get("id")),
        )
        # The cut of a step with very many events is made for each sensor, so that no defense's sensors
        # are cut out by another's: the first of each sensor's events up to its share, and every event
        # a rule matched.
        room = shares(Counter(sensor_of(d) for d in mine), room_of_a_step)
        placed: dict[str, dict] = {}
        for number, document in enumerate(mine, start=1):
            sensor = sensor_of(document)
            if room[sensor] > 0 or (document.get("event") or {}).get("id") in named_evidence:
                placed[(document.get("event") or {}).get("id")] = event_of(
                    document, step_id, number, databases
                )
            room[sensor] -= 1
        kept_events += placed.values()
        placed_all.update(placed)
        cut += len(placed) < len(mine)
        for detector, document in on_step.get(step_id, []):
            rule = rule_of(document)
            event_id = (document.get("labels") or {}).get("event_id")
            linked = placed.get(event_id)
            counts = rule["level"] in COUNTING
            evidence_ids = ecs.evidence_ids(document)
            linked_evidence = [placed_all.get(value) for value in evidence_ids]
            missing_evidence = [
                value
                for value, evidence in zip(evidence_ids, linked_evidence, strict=True)
                if evidence is None
            ]
            if linked and missing_evidence:
                raise ValueError(
                    f"the alert of rule {rule['id']} at {document['@timestamp']} on {step_id} names "
                    f"evidence outside the path events kept in the recording: {', '.join(missing_evidence)}"
                )
            if (counts or packet_document(document)) and not linked:
                # Counting alerts, and every packet-rule match retained through the cut, name their event.
                where = (
                    " is not in the archive (a delivery gap)"
                    if event_id is None
                    else f", {event_id}, is not among the step's events"
                )
                consequence = "counts" if counts else "is a packet-rule match"
                raise ValueError(
                    f"the alert of rule {rule['id']} at {document['@timestamp']} on {step_id} {consequence}, but "
                    "the "
                    f"sensor event it matched{where}, so no recording is written"
                )
            time = linked["time"] if linked else document["@timestamp"]
            # The manager's time can run behind the line's (see score.clock): raised is then left out, and
            # the alert counts from its line's time, as score.raised_at does. A rule that was evaluated
            # after the run was never raised.
            late = detector in live and document["@timestamp"] >= time
            late_cut += detector in live and not late
            kept_alerts.append(
                {
                    "time": time,
                    **({"raised": document["@timestamp"]} if late else {}),
                    "host": host_of(document),
                    "detector": detector,
                    "rule": {**rule, "origin": "pinned"},
                    "counts": counts,
                    "step": step_id,
                    "events": [evidence["id"] for evidence in linked_evidence if evidence] if linked else [],
                }
            )
    kept_events.sort(key=lambda found: found["time"])
    kept_alerts.sort(key=lambda found: found["time"])
    kept_alerts = [{"id": f"alert-{number}", **found} for number, found in enumerate(kept_alerts, start=1)]
    return kept_events, kept_alerts, alerts, cut, late_cut


def build(folder: Path) -> dict:
    """The recording of a range run's folder, after `score` has written its ECS lines and score."""

    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    spec = read(manifest["spec"]["text"])
    verified_tools = tool_pins.verified_records(spec, manifest.get("tools"))
    tool_versions = {str(entry["package"]): str(entry["observed_version"]) for entry in verified_tools}
    path = manifest.get("path") or {}
    scored = ((manifest.get("score") or {}).get("path")) or {}
    if not scored.get("steps"):
        raise ValueError("the run has no score of its path, so there is nothing to record")
    race = scored.get("race") or {}
    if race.get("start") is None:
        # The format's race, and the app's check, count from the first step's start on the steps' clock.
        raise ValueError(
            f"an attack path's recording needs its first step's daemon start: {race.get('says')}"
        )
    declared_steps = selected_path_steps(spec, path)
    # A step on the engine's clock, a program start outside its step, or nothing to check the clocks by:
    # the times are not shown to agree. The run is recorded all the same, and makes no comparison of times.
    timing_verified = race.get("result") is True
    entered, stage_of = stages(spec, path)
    guarded = guards(manifest)
    guard_named = {guard.get("id"): guard for guard in guarded}
    alert_level = scored["alert_level"]
    if alert_level != FORMAT_LEVEL:
        raise ValueError(
            f"the spec's defense.wazuh.alert_level is {alert_level}, but the recording format counts an alert "
            f"from level {FORMAT_LEVEL} (its words high and critical), so no recording is written: set the level "
            f"back to {FORMAT_LEVEL}, or read the score without a recording"
        )
    started, finished = run_times(folder, manifest)
    # The defenses that judged the run, the first of which the top level shows, and their detectors:
    # the manager's live rules, and each rule set whose matches were written beside its alerts.
    judged = [entry for entry in (manifest.get("score") or {}).get("defenses") or [] if entry.get("judged")]
    if not judged:
        raise ValueError("no defense judged the run, so there is nothing to record")
    sensors = {sensor for entry in judged for sensor in entry.get("sensors") or []}
    found = detectors(folder, manifest, judged)
    kept_events, kept_alerts, alerts, cut, late_cut = kept(
        folder, [record["id"] for record in path.get("steps") or []], sensors, found, error_logs(spec)
    )
    declared_by_id = {step["id"]: step for step in declared_steps}
    named_route = isinstance(path.get("route"), str)
    steps = []
    for order, record in enumerate(path.get("steps") or [], start=1):
        step_id = record["id"]
        to = record.get("to") or []
        daemon = ecs.step_clock(record) == "daemon"
        declared = declared_by_id[step_id]
        provenance = step_provenance(declared, record, tool_versions)
        steps.append(
            lab.known(
                id=step_id,
                order=order,
                role="test",
                stage=stage_of.get(step_id),
                title=record.get("name"),
                plain=(
                    declared.get("plain") if named_route else record.get("plain") or declared.get("plain")
                ),
                technique=provenance.get("technique"),
                test=provenance.get("test"),
                tool=provenance.get("tool"),
                host=to[0] if to else record.get("host"),
                **({"from": record.get("host")} if to else {}),
                launcher=record.get("launcher"),
                transport=record.get("transport"),
                started=record.get("started") if daemon else None,
                ended=record.get("ended") if daemon else None,
                command=provenance.get("command"),
                output=output(folder, step_id),
                happened={"answer": record.get("happened"), "basis": record.get("why")},
                stopped_by=stopped_by(record, guard_named),
                turn=record.get("turn"),
            )
        )

    goal = path.get("goal") or {}
    topology = network(manifest, spec, found)
    when = {entry["id"]: entry["when"] for entry in found}
    views = [
        view(
            entry,
            steps,
            path,
            kept_events,
            kept_alerts,
            alerts,
            when,
            alert_level,
            timing_verified=timing_verified,
        )
        for entry in judged
    ]
    # The top level is the recording as its first defense sees it.
    first = views[0]
    steps = [{**step, **first["steps"][step["id"]]} for step in steps]
    tests = [step for step in steps if step["role"] == "test"]
    # A published test that runs twice, as the port scan does against two hosts, is one test of two steps.
    distinct = {step["test"]["guid"] for step in tests if step.get("test")}
    distinct_tools = {step["tool"]["name"] for step in tests if step.get("tool")}
    environment = manifest.get("environment") or "containers on a developer machine"
    atomic = manifest.get("atomic_red_team") or {}
    source_tools = pinned_tools(folder, manifest, [("Atomic Red Team", atomic.get("commit"), "tests")])
    names = {entry["name"] for entry in source_tools}
    source_tools += published_tool_sources(spec, manifest, names)
    transported = [
        record
        for record in path.get("steps") or []
        if isinstance(record.get("transport"), dict) and record["transport"].get("kind") == "ssh"
    ]
    launch_words = "through docker exec as the step's account"
    if transported:
        direct = len(tests) - len(transported)
        launch_words = (
            f"with {lab.count(direct, 'step')} directly through docker exec as the step's account and "
            f"{lab.count(len(transported), 'step')} launched through docker exec only on the recorded "
            "attacker launcher as root, then over the recorded SSH hop as the step's account"
        )
    published = []
    if distinct:
        published.append(lab.count(len(distinct), "published test"))
    if distinct_tools:
        published.append(lab.count(len(distinct_tools), "published tool"))
    published_words = " and ".join(published)
    made = lab.known(
        schema="bluefire.recording/1",
        id=manifest["run_id"],
        # What a person reads first on a card: what this is, in a stranger's words. The range's own
        # name and the count of published tests are in the description below.
        title=f"An attack path of {lab.count(len(tests), 'step')} through a network of "
        f"{lab.count(len(spec['hosts']), 'host')}",
        kind="attack path",
        case=case(manifest, entered, guarded),
        source=lab.known(
            engine="bluefire-lab",
            environment=environment,
            started=started,
            finished=finished,
            run_url=manifest.get("run_url"),
            # A tool whose version the run does not hold is left out, and one is named once.
            tools=source_tools,
            setup=lab.known(
                atomic_commit=atomic.get("commit"),
                images={host: str(image.get("id")) for host, image in (manifest.get("images") or {}).items()}
                or None,
                time_comparison=UNVERIFIED if not timing_verified else None,
            ),
        ),
        network=topology,
        attacker={
            "kind": "scripted",
            "description": " ".join(
                part
                for part in (
                    str(spec.get("sentence") or "").strip(),
                    f"The engine ran the path's {lab.count(len(tests), 'step')} in turn inside the sealed "
                    f"range {manifest.get('range')}, {launch_words}. The steps ran "
                    f"{published_words}."
                    if manifest.get("result") == "sealed"
                    else f"The engine started {lab.count(len(tests), 'step')} of the path's "
                    f"{len(path.get('planned') or tests)} in turn, {launch_words}; "
                    f"then the run ended {manifest.get('result')}: {manifest.get('reason')}.",
                )
                if part
            ),
            "goal": goal.get("plain"),
        },
        # A spec with one unnamed path has no stages. The guards are always said, also when none was on.
        stages=entered or None,
        guards=guarded,
        plan=planned(spec, path, entered) or None,
        steps=steps,
        events=kept_events,
        alerts=kept_alerts,
        ordinary=first["ordinary"],
        score=first["score"],
        # Only a spec that names its defenses gets them in its recording: one that names none is as before.
        defenses=views if (manifest.get("score") or {}).get("defenses named") else None,
        notes=notes(manifest, scored, path, spec, cut, late_cut, timing_verified=timing_verified),
    )
    return lab.visible(made)


def view(
    judged: dict,
    steps: list[dict],
    path: dict,
    events: list[dict],
    alerts: list[dict],
    lines_of: dict[str, list[dict]],
    when: dict[str, str],
    alert_level: int,
    *,
    timing_verified: bool = True,
) -> dict:
    """One defense's part of a recording: for every step its own visibility, outcome, first event and first
    alert, then its ordinary day and its score.

    It is the recording as that defense alone sees it: only the events of its
    sensors, only the alerts of its detectors, and every number counted from
    those. `judged` is the defense as the score judged it, `events` and
    `alerts` what the recording holds, `lines_of` each detector's alert lines,
    and `when` whether each detector ran live or after the run.
    """

    sensors, mine = set(judged["sensors"]), set(judged["detectors"])
    seen = {entry["id"]: entry for entry in judged["steps"]}
    step_records = dict(zip((step["id"] for step in steps), path.get("steps") or [], strict=True))
    hosts = {step_id: record.get("host") for step_id, record in step_records.items()}
    noun = event_noun(judged["sensors"])
    answers = {}
    for step in steps:
        entry = seen[step["id"]]
        held = [event for event in events if event["step"] == step["id"] and event["sensor"] in sensors]
        counting = [
            alert.get("raised", alert["time"])
            for alert in alerts
            if alert["step"] == step["id"] and alert["detector"] in mine and alert["counts"]
        ]
        first = entry.get("first_alert")
        # A defense can run live rules and rules evaluated after the run: its first alert is told as its
        # own rules ran, and its matches below the alert level are counted apart for each kind of rules.
        below: Counter = Counter()
        for rule in entry["rules"]:
            below[when[rule["detector"]]] += rule["matches"]
        said = basis(
            {
                **entry,
                "host": hosts[step["id"]],
                "noun": noun,
                # The span the ties used, which for an outside attacker's action ends where the next began.
                "span": score.window_words(step_records[step["id"]]),
                "alerts": below[score.LIVE],
                "matches after the run": below[score.AFTER],
                "first_alert": {**first, "raised": first["moment"]} if first else None,
            },
            alert_level,
            when[first["detector"]] == score.LIVE if first else True,
        )
        answers[step["id"]] = lab.known(
            visibility=lab.known(
                answer=entry["visibility"],
                basis=said,
                events=None if entry["visibility"] == "not applicable" else entry["events"],
                kept=len(held) if len(held) < entry["events"] else None,
            ),
            outcome=entry["outcome"],
            first_event=min((event["time"] for event in held), default=None),
            first_alert=min(counting, default=None),
        )

    rules: dict[tuple[str, str], dict] = {}
    for detector in judged["detectors"]:
        for document in lines_of[detector]:
            if (document.get("labels") or {}).get("origin") != score.ORDINARY:
                continue
            if sensor_of(document) not in sensors:
                continue
            rule = rule_of(document)
            rules.setdefault((detector, rule["id"]), {**rule, "events": 0})["events"] += 1
    repeated = Counter(rule["id"] for rule in rules.values())
    ordinary_rules = [
        {
            **rule,
            "id": f"{detector}:{rule['id']}" if repeated[rule["id"]] > 1 else rule["id"],
        }
        for (detector, _), rule in rules.items()
    ]
    ordinary = {"events": judged["ordinary"]["events"], "matches": lab.ordinary_matches(ordinary_rules)}

    tests = [step for step in steps if step["role"] == "test"]
    took = [step for step in tests if step["happened"]["answer"] == "took effect"]
    words = Counter(answers[step["id"]]["outcome"] for step in took)
    totals: dict = {"steps": len(tests), "took_effect": len(took)}
    totals.update({word: words[word] for word in ("alerted", "seen", "unseen")})
    totals["stopped"] = sum(1 for step in steps if answers[step["id"]]["outcome"] == "stopped")
    goal = path.get("goal") or {}
    if goal.get("plain"):
        # Whether the goal check passed, apart from the time it took: a recording whose time
        # comparison is unverified holds no goal_seconds, and still says this.
        totals["goal_reached"] = goal.get("passed") is True
    start = steps[0].get("started") if steps else None
    if start and timing_verified:
        alerted = [
            answers[step["id"]]["first_alert"] for step in tests if "first_alert" in answers[step["id"]]
        ]
        if alerted:
            totals["first_alert_seconds"] = max(0.0, score.seconds_between(start, min(alerted)))
        end = next((step.get("ended") for step in steps if step["id"] == goal.get("after")), None)
        if goal.get("passed") and end:
            totals["goal_seconds"] = score.seconds_between(start, end)
    if judged["ordinary"].get("scored") is True:
        totals["false_alerts"] = sum(1 for match in ordinary["matches"] if match["level"] in COUNTING)
    # Live when every rule set of the defense ran in the range while the run went on, after when every one
    # ran over the run's kept records afterwards; a defense with both, or with no rule set, says neither.
    ran = {when[detector] for detector in judged["detectors"]}
    return lab.known(
        id=judged["id"],
        name=judged["name"],
        judged={frozenset({score.LIVE}): "live", frozenset({score.AFTER}): "after"}.get(frozenset(ran)),
        sensors=judged["sensors"],
        detectors=judged["detectors"],
        steps=answers,
        ordinary=ordinary,
        score=totals,
        alert_cost=judged.get("alert_cost"),
    )


def notes(
    manifest: dict,
    scored: dict,
    path: dict,
    spec: dict,
    cut: int,
    behind: int,
    *,
    timing_verified: bool = True,
) -> list[str]:
    said = []
    if manifest.get("result") != "sealed":
        said.append(
            f"The run ended {manifest.get('result')} (exit code {manifest.get('exit_code')}): "
            f"{manifest.get('reason')}. What it recorded is shown, and is not a result about the range."
        )
    hand_off = (spec.get("path") or {}).get("hand_off")
    if hand_off:
        said.append(f"Hand-off: {hand_off}.")
    reference = executor_commit(spec.get("executor"))
    if reference:
        # The engine runs the steps itself; Invoke-AtomicRedTeam is only what its reading is checked against.
        said.append(
            "The engine's own executor ran each step, reading the test as Invoke-AtomicRedTeam "
            f"{reference} does; the atomic-parity job of the range one workflow checks that."
        )
    said += list(path.get("notes") or [])
    said += list(scored.get("notes") or [])
    check = scored.get("clock") or {}
    if timing_verified:
        said.append(
            "The steps' times are the Docker daemon's and the alerts' the manager container's: "
            f"{check.get('program starts checked')} program starts snoopy logged in the steps' sessions, at "
            "their containers' time, all fall inside their step's daemon times."
        )
        said.append(
            "An alert's time is the time of the event it was raised on, and raised is the manager's time of "
            "it: the race counts to raised."
        )
    else:
        said.append(unverified_note(check))
    return said + run_notes(manifest, scored, cut, behind)


def run_notes(manifest: dict, scored: dict, cut: int, behind: int, window: str | None = None) -> list[str]:
    """The notes that hold for a run whoever drove its steps: what was left out of the recording and why,
    the defenses that judged it, the range's planted weaknesses and what did not reach the sensors' readers.
    `window` is a step's time span in words, when it is not the engine's (`score.window_words`)."""

    said = []
    if behind:
        said.append(
            f"By the manager's own time, {lab.count(behind, 'alert')} on the steps would come before the line "
            "it was raised on, a time rsyslog wrote in the line's container: the manager's time runs behind at "
            "times (manifest.json, score.path.clock, says by how much). These alerts have no raised, and count "
            "from their line's time."
        )
    coincident = (scored.get("events") or {}).get("unattributed, coincident with a step")
    if coincident:
        said.append(
            f"{lab.count(coincident, 'archived event')} fell only inside a step's time span, "
            f"{window or score.window_words({})}, on a host it ran on or reached: coincident in time, not "
            "counted as the step's and not in the recording; events.ecs.ndjson holds them with the step and "
            "tied_by window."
        )
    if cut:
        complete = (
            f"{score.EVENTS_FILE} and {NETWORK_EVENTS_FILE} hold them all"
            if (manifest.get("ecs") or {}).get("network")
            else f"{score.EVENTS_FILE} holds them all"
        )
        said.append(
            f"{lab.count(cut, 'step')} had more than {lab.KEPT_EVENTS} events. The recording keeps the first "
            f"{lab.KEPT_EVENTS} of each, shared in equal parts among the sensors that recorded them, and every "
            f"event a rule matched; {complete}."
        )
    said += defense_notes(manifest)
    weaknesses = manifest.get("weaknesses") or []
    if weaknesses:
        said.append(
            "The range has planted weaknesses, listed in the manifest: "
            + "; ".join(str(w.get("what") if isinstance(w, dict) else w) for w in weaknesses)
            + "."
        )
    if (manifest.get("defense") or {}).get("delivery_gap"):
        said.append("Not every line of a watched log reached the manager: see delivery in the manifest.")
    capture = manifest.get("packet_capture") or {}
    if capture.get("collect_error"):
        said.append(f"Packet capture could not be collected completely: {capture['collect_error']}.")
    elif capture.get("delivery_gap"):
        findings = [str(finding) for finding in capture.get("delivery_findings") or []]
        detail = ": " + "; ".join(findings[:5]) if findings else ""
        said.append(f"Packet capture has a delivery gap{detail}; see packet_capture in the manifest.")
    return said


def matched_rule_notes(name: str, matched: list[dict]) -> list[str]:
    """Name every matched rule and its author in notes the recording format can import."""

    opening = f"The rules of {name} that matched in this run, each with its author as the rule gives it: "
    continuation = f"The matched rules of {name}, continued: "
    notes, current = [], opening
    for rule in matched:
        attribution = f"{rule['title']} ({rule['rule']}), by {rule.get('author') or 'no author named'}"
        separator = "" if current in (opening, continuation) else "; "
        candidate = current + separator + attribution + "."
        if len(candidate) <= lab.KEPT_TEXT:
            current += separator + attribution
            continue
        if current not in (opening, continuation):
            notes.append(current + ".")
            current, separator = continuation, ""
        # Public rules fit as one attribution. Still preserve an unusually long author instead of
        # silently cutting its credit: carry the exact text into as many bounded notes as it needs.
        while len(current + attribution + ".") > lab.KEPT_TEXT:
            suffix = " [continued]"
            room = lab.KEPT_TEXT - len(current) - len(suffix)
            notes.append(current + attribution[:room] + suffix)
            attribution = attribution[room:]
            current = continuation
        current += attribution
    if current not in (opening, continuation):
        notes.append(current + ".")
    return notes


def skipped_group_notes(name: str, skipped: list[dict]) -> list[str]:
    """Keep every unevaluated Sigma group as a complete fact in bounded recording notes."""

    opening = f"Not evaluated, of {name}: "
    continuation = f"Not evaluated, of {name}, continued: "
    notes, current = [], opening
    for group in skipped:
        fact = f"{lab.count(group['rules'], 'rule')} of {group['folder']} ({group['not evaluated']})"
        separator = "" if current in (opening, continuation) else "; "
        if len(current + separator + fact + ".") > lab.KEPT_TEXT:
            if current not in (opening, continuation):
                notes.append(current + ".")
                current, separator = continuation, ""
            if len(current + fact + ".") > lab.KEPT_TEXT:
                raise ValueError(
                    f"the unevaluated group {group['folder']} of {name} is too long for one recording note"
                )
        current += separator + fact
    if current not in (opening, continuation):
        notes.append(current + ".")
    return notes


def packet_rule_notes(name: str, matched: list[dict]) -> list[str]:
    """Name every matched packet rule in notes the recording format can import: a whole published set
    can match more rules than one note holds."""

    opening = f"The packet rules of {name} that matched in this run: "
    continuation = f"The matched packet rules of {name}, continued: "
    notes, current = [], opening
    for rule in matched:
        fact = lab.cut(f"{rule['title']} ({rule['rule']})", lab.KEPT_FIELD)
        separator = "" if current in (opening, continuation) else "; "
        if len(current + separator + fact + ".") > lab.KEPT_TEXT:
            notes.append(current + ".")
            current, separator = continuation, ""
        current += separator + fact
    if current not in (opening, continuation):
        notes.append(current + ".")
    return notes


def defense_notes(manifest: dict) -> list[str]:
    """What a reader must know of the named defenses: which judged the run, and for each rule set that was
    evaluated after the run what its rules were given and what they were not."""

    result = manifest.get("score") or {}
    judged, sets = result.get("defenses") or [], result.get("rule sets") or {}
    said = []
    if not result.get("defenses named"):
        return said
    held = [entry for entry in judged if entry["judged"]]
    said.append(
        f"{lab.count(len(held), 'defense')} judged this one run, each counting only the events of its own "
        "sensors and the alerts of its own detectors: "
        + "; ".join(f"{entry['name']} ({entry['id']})" for entry in held)
        + f". The top level of the recording is the first, {held[0]['id']}. Every event that a rule of any "
        "of them matched is kept, so a step's kept, in each defense's view, also counts the events beyond the "
        "step's cut that the rules of another defense matched."
    )
    said += [
        f"The defense {entry['id']} of the spec is not in this recording: it was not judged, since "
        f"{entry['not judged']}."
        for entry in judged
        if not entry["judged"]
    ]
    source = manifest.get("judged_by")
    if source:
        said.append(
            f"The defenses are those of the spec {source['file']} (SHA-256 {source['sha256']}), given when the "
            "run was scored again, and not those of the spec the run ran."
        )
    used = {name for entry in held for name in entry["detectors"]}
    for name, entry in sets.items():
        if not entry.get("evaluated") or name not in used:
            continue
        if entry.get("kind") == "suricata":
            engine = lab.named(entry["engine"]["name"], entry["engine"].get("version"))
            said.append(
                f"The detector {name} is the {rule_set_description(entry)}, evaluated after the run "
                f"by {engine} over the retained packet captures. Its alerts have the time of their packet event "
                f"and no raised time, and count from that time. Of its {entry['rules']} rules the engine loaded "
                f"{entry['loaded']}; a rule it did not load was not evaluated."
            )
            said += packet_rule_notes(name, entry.get("rules that matched") or [])
            network_result = (manifest.get("ecs") or {}).get("network") or {}
            home_net = network_result.get("HOME_NET") or network_result.get("home_net")
            captures = network_result.get("captures")
            if home_net or captures:
                said.append(
                    f"Suricata used HOME_NET {home_net or 'as recorded in the manifest'} and "
                    f"{lab.count(captures, 'capture') if isinstance(captures, int) else 'the retained captures'}."
                )
            continue
        engine = lab.named(entry["engine"]["name"], entry["engine"].get("version"))
        said.append(
            f"The detector {name} is the {rule_set_description(entry)}, evaluated after the run by "
            f"{engine} over the events the sensors recorded. Its alerts have the time of their event and no "
            f"raised time, and count from that time. Of its {entry['rules']} rules the engine loaded "
            f"{entry['loaded']}; a rule it did not load was not evaluated."
        )
        matched = entry.get("rules that matched") or []
        if matched:
            # The rule set's licence asks that what is said of a match keeps the rule's author.
            said += matched_rule_notes(name, matched)
        groups = [group for group in entry["groups"] if not group.get("not evaluated")]
        given = "; ".join(
            f"{group['log source']}: {', '.join(group['fields given']) or 'the line itself'}, of "
            f"{group['given']} {group['events']}"
            for group in groups
        )
        missing = []
        for group in groups:
            fields = group.get("fields the rules name that are not given") or {}
            if fields:
                missing.append(
                    f"{group['log source']}: "
                    + ", ".join(
                        f"{field} ({lab.count(rules, 'rule names', 'rules name')} it)"
                        for field, rules in fields.items()
                    )
                )
        said.append(
            f"The rules of {name} were given, by Sigma log source: {given}. "
            + (
                "Fields not given for any event of a log source, although that source's rules name them: "
                + "; ".join(missing)
                + ". A rule cannot match on a field it was not given."
                if missing
                else "Every field they name was given."
            )
        )
        starts = next((group for group in groups if group["log source"] == sigma.PROCESS.name), None)
        if starts and "User" in starts["fields given"]:
            said.append(
                "A program start's User is the login name snoopy recorded, which is not always the account "
                "the program ran as."
            )
        if starts and "Image" not in starts["fields given"]:
            said.append(
                "The run's snoopy lines do not hold the path of the program they log, as in a run made before "
                f"the hosts' sensor recorded it: its program starts have no Image, and the rules of {name} that "
                "need one could match nothing."
            )
        skipped = [group for group in entry["groups"] if group.get("not evaluated")]
        if skipped:
            said += skipped_group_notes(name, skipped)
        said.append(
            "The file integrity sensor does not know which program wrote a file, and the lab's snoopy line "
            "names no parent program: a rule that needs either cannot match here."
        )
    return said


def write(folder: Path) -> dict:
    """Write recording.json into a run folder; returns how many steps, events and alerts it holds."""

    made = build(folder)
    (folder / FILE).write_text(json.dumps(made, indent=1) + "\n", encoding="utf-8")
    comparison = ((made.get("source") or {}).get("setup") or {}).get("time_comparison")
    return {
        "steps": len(made["steps"]),
        "events": len(made["events"]),
        "alerts": len(made["alerts"]),
        **({"time_comparison": comparison} if comparison is not None else {}),
    }
