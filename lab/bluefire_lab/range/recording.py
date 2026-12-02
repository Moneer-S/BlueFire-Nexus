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
A run whose race the score's clock check does not back as a result normally has
no recording. The one exception is an exact terminal web-firewall stop: its
daemon-bracketed, cursor-bounded positive response can record the stopped path,
while the recording says that cross-clock timing was not verified and makes no
alert/goal timing comparison. Neither path relaxes a check the app would refuse:
a counting alert whose archived line is not in the archive, or a spec whose
alert level is not the level the format's words count from.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import shlex
import stat
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from .. import recording as lab
from . import block_proof, ecs, modsecurity, score, sigma, sqlmap_step, tool_pins
from . import path as range_path
from .spec import PACKET_CAPTURE, WAZUH_AGENT, WEB_FIREWALL_RESPONSE, executor_commit, read

FILE = "recording.json"
NETWORK_EVENTS_FILE = score.NETWORK_EVENTS_FILE
# Wazuh's levels in the words of the format: informational, low, medium, high and critical.
WORDS = ((0, 3, "informational"), (4, 6, "low"), (7, 11, "medium"), (12, 14, "high"), (15, 15, "critical"))
COUNTING = ("high", "critical")
# The level the format's counting words start at: a score at another level cannot be written in them.
FORMAT_LEVEL = min(low for low, _, word in WORDS if word in COUNTING)
RULES_LOADED = re.compile(r"Total rules enabled: '([0-9]+)'")
KINDS = {"creation": "file created", "change": "file changed", "deletion": "file deleted"}
DATABASE_LINE = "database error log line"
# Only these response components may positively prove that an executed step was blocked.
BLOCK_RESPONSE_IDS = frozenset({"ssh-account", "web-firewall", "fail2ban-sshd"})
MAX_WAF_ERROR_LOG = 8 * 1024 * 1024
TERMINAL_WAF_TIMING_NOTE = (
    "This terminal web-firewall stop is recorded from its exact daemon-bracketed response proof. "
    "Cross-clock race timing was not established, so the recording makes no before/after timing "
    "comparison and omits alert and goal seconds."
)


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
    log = folder / "raw" / "hosts" / manager / "var" / "ossec" / "logs" / "ossec.log"
    found = RULES_LOADED.findall(log.read_text(encoding="utf-8", errors="replace")) if log.is_file() else []
    if not found:
        raise ValueError("the manager's ossec.log does not say how many rules it loaded")
    return int(found[-1])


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
                    + " stock rules with the lab's decoder for snoopy, on "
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


def packet_document(document: dict) -> bool:
    sensor = (document.get("labels") or {}).get("sensor")
    return isinstance(sensor, str) and sensor.startswith(f"{PACKET_CAPTURE}-")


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
    said = lab.count(entry["events"], "archived event") + " tied to the step" + (f" ({ties})" if ties else "")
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
            f"; {entry['coincident events']} more fell only inside the step's time span, from its start to "
            f"{score.GRACE} s after its end, on a host it ran on or reached, not counted"
        )
    return said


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
        # `at`, the host that refused the step, is in a block since the path executor records it.
        if not isinstance(proof, dict) or set(proof) - {"at"} != {"response", "result", "basis", "evidence"}:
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


def _regular_bytes(path: Path, maximum: int) -> bytes:
    """Read one bounded, single-link regular file without following a final symlink."""

    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > maximum:
        raise ValueError(f"{path} is not a bounded single-link regular file")
    data = path.read_bytes()
    after = path.lstat()
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if len(data) != before.st_size or before_identity != after_identity:
        raise ValueError(f"{path} changed while it was read")
    return data


def _one_header(headers: object, name: str) -> str | None:
    if not isinstance(headers, dict):
        return None
    found = [value for key, value in headers.items() if isinstance(key, str) and key.lower() == name.lower()]
    return found[0] if len(found) == 1 and isinstance(found[0], str) else None


def _waf_cursor_brackets(
    folder: Path,
    manifest: dict,
    target: str,
    window: dict,
    started_ns: int,
    ended_ns: int,
) -> bool:
    """Whether exact audit-cursor execs on the target's daemon strictly bracket the step."""

    container = (manifest.get("containers") or {}).get(target)
    container_id = container.get("id") if isinstance(container, dict) else None
    if not isinstance(container_id, str) or not container_id:
        return False
    events = lines(folder / "docker-events.ndjson")
    command = f"bash -c {modsecurity.cursor_probe()}"

    def checked(receipt: object) -> tuple[int, int, str] | None:
        if (
            not isinstance(receipt, dict)
            or set(receipt) != {"exec_id", "container", "command", "start", "die", "exit_code"}
            or not isinstance(receipt.get("exec_id"), str)
            or re.fullmatch(r"[0-9a-f]{64}", receipt["exec_id"]) is None
            or receipt.get("container") != container_id
            or receipt.get("command") != command
            or receipt.get("exit_code") != "0"
            or not isinstance(receipt.get("start"), int)
            or isinstance(receipt.get("start"), bool)
            or not isinstance(receipt.get("die"), int)
            or isinstance(receipt.get("die"), bool)
            or receipt["start"] >= receipt["die"]
        ):
            return None
        action = f"exec_start: {command}"
        starts, deaths = [], []
        for event in events:
            actor = event.get("Actor") or {}
            attributes = actor.get("Attributes") or {}
            if (
                event.get("Type") == "container"
                and actor.get("ID") == container_id
                and attributes.get("execID") == receipt["exec_id"]
            ):
                if (
                    event.get("Action") == action
                    and event.get("status") == action
                    and event.get("timeNano") == receipt["start"]
                ):
                    starts.append(event)
                if (
                    event.get("Action") == "exec_die"
                    and event.get("status") == "exec_die"
                    and attributes.get("exitCode") == receipt["exit_code"]
                    and event.get("timeNano") == receipt["die"]
                ):
                    deaths.append(event)
        if len(starts) != 1 or len(deaths) != 1:
            return None
        return receipt["start"], receipt["die"], receipt["exec_id"]

    opening = checked(window.get("start_receipt"))
    closing = checked(window.get("end_receipt"))
    if opening is None or closing is None or opening[2] == closing[2]:
        return False
    return opening[0] < opening[1] < started_ns < ended_ns < closing[0] < closing[1]


def _waf_raw_response(
    folder: Path,
    target: str,
    source_ip: str,
    transaction: dict,
    transaction_id: str,
) -> bool:
    """Bind the selected audit transaction to the web server's one raw 403 line."""

    response = transaction.get("response")
    stamp = transaction.get("time_stamp")
    headers = response.get("headers") if isinstance(response, dict) else None
    date = _one_header(headers, "Date")
    request_id = _one_header(headers, "X-Request-ID")
    if not isinstance(stamp, str) or not isinstance(date, str) or request_id != transaction_id:
        return False
    audit_moment = datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y")
    response_moment = datetime.strptime(date, "%a, %d %b %Y %H:%M:%S GMT")
    if audit_moment != response_moment:
        return False

    error_data = _regular_bytes(folder / f"raw/hosts/{target}/var/log/nginx/error.log", MAX_WAF_ERROR_LOG)
    if not error_data.endswith(b"\n") or b"\r" in error_data:
        return False
    marker = f'[unique_id "{transaction_id}"]'
    matched = [line for line in error_data.decode("utf-8").splitlines() if marker in line]
    if len(matched) != 1:
        return False
    raw_line = matched[0]
    prefix = re.fullmatch(
        r"([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) "
        r"\[error\] [0-9]+#[0-9]+: \*[0-9]+ \[client "
        + re.escape(source_ip)
        + r"\] ModSecurity: Access denied with code 403 \(phase 2\)\. .+",
        raw_line,
    )
    required = (
        '[id "949110"]',
        f'[uri "{modsecurity.PROBE_PATH}"]',
        marker,
        f"client: {source_ip}",
        f'request: "{modsecurity.PROBE_METHOD} {modsecurity.PROBE_URI} HTTP/1.1"',
        f'host: "{target}"',
    )
    if prefix is None or any(part not in raw_line for part in required):
        return False
    log_moment = datetime.strptime(prefix.group(1), "%Y/%m/%d %H:%M:%S")
    # These whole-second values bind identity only; neither is used as a cross-clock anchor.
    return log_moment == audit_moment


def _selected_goal_after(spec: dict, path: dict) -> str | None:
    declared = spec.get("path")
    routes = declared.get("routes") if isinstance(declared, dict) else None
    route = path.get("route")
    if not isinstance(routes, list) or not isinstance(route, str):
        return None
    matched = [entry for entry in routes if isinstance(entry, dict) and entry.get("name") == route]
    if len(matched) != 1:
        return None
    goal = matched[0].get("goal")
    after = goal.get("after") if isinstance(goal, dict) else None
    return after if isinstance(after, str) and after else None


def terminal_waf_recording(
    folder: Path,
    manifest: dict,
    path: dict,
    scored: dict,
    declared_steps: list[dict],
    declared_goal_after: str | None,
) -> bool:
    """Prove the one false-race path that can still be recorded: a terminal WAF stop.

    This is physical response proof, not clock agreement. It deliberately keeps
    ``score.path.clock.agree`` and ``score.path.race.result`` false.
    """

    try:
        records = path.get("steps")
        if (
            manifest.get("result") != "sealed"
            or type(manifest.get("exit_code")) is not int
            or manifest["exit_code"] != 0
            or manifest.get("teardown_complete") is not True
            or path.get("route") != "shop"
            or not isinstance(records, list)
            or len(records) != 1
            or not declared_steps
            or declared_steps[0].get("id") != "t01"
            or WEB_FIREWALL_RESPONSE not in blocked_response_candidates(declared_steps[0])
            or path.get("turns", []) != []
        ):
            return False
        record = records[0]
        block = record.get("block")
        evidence = block.get("evidence") if isinstance(block, dict) else None
        started_ns, ended_ns = record.get("started_ns"), record.get("ended_ns")
        if (
            record.get("id") != "t01"
            or record.get("host") != "attacker"
            or record.get("to") != ["web"]
            or record.get("tool") != "sqlmap"
            or record.get("happened") != "blocked"
            or (record.get("check") or {}).get("result") != "fail"
            or record.get("turn") is not None
            or not isinstance(record.get("why"), str)
            or not record["why"].strip()
            or ecs.step_clock(record) != "daemon"
            or not isinstance(started_ns, int)
            or isinstance(started_ns, bool)
            or not isinstance(ended_ns, int)
            or isinstance(ended_ns, bool)
            or started_ns >= ended_ns
            or record.get("started") != range_path.iso(started_ns)
            or record.get("ended") != range_path.iso(ended_ns)
            or not isinstance(block, dict)
            or block.get("response") != WEB_FIREWALL_RESPONSE
            or block.get("result") != "pass"
            or block.get("basis") != record.get("why")
            or not isinstance(evidence, list)
            or len(evidence) != 1
            or not isinstance(evidence[0], dict)
        ):
            return False

        goal = path.get("goal")
        if (
            not isinstance(goal, dict)
            or "passed" not in goal
            or goal["passed"] is not None
            or not isinstance(declared_goal_after, str)
            or goal.get("after") != declared_goal_after
            or not isinstance(goal.get("why"), str)
            or not goal["why"].strip()
        ):
            return False
        score_steps = scored.get("steps")
        entry = score_steps[0] if isinstance(score_steps, list) and len(score_steps) == 1 else None
        expected_outcomes = {
            "stopped": 1,
            "alerted": 0,
            "seen": 0,
            "unseen": 0,
            "no effect": 0,
            "inconclusive": 0,
        }
        if (
            not isinstance(entry, dict)
            or entry.get("id") != "t01"
            or entry.get("happened") != "blocked"
            or entry.get("outcome") != "stopped"
            or entry.get("time_source") != "daemon"
            or entry.get("started") != record["started"]
            or entry.get("ended") != record["ended"]
            or entry.get("first_alert") is not None
            or scored.get("outcomes") != expected_outcomes
            or any(type(value) is not int for value in scored["outcomes"].values())
        ):
            return False
        race = scored.get("race")
        clock = scored.get("clock")

        def zero_integer(value: object) -> bool:
            return type(value) is int and value == 0

        def zero_number(value: object) -> bool:
            return isinstance(value, (int, float)) and not isinstance(value, bool) and value == 0

        if (
            not isinstance(race, dict)
            or race.get("start") != record["started"]
            or race.get("started by") != "t01"
            or race.get("result") is not False
            or any(key in race for key in ("first alert", "first_alert_seconds", "reached", "goal_seconds"))
            or not isinstance(race.get("not reached"), str)
            or not race["not reached"].strip()
            or not isinstance(race.get("says"), str)
            or not race["says"].strip()
            or not isinstance(clock, dict)
            or clock.get("agree") is not False
            or not zero_integer(clock.get("program starts checked"))
            or not zero_integer(clock.get("outside their step"))
            or not zero_integer(clock.get("response auth lines checked"))
            or not zero_integer(clock.get("response auth lines outside their step"))
            or not zero_integer(clock.get("response auth lines without exact raw and archive match"))
            or not zero_number(clock.get("most seconds before a step's start"))
            or not zero_number(clock.get("most seconds after a step's end"))
            or clock.get("steps on the engine's clock") != []
        ):
            return False

        firewall = manifest.get("web_firewall")
        window = firewall.get("path_window") if isinstance(firewall, dict) else None
        audit = firewall.get("audit") if isinstance(firewall, dict) else None
        proof = evidence[0]
        target = record["to"][0]
        expected_request = {
            "source_host": record["host"],
            "source_ip": proof.get("source_ip"),
            "method": modsecurity.PROBE_METHOD,
            "uri": modsecurity.PROBE_URI,
            "user_agent": modsecurity.PROBE_USER_AGENT,
        }
        if (
            not isinstance(firewall, dict)
            or firewall.get("verified") is not True
            or "error" not in firewall
            or firewall["error"] is not None
            or firewall.get("host") != target
            or firewall.get("mode") != modsecurity.BLOCKING
            or not isinstance(window, dict)
            or window.get("step") != record["id"]
            or "error" not in window
            or window["error"] is not None
            or window.get("request") != expected_request
            or window.get("evidence") != proof
            or proof.get("status") != 403
            or proof.get("interrupted") is not True
            or proof.get("engine") != modsecurity.OBSERVED_ENGINE[modsecurity.BLOCKING]
            or proof.get("rule_ids") != ["913100", "949110"]
            or not isinstance(audit, dict)
        ):
            return False
        start, end = window.get("start"), window.get("end")
        relative = f"raw/hosts/{target}{modsecurity.AUDIT_LOG}"
        if (
            not isinstance(start, int)
            or isinstance(start, bool)
            or not isinstance(end, int)
            or isinstance(end, bool)
            or start < 0
            or end < start
            or window.get("bytes") != end - start
            or audit.get("file") != modsecurity.AUDIT_LOG
            or audit.get("raw_file") != relative
            or audit.get("copy") != {"copied": True}
        ):
            return False
        audit_data = _regular_bytes(folder / relative, modsecurity.MAX_AUDIT_FILE)
        if (
            audit.get("bytes") != len(audit_data)
            or audit.get("sha256") != hashlib.sha256(audit_data).hexdigest()
        ):
            return False
        audit_text = modsecurity.audit_window(audit_data, start, end)
        rebuilt = modsecurity.evidence(
            audit_text,
            start=start,
            end=end,
            mode=modsecurity.BLOCKING,
            source_ip=expected_request["source_ip"],
            uri=modsecurity.PROBE_URI,
            method=modsecurity.PROBE_METHOD,
            user_agent=modsecurity.PROBE_USER_AGENT,
        )
        if rebuilt != proof:
            return False
        transaction_id = proof.get("transaction_id")
        if not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{32}", transaction_id) is None:
            return False
        transactions = [
            transaction
            for transaction in modsecurity.parse_window(audit_text)
            if transaction.get("unique_id") == transaction_id
        ]
        if len(transactions) != 1:
            return False
        return _waf_raw_response(
            folder,
            target,
            expected_request["source_ip"],
            transactions[0],
            transaction_id,
        ) and _waf_cursor_brackets(folder, manifest, target, window, started_ns, ended_ns)
    except (
        KeyError,
        OSError,
        TypeError,
        UnicodeDecodeError,
        ValueError,
        json.JSONDecodeError,
        modsecurity.EvidenceError,
    ):
        return False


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
    timing_verified = race.get("result") is True
    if not timing_verified and not terminal_waf_recording(
        folder, manifest, path, scored, declared_steps, _selected_goal_after(spec, path)
    ):
        # A step on the engine's clock, or a program start outside its step: the times are not shown to agree.
        raise ValueError(f"the run's race is not a result, so no recording is written: {race.get('says')}")
    alert_level = scored["alert_level"]
    if alert_level != FORMAT_LEVEL:
        raise ValueError(
            f"the spec's defense.wazuh.alert_level is {alert_level}, but the recording format counts an alert "
            f"from level {FORMAT_LEVEL} (its words high and critical), so no recording is written: set the level "
            f"back to {FORMAT_LEVEL}, or read the score without a recording"
        )
    defense = manifest.get("defense") or {}
    started, finished = run_times(folder, manifest)
    # The defenses that judged the run, the first of which the top level shows, and their detectors:
    # the manager's live rules, and each rule set whose matches were written beside its alerts.
    judged = [entry for entry in (manifest.get("score") or {}).get("defenses") or [] if entry.get("judged")]
    if not judged:
        raise ValueError("no defense judged the run, so there is nothing to record")
    sensors = {sensor for entry in judged for sensor in entry.get("sensors") or []}
    found = detectors(folder, manifest, judged)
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
    declared_by_id = {step["id"]: step for step in declared_steps}
    named_route = isinstance(path.get("route"), str)
    databases = error_logs(spec)
    steps, kept_events, kept_alerts, cut, late_cut = [], [], [], 0, 0
    placed_all: dict[str, dict] = {}
    for order, record in enumerate(path.get("steps") or [], start=1):
        step_id = record["id"]
        mine = sorted(
            of_step.get(step_id, []),
            key=lambda d: (d["@timestamp"], sensor_of(d), (d.get("event") or {}).get("id")),
        )
        # The cut of a step with very many events is made for each sensor, so that no defense's sensors
        # are cut out by another's: the first of each sensor's events up to its share, and every event
        # a rule matched.
        room = shares(Counter(sensor_of(d) for d in mine), lab.KEPT_EVENTS)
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
        to = record.get("to") or []
        daemon = ecs.step_clock(record) == "daemon"
        declared = declared_by_id[step_id]
        provenance = step_provenance(declared, record, tool_versions)
        steps.append(
            lab.known(
                id=step_id,
                order=order,
                role="test",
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
                turn=record.get("turn"),
            )
        )
    kept_events.sort(key=lambda found: found["time"])
    kept_alerts.sort(key=lambda found: found["time"])
    kept_alerts = [{"id": f"alert-{number}", **found} for number, found in enumerate(kept_alerts, start=1)]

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
    # Source names what made the run, so it stays byte-for-byte stable when the same telemetry is
    # judged again by another defense. Post-run rules and their engine belong to detector metadata
    # and notes; the live Wazuh components stay here even when a selected defense does not use them.
    tools = [
        ("Atomic Red Team", atomic.get("commit"), "tests"),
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
    source_tools = [
        {"name": name, "version": version, "role": role}
        for name, version, role in dict.fromkeys(tools)
        if version
    ]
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
                time_comparison="unverified" if not timing_verified else None,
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
    hosts = {
        step["id"]: record.get("host") for step, record in zip(steps, path.get("steps") or [], strict=True)
    }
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
    return {
        "id": judged["id"],
        "name": judged["name"],
        "sensors": judged["sensors"],
        "detectors": judged["detectors"],
        "steps": answers,
        "ordinary": ordinary,
        "score": totals,
    }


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
        said.append(TERMINAL_WAF_TIMING_NOTE)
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
            f"{lab.count(coincident, 'archived event')} fell only inside a step's time span, from its start to "
            f"{score.GRACE} s after its end, on a host it ran on or reached: coincident in time, not counted as "
            "the step's and not in the recording; events.ecs.ndjson holds them with the step and tied_by window."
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
