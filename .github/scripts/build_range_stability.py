"""Build a deterministic three-run stability report from staged hosted evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA = "bluefire.range-stability/1"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
CASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
CASE_JOB = re.compile(
    r"range one's (?P<case>[A-Za-z0-9][A-Za-z0-9_-]{0,63}) path, sealed and watched\Z"
)
CASE_ARTIFACT = re.compile(r"range-one-(?P<case>[A-Za-z0-9][A-Za-z0-9_-]{0,63})-run\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SAFE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+\Z")
OUTCOME = re.compile(r"[a-z][a-z -]{0,63}\Z")
MAX_NUMBER = 2**53
SUMMARY = re.compile(r"(?:[a-z0-9][a-z0-9-]*-cost|ordinary-[a-z0-9][a-z0-9-]*)\.json\Z")


class StabilityError(ValueError):
    """The staged receipts do not prove a comparable stability observation."""


@dataclass(frozen=True)
class StagedRun:
    identity: tuple[Any, ...]
    matrix: tuple[str, ...]
    created_at: str
    run_id: int
    report: dict


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    made = {}
    for key, value in pairs:
        if key in made:
            raise StabilityError(f"duplicate JSON key {key!r}")
        made[key] = value
    return made


def _nonfinite(value: str) -> None:
    raise StabilityError(f"non-finite JSON number {value}")


def _finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise StabilityError("non-finite JSON number")
    if isinstance(value, dict):
        for item in value.values():
            _finite(item)
    elif isinstance(value, list):
        for item in value:
            _finite(item)


def _directory(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_dir():
        raise StabilityError(f"{label} is not a regular directory")


def _file(path: Path) -> tuple[bytes, dict]:
    if path.is_symlink() or not path.is_file():
        raise StabilityError(f"{path.name} is not a regular file")
    try:
        body = path.read_bytes()
    except OSError as error:
        raise StabilityError(f"{path.name} could not be read") from error
    return body, {
        "file": path.name,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }


def _json(path: Path) -> tuple[Any, dict]:
    body, receipt = _file(path)
    try:
        value = json.loads(
            body.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_nonfinite
        )
        _finite(value)
    except (UnicodeDecodeError, json.JSONDecodeError, StabilityError) as error:
        raise StabilityError(f"{path.name} is not strict JSON: {error}") from error
    return value, receipt


def _object(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        raise StabilityError(f"{label} is not a JSON object")
    return value


def _list(value: Any, label: str, *, nonempty: bool = False) -> list:
    if not isinstance(value, list) or (nonempty and not value):
        word = "nonempty list" if nonempty else "list"
        raise StabilityError(f"{label} is not a {word}")
    return value


def _text(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 500
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise StabilityError(f"{label} is not a nonempty string")
    return value


def _token(value: Any, label: str, pattern: re.Pattern[str] = SAFE_TOKEN) -> str:
    text = _text(value, label)
    if pattern.fullmatch(text) is None:
        raise StabilityError(f"{label} is not a safe identifier")
    return text


def _timestamp(value: Any, label: str, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    text = _text(value, label)
    if TIMESTAMP.fullmatch(text) is None:
        raise StabilityError(f"{label} is not a bounded UTC timestamp")
    return text


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum or value > MAX_NUMBER:
        raise StabilityError(f"{label} is not an integer of at least {minimum}")
    return value


def _number(value: Any, label: str) -> int | float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
        or value > MAX_NUMBER
    ):
        raise StabilityError(f"{label} is not a bounded nonnegative number")
    return value


def _optional_number(value: Any, label: str) -> int | float | None:
    return None if value is None else _number(value, label)


def _strings(value: Any, label: str, *, nonempty: bool = False) -> list[str]:
    found = _list(value, label, nonempty=nonempty)
    if any(not isinstance(item, str) or not item for item in found):
        raise StabilityError(f"{label} does not contain only nonempty strings")
    if len(found) != len(set(found)):
        raise StabilityError(f"{label} contains a duplicate")
    return found


def _tokens(value: Any, label: str, *, nonempty: bool = False) -> list[str]:
    return [_token(item, f"{label} item") for item in _strings(value, label, nonempty=nonempty)]


def _ids(value: Any, label: str, *, nonempty: bool = False) -> list[str]:
    return [
        _token(item, f"{label} item", CASE) for item in _strings(value, label, nonempty=nonempty)
    ]


def _same(first: Any, second: Any) -> bool:
    if isinstance(first, bool) or isinstance(second, bool):
        return type(first) is type(second) and first == second
    return first == second


def _job_receipt(job: Any, run_id: int, head: str) -> dict:
    raw = _object(job, "jobs.json job")
    identifier = _integer(raw.get("id"), "job.id", minimum=1)
    job_run = _integer(raw.get("run_id"), f"job {identifier}.run_id", minimum=1)
    job_head = _text(raw.get("head_sha"), f"job {identifier}.head_sha")
    if COMMIT.fullmatch(job_head) is None or job_run != run_id or job_head != head:
        raise StabilityError(f"job {identifier} is not bound to its run and exact head")
    name = _text(raw.get("name"), f"job {identifier}.name")
    status = _text(raw.get("status"), f"job {identifier}.status")
    conclusion = raw.get("conclusion")
    if status != "completed" or not isinstance(conclusion, str) or not conclusion:
        raise StabilityError(f"job {identifier} is not completed with a conclusion")
    started_at = _timestamp(raw.get("started_at"), f"job {identifier}.started_at", optional=True)
    return {
        "id": identifier,
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "started": started_at is not None,
        "started_at": started_at,
        "completed_at": _timestamp(
            raw.get("completed_at"), f"job {identifier}.completed_at", optional=True
        ),
    }


def _artifact_receipt(artifact: Any, run_id: int, head: str) -> dict:
    raw = _object(artifact, "artifacts.json artifact")
    identifier = _integer(raw.get("id"), "artifact.id", minimum=1)
    name = _text(raw.get("name"), f"artifact {identifier}.name")
    workflow_run = _object(raw.get("workflow_run"), f"artifact {identifier}.workflow_run")
    artifact_run = _integer(
        workflow_run.get("id"), f"artifact {identifier}.workflow_run.id", minimum=1
    )
    artifact_head = _text(
        workflow_run.get("head_sha"), f"artifact {identifier}.workflow_run.head_sha"
    )
    if COMMIT.fullmatch(artifact_head) is None or artifact_run != run_id or artifact_head != head:
        raise StabilityError(f"artifact {identifier} is not bound to its run and exact head")
    digest = raw.get("digest")
    if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None:
        raise StabilityError(f"artifact {identifier} has no API SHA-256 digest")
    if raw.get("expired") is not False:
        raise StabilityError(f"artifact {identifier} is expired or has no exact expiry status")
    return {
        "id": identifier,
        "name": name,
        "digest": digest,
        "bytes": _integer(raw.get("size_in_bytes"), f"artifact {identifier}.size", minimum=1),
        "expired": False,
        "created_at": _timestamp(raw.get("created_at"), f"artifact {identifier}.created_at"),
        "expires_at": _timestamp(raw.get("expires_at"), f"artifact {identifier}.expires_at"),
    }


def _packet_gap(value: Any, label: str) -> dict:
    raw = _object(value, label)
    host = _token(raw.get("host"), f"{label}.host")
    interface = _token(raw.get("interface"), f"{label}.interface")
    captured = _integer(raw.get("captured"), f"{label}.captured")
    received = _integer(raw.get("received by filter"), f"{label}.received by filter")
    dropped = _integer(raw.get("dropped by kernel"), f"{label}.dropped by kernel")
    unaccounted = received - captured - dropped
    if unaccounted < 0 or raw.get("unaccounted") != unaccounted:
        raise StabilityError(f"{label} has inconsistent packet counters")
    return {
        "host": host,
        "interface": interface,
        "captured": captured,
        "received_by_filter": received,
        "dropped_by_kernel": dropped,
        "unaccounted": unaccounted,
    }


def _packet_capture(manifest: dict) -> dict:
    capture = manifest.get("packet_capture")
    if capture is None:
        raise StabilityError("manifest.packet_capture is missing")
    capture = _object(capture, "manifest.packet_capture")
    analysed = capture.get("analysed")
    if analysed is not True:
        raise StabilityError("manifest.packet_capture was not analysed")
    gap = capture.get("delivery_gap")
    if type(gap) is not bool:
        raise StabilityError("manifest.packet_capture.delivery_gap is not boolean")
    interfaces = []
    hosts = _object(capture.get("hosts"), "manifest.packet_capture.hosts")
    for host in sorted(hosts):
        _token(host, "packet capture host")
        files = _object(
            _object(hosts[host], f"packet host {host}").get("files"),
            f"packet host {host}.files",
        )
        for filename in sorted(files):
            if not isinstance(filename, str) or not filename.endswith(".pcap"):
                raise StabilityError(f"packet host {host} has a non-PCAP interface record")
            interface = _token(filename.removesuffix(".pcap"), "packet capture interface")
            record = _object(files[filename], f"packet capture {host}/{filename}")
            counters = _object(record.get("tcpdump"), f"packet capture {host}/{filename}.tcpdump")
            captured = _integer(
                counters.get("captured"), f"packet capture {host}/{filename}.captured"
            )
            received = _integer(
                counters.get("received by filter"),
                f"packet capture {host}/{filename}.received",
            )
            dropped = _integer(
                counters.get("dropped by kernel"),
                f"packet capture {host}/{filename}.dropped",
            )
            unaccounted = received - captured - dropped
            if unaccounted < 0:
                raise StabilityError(f"packet capture {host}/{filename} has impossible counters")
            values = {
                "captured": captured,
                "received_by_filter": received,
                "dropped_by_kernel": dropped,
                "unaccounted": unaccounted,
            }
            interfaces.append({"host": host, "interface": interface, **values})
    findings = [
        dict(item)
        for item in interfaces
        if item["dropped_by_kernel"] not in (None, 0) or item["unaccounted"] not in (None, 0)
    ]
    expected_raw = []
    for item in interfaces:
        if item["unaccounted"] not in (None, 0):
            expected_raw.append(
                f"{item['host']}: {item['interface']}.pcap: tcpdump received "
                f"{item['received_by_filter']} packets by the filter, captured "
                f"{item['captured']} and dropped {item['dropped_by_kernel']}"
            )
        if item["dropped_by_kernel"] not in (None, 0):
            expected_raw.append(
                f"{item['host']}: {item['interface']}.pcap: "
                f"{item['dropped_by_kernel']} packets dropped by the kernel"
            )
    raw_findings = _strings(
        capture.get("delivery_findings", []), "manifest.packet_capture.delivery_findings"
    )
    if raw_findings != expected_raw or gap is not bool(findings):
        raise StabilityError("packet delivery findings differ from their interface counters")
    return {
        "requested": True,
        "analysed": analysed,
        "delivery_gap": gap,
        "delivery_findings": findings,
        "interfaces": interfaces,
    }


def _ordinary(raw: Any, label: str) -> dict:
    value = _object(raw, label)
    scored = value.get("scored")
    if type(scored) is not bool:
        raise StabilityError(f"{label}.scored is not boolean")
    not_scored = value.get("not scored")
    if scored:
        if not_scored is not None:
            raise StabilityError(f"{label}.not scored is set for a scored result")
    else:
        _text(not_scored, f"{label}.not scored")
    matches = _list(value.get("matches", []), f"{label}.matches")
    occurrences = 0
    counting = 0
    for number, match in enumerate(matches, 1):
        entry = _object(match, f"{label}.matches[{number}]")
        occurrences += _integer(entry.get("matches"), f"{label}.matches[{number}].matches")
        if type(entry.get("counts")) is not bool:
            raise StabilityError(f"{label}.matches[{number}].counts is not boolean")
        counting += entry["counts"]
    false_alerts = _integer(value.get("false alerts"), f"{label}.false alerts")
    if counting != false_alerts:
        raise StabilityError(f"{label}.false alerts differs from its counting rules")
    return {
        "scored": scored,
        "not_scored": not_scored is not None,
        "minutes": _optional_number(value.get("minutes"), f"{label}.minutes"),
        "events": _integer(value.get("events"), f"{label}.events"),
        "rule_match_occurrences": occurrences,
        "distinct_rules": len(matches),
        "counting_rules": counting,
        "false_alerts": false_alerts,
    }


def _timing(raw: Any, label: str) -> dict:
    value = _object(raw, label)
    result = value.get("result")
    if type(result) is not bool:
        raise StabilityError(f"{label}.result is not boolean")
    first = value.get("first_alert") or {}
    first = _object(first, f"{label}.first_alert")
    first_step = first.get("step")
    if first_step is not None:
        first_step = _token(first_step, f"{label}.first_alert.step", CASE)
    first_seconds = _optional_number(
        value.get("first_alert_seconds"), f"{label}.first_alert_seconds"
    )
    if (first_step is None) != (first_seconds is None):
        raise StabilityError(f"{label} first-alert step and timing are not both present")
    return {
        "result": result,
        "first_alert_seconds": first_seconds,
        "goal_seconds": _optional_number(value.get("goal_seconds"), f"{label}.goal_seconds"),
        "first_alert_step": first_step,
    }


def _recording_views(
    recording: dict, judged: list[dict], recorded_steps: list[dict]
) -> dict[str, dict]:
    views = recording.get("defenses")
    if views is None:
        if len(judged) != 1:
            raise StabilityError("recording omits its multiple judged defense views")
        return {
            judged[0]["id"]: {
                "id": judged[0]["id"],
                "sensors": judged[0]["sensors"],
                "detectors": judged[0]["detectors"],
                "steps": {step["id"]: step for step in recorded_steps},
                "ordinary": recording.get("ordinary"),
                "score": recording.get("score"),
            }
        }
    values = _list(views, "recording.defenses", nonempty=True)
    ids = [
        _text(_object(item, "recording defense").get("id"), "recording defense.id")
        for item in values
    ]
    expected = [item["id"] for item in judged]
    if ids != expected:
        raise StabilityError("recording defenses differ from the manifest's judged defenses")
    made = {
        identifier: _object(value, f"recording defense {identifier}")
        for identifier, value in zip(ids, values, strict=True)
    }
    first = made[ids[0]]
    first_steps = _object(first.get("steps"), f"recording defense {ids[0]}.steps")
    for step in recorded_steps:
        verdict = _object(first_steps.get(step["id"]), f"recording defense {ids[0]}.{step['id']}")
        top_visibility = _object(step.get("visibility"), f"recording step {step['id']}.visibility")
        view_visibility = _object(
            verdict.get("visibility"), f"recording defense {ids[0]}.{step['id']}.visibility"
        )
        if top_visibility.get("answer") != view_visibility.get("answer") or any(
            not _same(step.get(key), verdict.get(key))
            for key in ("outcome", "first_event", "first_alert")
        ):
            raise StabilityError("recording top-level verdicts differ from its first defense")
    if not _same(recording.get("ordinary"), first.get("ordinary")) or not _same(
        recording.get("score"), first.get("score")
    ):
        raise StabilityError("recording top-level counts differ from its first defense")
    return made


def _defenses(
    score: dict,
    recording: dict,
    recorded_steps: list[dict],
    step_ids: list[str],
    packets: dict,
) -> list[dict]:
    values = _list(score.get("defenses"), "manifest.score.defenses", nonempty=True)
    raw = [_object(value, "manifest scored defense") for value in values]
    ids = [_text(value.get("id"), "manifest scored defense.id") for value in raw]
    if any(CASE.fullmatch(identifier) is None for identifier in ids) or len(ids) != len(set(ids)):
        raise StabilityError("manifest scored defenses have unsafe or duplicate ids")
    judged = [value for value in raw if value.get("judged") is True]
    if any(type(value.get("judged")) is not bool for value in raw):
        raise StabilityError("a manifest defense has no boolean judged status")
    if not judged:
        raise StabilityError("no defense judged the recorded run")
    views = _recording_views(recording, judged, recorded_steps)
    made = []
    for value in raw:
        identifier = value["id"]
        _text(value.get("name"), f"defense {identifier}.name")
        sensors = _tokens(value.get("sensors"), f"defense {identifier}.sensors", nonempty=True)
        detectors = _tokens(
            value.get("detectors"), f"defense {identifier}.detectors", nonempty=True
        )
        is_judged = value["judged"]
        packet_backed = any(sensor.startswith("packet-capture-") for sensor in sensors)
        has_packet_gaps = bool(packets["delivery_findings"])
        incomplete_raw = value.get("incomplete")
        incomplete = None
        if incomplete_raw is not None:
            incomplete_object = _object(incomplete_raw, f"defense {identifier}.incomplete")
            incomplete = {
                "packet_delivery_gaps": [
                    _packet_gap(item, f"defense {identifier}.incomplete gap {number}")
                    for number, item in enumerate(
                        _list(
                            incomplete_object.get("packet delivery gaps"),
                            f"defense {identifier}.incomplete packet delivery gaps",
                        ),
                        1,
                    )
                ]
            }
        packet_incomplete = packet_backed and has_packet_gaps
        if packet_incomplete:
            if (
                is_judged
                or incomplete is None
                or incomplete["packet_delivery_gaps"] != packets["delivery_findings"]
            ):
                raise StabilityError(
                    f"packet-backed defense {identifier} does not match its incomplete packet gaps"
                )
        elif not is_judged or incomplete is not None:
            raise StabilityError(
                f"defense {identifier} is not completely judged without packet gaps"
            )
        if not is_judged:
            _text(value.get("not judged"), f"defense {identifier}.not judged")
            made.append(
                {
                    "id": identifier,
                    "sensors": sensors,
                    "detectors": detectors,
                    "judgement": "not judged",
                    "incomplete": incomplete,
                    "steps": [
                        {"id": step_id, "verdict": "not judged", "visibility": None}
                        for step_id in step_ids
                    ],
                    "ordinary": None,
                    "timing": None,
                }
            )
            continue
        scored_steps = _list(value.get("steps"), f"defense {identifier}.steps")
        scored_by_id = {
            _text(
                _object(item, f"defense {identifier} step").get("id"), "defense step.id"
            ): _object(item, f"defense {identifier} step")
            for item in scored_steps
        }
        if list(scored_by_id) != step_ids or len(scored_by_id) != len(scored_steps):
            raise StabilityError(
                f"defense {identifier} does not judge every executed step in order"
            )
        view = views[identifier]
        if view.get("sensors") != sensors or view.get("detectors") != detectors:
            raise StabilityError(
                f"recording defense {identifier} has different sensors or detectors"
            )
        verdicts = _object(view.get("steps"), f"recording defense {identifier}.steps")
        if set(verdicts) != set(step_ids) or len(verdicts) != len(step_ids):
            raise StabilityError(f"recording defense {identifier} has another step matrix")
        steps = []
        first_alerts = []
        for order, step_id in enumerate(step_ids):
            scored_step = scored_by_id[step_id]
            recorded = _object(verdicts[step_id], f"recording defense {identifier}.{step_id}")
            visibility = _token(
                scored_step.get("visibility"),
                f"defense {identifier}.{step_id}.visibility",
                OUTCOME,
            )
            verdict = _token(
                scored_step.get("outcome"),
                f"defense {identifier}.{step_id}.outcome",
                OUTCOME,
            )
            recorded_visibility = _object(
                recorded.get("visibility"), f"recording defense {identifier}.{step_id}.visibility"
            ).get("answer")
            if recorded_visibility != visibility or recorded.get("outcome") != verdict:
                raise StabilityError(
                    f"recording defense {identifier} differs on step {step_id}'s verdict"
                )
            raw_first = scored_step.get("first_alert")
            manifest_first = None
            if raw_first is not None:
                manifest_first = _timestamp(
                    _object(raw_first, f"defense {identifier}.{step_id}.first_alert").get("moment"),
                    f"defense {identifier}.{step_id}.first_alert.moment",
                )
                first_alerts.append(
                    (
                        datetime.fromisoformat(manifest_first.removesuffix("Z") + "+00:00"),
                        order,
                        step_id,
                        manifest_first,
                    )
                )
            if recorded.get("first_alert") != manifest_first:
                raise StabilityError(
                    f"recording defense {identifier} differs on step {step_id}'s first alert"
                )
            if recorded.get("first_event") != scored_step.get("first_event"):
                raise StabilityError(
                    f"recording defense {identifier} differs on step {step_id}'s first event"
                )
            steps.append({"id": step_id, "verdict": verdict, "visibility": visibility})
        ordinary = _ordinary(value.get("ordinary"), f"defense {identifier}.ordinary")
        race_value = _object(value.get("race"), f"defense {identifier}.race")
        timing = _timing(race_value, f"defense {identifier}.race")
        if timing["first_alert_step"] not in (None, *step_ids):
            raise StabilityError(f"defense {identifier} first alert names an unexecuted step")
        earliest = min(first_alerts) if first_alerts else None
        expected_step = earliest[2] if earliest else None
        race_alert = race_value.get("first_alert")
        if timing["first_alert_step"] != expected_step or (earliest is None) != (
            race_alert is None
        ):
            raise StabilityError(
                f"defense {identifier} first alert does not match its per-step alerts"
            )
        if earliest is not None:
            race_moment = _timestamp(
                _object(race_alert, f"defense {identifier}.race.first_alert").get("moment"),
                f"defense {identifier}.race.first_alert.moment",
            )
            if race_moment != earliest[3]:
                raise StabilityError(
                    f"defense {identifier} first alert does not match its per-step alerts"
                )
        recorded_ordinary = _object(
            view.get("ordinary"), f"recording defense {identifier}.ordinary"
        )
        recorded_matches = _list(
            recorded_ordinary.get("matches"),
            f"recording defense {identifier}.ordinary.matches",
        )
        recorded_occurrences = sum(
            _integer(
                _object(match, f"recording defense {identifier} ordinary match").get("count"),
                f"recording defense {identifier} ordinary match count",
            )
            for match in recorded_matches
        )
        recorded_score = _object(view.get("score"), f"recording defense {identifier}.score")
        comparisons = [
            (recorded_ordinary.get("events"), ordinary["events"], "ordinary events"),
            (
                recorded_occurrences,
                ordinary["rule_match_occurrences"],
                "ordinary match occurrences",
            ),
            (len(recorded_matches), ordinary["distinct_rules"], "ordinary distinct rules"),
            (
                recorded_score.get("first_alert_seconds"),
                timing["first_alert_seconds"],
                "first-alert timing",
            ),
            (recorded_score.get("goal_seconds"), timing["goal_seconds"], "goal timing"),
        ]
        if ordinary["scored"]:
            comparisons.append(
                (recorded_score.get("false_alerts"), ordinary["false_alerts"], "false alerts")
            )
        for left, right, word in comparisons:
            if not _same(left, right):
                raise StabilityError(f"recording defense {identifier} differs on {word}")
        made.append(
            {
                "id": identifier,
                "sensors": sensors,
                "detectors": detectors,
                "judgement": "judged",
                "incomplete": incomplete,
                "steps": steps,
                "ordinary": ordinary,
                "timing": timing,
            }
        )
    return made


def _case_receipts(case_root: Path) -> dict:
    _directory(case_root, f"case {case_root.name}")
    made = {"manifest": None, "recording": None, "summaries": []}
    for path in sorted(case_root.iterdir(), key=lambda item: item.name):
        if path.is_symlink() or not path.is_file():
            raise StabilityError(f"case evidence has unexpected entry {path.name!r}")
        _, receipt = _file(path)
        if path.name == "manifest.json":
            made["manifest"] = receipt
        elif path.name == "recording.json":
            made["recording"] = receipt
        elif SUMMARY.fullmatch(path.name) is not None:
            made["summaries"].append(receipt)
        else:
            raise StabilityError(f"case evidence has unexpected entry {path.name!r}")
    return made


def _evidence(case_root: Path, run: dict) -> dict:
    manifest_value, _ = _json(case_root / "manifest.json")
    recording_value, _ = _json(case_root / "recording.json")
    for path in case_root.iterdir():
        if SUMMARY.fullmatch(path.name) is not None:
            _json(path)
    manifest = _object(manifest_value, "manifest.json")
    recording = _object(recording_value, "recording.json")
    source = _object(recording.get("source"), "recording.source")
    run_url = run["html_url"]
    if manifest.get("run_url") != run_url or source.get("run_url") != run_url:
        raise StabilityError(f"case {case_root.name} is not bound to workflow run {run['id']}")
    exit_code = _integer(manifest.get("exit_code"), "manifest.exit_code")
    if manifest.get("result") != "sealed" or exit_code != 0:
        raise StabilityError(f"case {case_root.name} is not a sealed zero-exit observation")
    if manifest.get("environment") != "GitHub-hosted runner":
        raise StabilityError(f"case {case_root.name} was not recorded on a hosted runner")
    teardown = _list(manifest.get("teardown"), "manifest.teardown", nonempty=True)
    if manifest.get("teardown_complete") is not True or any(
        not isinstance(item, dict)
        or item.get("removed") is not True
        or item.get("error") is not None
        for item in teardown
    ):
        raise StabilityError(f"case {case_root.name} has no complete teardown")
    manifest_recording = _object(manifest.get("recording"), "manifest.recording")
    if (
        manifest_recording.get("file") != "recording.json"
        or manifest_recording.get("error") is not None
    ):
        raise StabilityError(f"case {case_root.name} did not record successfully")
    if recording.get("schema") != "bluefire.recording/1" or recording.get("id") != manifest.get(
        "run_id"
    ):
        raise StabilityError(f"case {case_root.name} recording is not the manifest's recording")
    for key in ("steps", "events", "alerts"):
        recorded_items = _list(recording.get(key), f"recording.{key}", nonempty=key == "steps")
        if _integer(manifest_recording.get(key), f"manifest.recording.{key}") != len(
            recorded_items
        ):
            raise StabilityError(f"manifest recording receipt has another {key} count")
    _timestamp(source.get("finished"), "recording.source.finished")
    if source.get("repository") not in (None, run["repository"]):
        raise StabilityError("recording source repository differs from the run receipt")
    if source.get("commit") not in (None, run["head_sha"]):
        raise StabilityError("recording source commit differs from the run receipt")

    path = _object(manifest.get("path"), "manifest.path")
    planned = _ids(path.get("planned"), "manifest.path.planned", nonempty=True)
    path_steps = [
        _object(item, "manifest path step")
        for item in _list(path.get("steps"), "manifest.path.steps", nonempty=True)
    ]
    step_ids = [_token(item.get("id"), "manifest path step.id", CASE) for item in path_steps]
    if len(step_ids) != len(set(step_ids)) or planned[: len(step_ids)] != step_ids:
        raise StabilityError("manifest path steps are not its unique executed planned prefix")
    goal = _object(path.get("goal"), "manifest.path.goal")
    passed = goal.get("passed")
    if passed is not None and type(passed) is not bool:
        raise StabilityError("manifest.path.goal.passed is not boolean or null")
    goal_after = _token(goal.get("after"), "manifest.path.goal.after", CASE)
    if passed is True and goal_after not in step_ids:
        raise StabilityError("a passed goal does not follow an executed step")
    blocked = []
    physical_steps = []
    for step in path_steps:
        happened = _token(step.get("happened"), f"step {step['id']}.happened", OUTCOME)
        turn_raw = step.get("turn")
        turn = None
        if turn_raw is not None:
            turn_raw = _object(turn_raw, f"blocked step {step['id']}.turn")
            if set(turn_raw) != {"outcome", "to_step"}:
                raise StabilityError(f"blocked step {step['id']} has an invalid turn")
            turn = {
                "outcome": _token(
                    turn_raw.get("outcome"), f"blocked step {step['id']}.turn.outcome", CASE
                ),
                "to_step": _token(
                    turn_raw.get("to_step"), f"blocked step {step['id']}.turn.to_step", CASE
                ),
            }
        physical_steps.append(
            {
                "id": step["id"],
                "happened": happened,
                "stopped": happened == "blocked",
                "turn": turn,
            }
        )
        if happened != "blocked":
            continue
        block = _object(step.get("block"), f"blocked step {step['id']}.block")
        if block.get("result") != "pass":
            raise StabilityError(f"blocked step {step['id']} has no positive response proof")
        basis = _text(block.get("basis"), f"blocked step {step['id']}.block.basis")
        why = _text(step.get("why"), f"blocked step {step['id']}.why")
        evidence = _list(
            block.get("evidence"), f"blocked step {step['id']}.block.evidence", nonempty=True
        )
        if basis != why or any(not isinstance(item, dict) or not item for item in evidence):
            raise StabilityError(f"blocked step {step['id']} has inconsistent positive evidence")
        blocked.append(
            {
                "id": step["id"],
                "response": _token(
                    block.get("response"), f"blocked step {step['id']}.response", CASE
                ),
                "turn": turn,
            }
        )

    score = _object(manifest.get("score"), "manifest.score")
    if score.get("scored") is not True:
        raise StabilityError(f"case {case_root.name} has no complete score")
    score_path = _object(score.get("path"), "manifest.score.path")
    clock = _object(score_path.get("clock"), "manifest.score.path.clock")
    if clock.get("agree") is not True:
        raise StabilityError(f"case {case_root.name} has no agreed path clock")
    scored_steps = [
        _object(item, "manifest scored path step")
        for item in _list(score_path.get("steps"), "manifest.score.path.steps")
    ]
    if [item.get("id") for item in scored_steps] != step_ids:
        raise StabilityError("manifest score has another executed step matrix")
    if any(
        scored.get("happened") != physical.get("happened")
        or scored.get("why") != physical.get("why")
        for physical, scored in zip(path_steps, scored_steps, strict=True)
    ):
        raise StabilityError("manifest score differs from the physical step facts")
    race = _timing(score_path.get("race"), "manifest.score.path.race")
    if race["result"] is not True:
        raise StabilityError(f"case {case_root.name} has no physical timing result")
    if race["first_alert_step"] not in (None, *step_ids):
        raise StabilityError("physical first alert names an unexecuted step")
    if (passed is True) != (race["goal_seconds"] is not None):
        raise StabilityError("physical goal timing is present exactly when the goal passed")

    recorded_steps = [
        _object(item, "recording step")
        for item in _list(recording.get("steps"), "recording.steps", nonempty=True)
    ]
    if [item.get("id") for item in recorded_steps] != step_ids:
        raise StabilityError("recording has another executed step matrix")
    for physical, recorded in zip(path_steps, recorded_steps, strict=True):
        happened = _object(recorded.get("happened"), f"recording step {physical['id']}.happened")
        if happened.get("answer") != physical.get("happened") or happened.get(
            "basis"
        ) != physical.get("why"):
            raise StabilityError(f"recording differs on step {physical['id']}'s physical result")
        if not _same(recorded.get("turn"), physical.get("turn")):
            raise StabilityError(f"recording differs on step {physical['id']}'s turn")

    packets = _packet_capture(manifest)
    defenses = _defenses(score, recording, recorded_steps, step_ids, packets)
    if any(
        defense["judgement"] == "judged"
        and (
            defense["timing"]["result"] is not True
            or defense["timing"]["goal_seconds"] != race["goal_seconds"]
        )
        for defense in defenses
    ):
        raise StabilityError("a judged defense timing differs from the physical goal timing")
    if passed is True:
        outcome = "reached"
    elif passed is False:
        outcome = "not reached"
    elif blocked:
        outcome = "stopped"
    else:
        outcome = "not checked"
    return {
        "path": {
            "route": _token(path.get("route"), "manifest.path.route", CASE),
            "outcome": outcome,
            "planned_steps": planned,
            "executed_steps": step_ids,
            "physical_steps": physical_steps,
            "blocked_steps": blocked,
            "goal": {"after": goal_after, "passed": passed},
            "timing": race,
        },
        "packets": packets,
        "defenses": defenses,
    }


def _load_run(root: Path) -> StagedRun:
    _directory(root, "input run root")
    run_value, run_file = _json(root / "run.json")
    jobs_value, jobs_file = _json(root / "jobs.json")
    artifacts_value, artifacts_file = _json(root / "artifacts.json")
    run = _object(run_value, "run.json")
    run_id = _integer(run.get("id"), "run.id", minimum=1)
    head = _text(run.get("head_sha"), "run.head_sha")
    if COMMIT.fullmatch(head) is None:
        raise StabilityError("run.head_sha is not an exact commit")
    repository = _token(
        _object(run.get("repository"), "run.repository").get("full_name"),
        "run.repository.full_name",
        REPOSITORY,
    )
    workflow_id = _integer(run.get("workflow_id"), "run.workflow_id", minimum=1)
    workflow_name = _text(run.get("name"), "run.name")
    workflow_path = _text(run.get("path"), "run.path")
    created_at = _timestamp(run.get("created_at"), "run.created_at")
    run_url = _text(run.get("html_url"), "run.html_url")
    if run_url != f"https://github.com/{repository}/actions/runs/{run_id}":
        raise StabilityError("run.html_url is not its exact repository run URL")
    head_commit = _object(run.get("head_commit"), "run.head_commit")
    tree = _text(head_commit.get("tree_id"), "run.head_commit.tree_id")
    if COMMIT.fullmatch(tree) is None:
        raise StabilityError("run head tree is not an exact commit object")
    status = _text(run.get("status"), "run.status")
    conclusion = run.get("conclusion")
    if status != "completed" or not isinstance(conclusion, str) or not conclusion:
        raise StabilityError("workflow run is not completed with a conclusion")
    run_attempt = _integer(run.get("run_attempt"), "run.run_attempt", minimum=1)
    event = _text(run.get("event"), "run.event")
    if event not in ("push", "workflow_dispatch"):
        raise StabilityError("run.event is neither push nor workflow_dispatch")
    if run.get("head_branch") != "main":
        raise StabilityError("run.head_branch is not exact main")
    if run_attempt != 1:
        raise StabilityError("only first workflow attempts are stability observations")
    run_public = {
        "id": run_id,
        "attempt": run_attempt,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "created_at": created_at,
        "updated_at": _timestamp(run.get("updated_at"), "run.updated_at"),
        "html_url": run_url,
        "repository": repository,
        "head_sha": head,
        "head_tree": tree,
    }

    jobs_document = _object(jobs_value, "jobs.json")
    jobs_raw = _list(jobs_document.get("jobs"), "jobs.json.jobs", nonempty=True)
    if _integer(jobs_document.get("total_count"), "jobs.json.total_count") != len(jobs_raw):
        raise StabilityError("jobs.json total_count differs from its jobs")
    job_rows = [_job_receipt(item, run_id, head) for item in jobs_raw]
    if len({item["id"] for item in job_rows}) != len(job_rows):
        raise StabilityError("jobs.json repeats a job id")
    case_jobs = {}
    for row in job_rows:
        match = CASE_JOB.fullmatch(row["name"])
        if match is None:
            continue
        case = match.group("case")
        if case in case_jobs:
            raise StabilityError(f"jobs.json has ambiguous case job {case!r}")
        case_jobs[case] = row
    matrix = tuple(sorted(case_jobs))
    if not matrix:
        raise StabilityError("jobs.json has no hosted case matrix")

    artifacts_document = _object(artifacts_value, "artifacts.json")
    artifacts_raw = _list(artifacts_document.get("artifacts"), "artifacts.json.artifacts")
    if _integer(artifacts_document.get("total_count"), "artifacts.json.total_count") != len(
        artifacts_raw
    ):
        raise StabilityError("artifacts.json total_count differs from its artifacts")
    artifact_rows = [_artifact_receipt(item, run_id, head) for item in artifacts_raw]
    if len({item["id"] for item in artifact_rows}) != len(artifact_rows):
        raise StabilityError("artifacts.json repeats an artifact id")
    case_artifacts = {}
    for row in artifact_rows:
        match = CASE_ARTIFACT.fullmatch(row["name"])
        if match is None:
            continue
        case = match.group("case")
        if case not in case_jobs or case in case_artifacts:
            raise StabilityError(f"artifact {row['name']!r} is ambiguous with the case jobs")
        case_artifacts[case] = row

    cases_root = root / "cases"
    _directory(cases_root, "cases")
    directories = {}
    for path in cases_root.iterdir():
        if path.is_symlink() or not path.is_dir() or CASE.fullmatch(path.name) is None:
            raise StabilityError(f"cases has unsafe or non-directory entry {path.name!r}")
        directories[path.name] = path
    if set(directories) != set(case_artifacts):
        raise StabilityError("case directories do not exactly match the immutable case artifacts")

    observations = []
    for case in matrix:
        job = case_jobs[case]
        artifact = case_artifacts.get(case)
        successful = job["conclusion"] == "success"
        if successful and not job["started"]:
            raise StabilityError(f"successful case job {case!r} has no start metadata")
        if successful and artifact is None:
            raise StabilityError(f"successful case job {case!r} has no exact artifact")
        receipts = _case_receipts(directories[case]) if artifact else None
        evidence = None
        evidence_status = "absent"
        evidence_error = None
        if artifact:
            try:
                evidence = _evidence(directories[case], run_public)
                evidence_status = "valid"
            except StabilityError:
                if successful:
                    raise
                evidence_status = "invalid"
                evidence_error = "structural validation failed"
        observations.append(
            {
                "id": case,
                "state": "complete" if successful and evidence is not None else "incomplete",
                "gate": job,
                "artifact": artifact,
                "file_receipts": receipts,
                "evidence_status": evidence_status,
                "evidence_error": evidence_error,
                "evidence": evidence,
            }
        )

    identity = (repository, head, tree, workflow_id, workflow_name, workflow_path)
    return StagedRun(
        identity,
        matrix,
        created_at,
        run_id,
        {
            "run": run_public,
            "gate": {
                "workflow": {"status": status, "conclusion": conclusion},
                "jobs": sorted(job_rows, key=lambda item: (item["name"], item["id"])),
            },
            "receipts": {
                "run": run_file,
                "jobs": jobs_file,
                "artifacts": artifacts_file,
            },
            "cases": observations,
        },
    )


def _diff(first: Any, second: Any) -> dict | None:
    if _same(first, second):
        return None
    made = {"from": first, "to": second}
    if (
        not isinstance(first, bool)
        and not isinstance(second, bool)
        and isinstance(first, (int, float))
        and isinstance(second, (int, float))
    ):
        made["delta"] = round(second - first, 6)
    return made


def _metric_changes(first: dict | None, second: dict | None) -> dict:
    if first is None or second is None:
        return {} if first is second else {"value": {"from": first, "to": second}}
    made = {}
    for key in sorted(set(first) | set(second)):
        change = _diff(first.get(key), second.get(key))
        if change is not None:
            made[key] = change
    return made


def _packet_changes(first: dict, second: dict) -> tuple[dict, bool]:
    gap = _diff(first.get("delivery_gap"), second.get("delivery_gap"))
    analysed = _diff(first.get("analysed"), second.get("analysed"))
    findings = _diff(first.get("delivery_findings"), second.get("delivery_findings"))
    left = {(item["host"], item["interface"]): item for item in first["interfaces"]}
    right = {(item["host"], item["interface"]): item for item in second["interfaces"]}
    metrics = ("captured", "received_by_filter", "dropped_by_kernel", "unaccounted")
    interfaces = []
    changed = gap is not None or analysed is not None or findings is not None
    for host, interface in sorted(set(left) | set(right)):
        before = left.get((host, interface))
        after = right.get((host, interface))
        before_values = {key: before.get(key) for key in metrics} if before else None
        after_values = {key: after.get(key) for key in metrics} if after else None
        deltas = None
        if before_values is not None and after_values is not None:
            deltas = {
                key: (
                    after_values[key] - before_values[key]
                    if before_values[key] is not None and after_values[key] is not None
                    else None
                )
                for key in metrics
            }
            changed = changed or any(value not in (0, None) for value in deltas.values())
        else:
            changed = True
        interfaces.append(
            {
                "host": host,
                "interface": interface,
                "from": before_values,
                "to": after_values,
                "delta": deltas,
            }
        )
    return {
        "analysed": analysed,
        "delivery_gap": gap,
        "delivery_findings": findings,
        "interfaces": interfaces,
    }, changed


def _defense_changes(first: list[dict], second: list[dict]) -> list[dict]:
    left = {item["id"]: item for item in first}
    right = {item["id"]: item for item in second}
    made = []
    for identifier in sorted(set(left) | set(right)):
        before, after = left.get(identifier), right.get(identifier)
        if before is None or after is None:
            made.append({"id": identifier, "presence": {"from": before, "to": after}})
            continue
        judgement = _diff(before["judgement"], after["judgement"])
        incomplete = _diff(before["incomplete"], after["incomplete"])
        before_steps = {item["id"]: item for item in before["steps"]}
        after_steps = {item["id"]: item for item in after["steps"]}
        steps = []
        for step_id in sorted(set(before_steps) | set(after_steps)):
            before_step = before_steps.get(step_id)
            after_step = after_steps.get(step_id)
            verdict = _diff(
                before_step["verdict"] if before_step else "not executed",
                after_step["verdict"] if after_step else "not executed",
            )
            visibility = _diff(
                before_step["visibility"] if before_step else None,
                after_step["visibility"] if after_step else None,
            )
            if verdict is not None or visibility is not None:
                steps.append({"id": step_id, "verdict": verdict, "visibility": visibility})
        timing = _metric_changes(before["timing"], after["timing"])
        ordinary = _metric_changes(before["ordinary"], after["ordinary"])
        if judgement is not None or incomplete is not None or steps or timing or ordinary:
            made.append(
                {
                    "id": identifier,
                    "judgement": judgement,
                    "incomplete": incomplete,
                    "step_verdicts": steps,
                    "timing": timing,
                    "ordinary": ordinary,
                }
            )
    return made


def _case_change(first: dict, second: dict) -> dict:
    before_evidence, after_evidence = first["evidence"], second["evidence"]
    availability = {
        "from": {
            "state": first["state"],
            "evidence_status": first["evidence_status"],
        },
        "to": {
            "state": second["state"],
            "evidence_status": second["evidence_status"],
        },
    }
    if before_evidence is None or after_evidence is None:
        return {
            "id": first["id"],
            "availability": availability,
            "comparable": False,
            "changed": None,
            "physical": None,
            "defenses": [],
            "packets": None,
        }
    physical = {}
    for key in (
        "route",
        "outcome",
        "planned_steps",
        "executed_steps",
        "physical_steps",
        "blocked_steps",
        "goal",
        "timing",
    ):
        change = _diff(before_evidence["path"][key], after_evidence["path"][key])
        if change is not None:
            physical[key] = change
    defenses = _defense_changes(before_evidence["defenses"], after_evidence["defenses"])
    packets, packets_changed = _packet_changes(
        before_evidence["packets"], after_evidence["packets"]
    )
    return {
        "id": first["id"],
        "availability": availability,
        "comparable": True,
        "changed": bool(physical or defenses or packets_changed),
        "physical": physical,
        "defenses": defenses,
        "packets": packets,
    }


def _changes(first: dict, second: dict) -> dict:
    left = {item["id"]: item for item in first["cases"]}
    right = {item["id"]: item for item in second["cases"]}
    return {
        "from_run": first["run"]["id"],
        "to_run": second["run"]["id"],
        "cases": [_case_change(left[case], right[case]) for case in sorted(left)],
    }


def build(
    roots: list[Path] | tuple[Path, ...],
    *,
    expected_repository: str,
    expected_head: str,
    expected_workflow_name: str,
    expected_workflow_path: str,
    expected_tree: str,
) -> dict:
    if len(roots) != 3:
        raise StabilityError("exactly three --input-run roots are required")
    staged = [_load_run(root) for root in roots]
    if len({item.run_id for item in staged}) != 3:
        raise StabilityError("the three observations do not have distinct workflow run ids")
    if len({item.identity for item in staged}) != 1:
        raise StabilityError("repository, exact head, tree, or workflow drifted between runs")
    if len({item.matrix for item in staged}) != 1:
        raise StabilityError("the hosted case matrix drifted between runs")
    order = [(item.created_at, item.run_id) for item in staged]
    if order != sorted(order):
        raise StabilityError("--input-run roots are not in chronological run order")
    repository, head, tree, _, workflow_name, workflow_path = staged[0].identity
    expected_repository = _token(expected_repository, "expected repository", REPOSITORY)
    if COMMIT.fullmatch(expected_head) is None:
        raise StabilityError("expected head is not an exact commit")
    expected_workflow_name = _text(expected_workflow_name, "expected workflow name")
    expected_workflow_path = _text(expected_workflow_path, "expected workflow path")
    if not expected_workflow_path.startswith(".github/workflows/"):
        raise StabilityError("expected workflow path is not under .github/workflows")
    if COMMIT.fullmatch(expected_tree) is None:
        raise StabilityError("expected tree is not an exact object")
    if (
        repository != expected_repository
        or head != expected_head
        or workflow_name != expected_workflow_name
        or workflow_path != expected_workflow_path
        or tree != expected_tree
    ):
        raise StabilityError("staged runs do not match the expected repository, head, or workflow")
    matrix = staged[0].matrix
    for case in matrix:
        discovered = []
        for item in staged:
            observation = next(found for found in item.report["cases"] if found["id"] == case)
            if observation["evidence"] is not None:
                discovered.append(
                    tuple(
                        (
                            defense["id"],
                            tuple(defense["sensors"]),
                            tuple(defense["detectors"]),
                        )
                        for defense in observation["evidence"]["defenses"]
                    )
                )
        if len(set(discovered)) > 1:
            raise StabilityError(f"case {case!r} has defense-set drift at one exact head")
    reports = []
    for ordinal, item in enumerate(staged, 1):
        reports.append({"replicate": ordinal, **item.report})
    repository, head, tree, workflow_id, workflow_name, workflow_path = staged[0].identity
    return {
        "schema": SCHEMA,
        "source": {
            "repository": repository,
            "head_sha": head,
            "head_tree": tree,
            "workflow": {
                "id": workflow_id,
                "name": workflow_name,
                "path": workflow_path,
            },
            "case_matrix": list(matrix),
            "replicates": 3,
        },
        "runs": reports,
        "changes": [_changes(reports[0], reports[1]), _changes(reports[1], reports[2])],
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-run", action="append", type=Path, required=True)
    parser.add_argument("--expected-repository", required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--expected-tree", required=True)
    parser.add_argument("--expected-workflow-name", required=True)
    parser.add_argument("--expected-workflow-path", required=True)
    parser.add_argument("--out", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        made = build(
            arguments.input_run,
            expected_repository=arguments.expected_repository,
            expected_head=arguments.expected_head,
            expected_tree=arguments.expected_tree,
            expected_workflow_name=arguments.expected_workflow_name,
            expected_workflow_path=arguments.expected_workflow_path,
        )
        if arguments.out.is_symlink() or (arguments.out.exists() and not arguments.out.is_file()):
            raise StabilityError("the output is a symlink or non-regular file")
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(
            json.dumps(made, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
    except (OSError, StabilityError) as error:
        raise SystemExit(f"range stability: {error}") from error
    print(f"wrote {arguments.out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
