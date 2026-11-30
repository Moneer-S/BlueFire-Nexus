"""Build the small two-route alert-cost result from retained range evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from bluefire_lab.range import score
from bluefire_lab.range import spec as range_spec
from bluefire_lab.range.spec import PACKET_CAPTURE, WAZUH_AGENT, WAZUH_RULES, Defense

SCHEMA = "bluefire.alert-cost-result/1"
REPOSITORY = "Moneer-S/BlueFire-Nexus"
ROUTES = ("ssh", "shop")
DEFENSES = (
    "wazuh-stock",
    "sigma-public",
    "packets-et-open",
    "ai-tool-packs",
    "ordered-credential",
)
SCALES = {
    "wazuh-stock": ("wazuh",),
    "sigma-public": ("sigma",),
    "packets-et-open": ("suricata",),
    "ai-tool-packs": ("sigma", "suricata"),
    "ordered-credential": ("sigma",),
}
STEP_IDS = {
    "ssh": ("s01", "s02", "s03", "s04", "s05a", "s05b", "s06", "s07", "s08", "s09", "s10"),
    "shop": ("t01", "t02", "t03", "t04", "t05a", "t05b", "t06", "t07", "t08", "t09", "t10"),
}
SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
LEVELS = ("informational", "low", "medium", "high", "critical")
WAZUH_LEVELS = tuple(range(17))
WAZUH_EMISSION_FLOOR = 3
SURICATA_PRIORITIES = (1, 2, 3)
ALERT_COST_VERSION = "bluefire.alert-costs/1"
ORDINARY = "ordinary"
STEP = "step"
COUNTED_TIES = ("session", "account", "address", "content")


class AlertCostError(ValueError):
    """The retained inputs do not prove one complete alert-cost result."""


@dataclass(frozen=True)
class Artifact:
    route: str
    artifact_id: int
    digest: str
    folder: Path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise AlertCostError(f"{path.name} is not a regular retained file")
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AlertCostError(f"{path.name} is not readable JSON: {error}") from error
    if not isinstance(found, dict):
        raise AlertCostError(f"{path.name} is not a JSON object")
    return found


def _documents(path: Path) -> list[dict]:
    if path.is_symlink() or not path.is_file():
        raise AlertCostError(f"{path.name} is not a regular retained file")
    documents = []
    try:
        with path.open(encoding="utf-8") as source:
            for number, text in enumerate(source, 1):
                if not text.strip():
                    continue
                document = json.loads(text)
                if not isinstance(document, dict):
                    raise AlertCostError(f"{path.name}:{number} is not a JSON object")
                documents.append(document)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AlertCostError(f"{path.name} is not readable NDJSON: {error}") from error
    return documents


def _native_match(
    document: dict, detector: str, kind: str, *, allow_no_rule: bool = False
) -> dict | None:
    rule = document.get("rule") or {}
    if not rule and allow_no_rule:
        return None
    rule_id = rule.get("id")
    if rule_id is None:
        raise AlertCostError(f"a {detector} match has no rule.id")
    labels = document.get("labels") or {}
    if kind == "wazuh":
        level = (document.get("event") or {}).get("severity")
        raw_level = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        if type(level) is not int or level != raw_level or level not in WAZUH_LEVELS:
            raise AlertCostError(f"Wazuh rule {rule_id} has inconsistent native level")
        native = {"level": level}
    elif kind == "sigma":
        level = labels.get("level")
        if level not in LEVELS:
            raise AlertCostError(f"Sigma rule {rule_id} has no native severity category")
        native = {"level": level}
    elif kind == "suricata":
        priority = (document.get("event") or {}).get("severity")
        raw_priority = ((document.get("suricata") or {}).get("alert") or {}).get("severity")
        if type(priority) is not int or priority < 1 or priority != raw_priority:
            raise AlertCostError(f"Suricata rule {rule_id} has inconsistent native priority")
        native = {"level": labels.get("level"), "priority": priority}
    else:
        raise AlertCostError(f"rule set {detector} has unknown kind {kind!r}")
    if kind == "suricata":
        sensor = labels.get("sensor")
    else:
        host = (document.get("agent") or document.get("host") or {}).get("name")
        sensor = score.sensor_id(WAZUH_AGENT, str(host)) if host else None
    if not isinstance(sensor, str) or not sensor:
        raise AlertCostError(f"a {detector} match has no sensor identity")
    return {
        "detector": detector,
        "rule": str(rule_id),
        "sensor": sensor,
        "origin": labels.get("origin"),
        "job": labels.get("job"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
        **native,
    }


def _spec(manifest: dict) -> tuple[tuple[Defense, ...], dict[str, str]]:
    text = (manifest.get("spec") or {}).get("text")
    document = range_spec.read(text) if isinstance(text, str) else None
    if not isinstance(document, dict):
        raise AlertCostError("manifest spec.text is not a range spec")
    raw_sets, raw_defenses = document.get("rule_sets"), document.get("defenses")
    if not isinstance(raw_sets, dict) or not isinstance(raw_defenses, list):
        raise AlertCostError("the recorded spec has no rule sets and defenses")
    kinds = {WAZUH_RULES: "wazuh"}
    for name, entry in raw_sets.items():
        kind = entry.get("kind") if isinstance(entry, dict) else None
        if not isinstance(name, str) or kind not in ("sigma", "suricata"):
            raise AlertCostError("the recorded spec has an invalid rule set")
        kinds[name] = kind
    defenses = []
    for entry in raw_defenses:
        if not isinstance(entry, dict):
            raise AlertCostError("the recorded spec has an invalid defense")
        try:
            defenses.append(
                Defense(
                    str(entry["id"]),
                    str(entry["name"]),
                    tuple(entry["sensors"]),
                    tuple(entry["rules"]),
                )
            )
        except (KeyError, TypeError) as error:
            raise AlertCostError("the recorded spec has an incomplete defense") from error
    if tuple(defense.id for defense in defenses) != DEFENSES:
        raise AlertCostError("the recorded spec does not name the exact five defenses")
    return tuple(defenses), kinds


def _complete_run(root: Path, route: str, source_run: int) -> tuple[dict, dict]:
    manifest, recording = _json(root / "manifest.json"), _json(root / "recording.json")
    expected_url = f"https://github.com/{REPOSITORY}/actions/runs/{source_run}"
    if (
        manifest.get("run_url") != expected_url
        or (recording.get("source") or {}).get("run_url") != expected_url
    ):
        raise AlertCostError(f"the {route} run is not bound to workflow run {source_run}")
    if manifest.get("result") != "sealed" or manifest.get("exit_code") != 0:
        raise AlertCostError(f"the {route} run did not finish sealed with exit code 0")
    teardown = manifest.get("teardown")
    if (
        manifest.get("teardown_complete") is not True
        or not isinstance(teardown, list)
        or not teardown
    ):
        raise AlertCostError(f"the {route} run has no complete teardown")
    if any(
        entry.get("removed") is not True or entry.get("error") is not None for entry in teardown
    ):
        raise AlertCostError(f"the {route} run teardown did not remove every range object")
    path = manifest.get("path") or {}
    steps = path.get("steps")
    if path.get("route") != route or not isinstance(steps, list) or len(steps) != 11:
        raise AlertCostError(f"the {route} run is not its complete 11-step route")
    step_ids = [entry.get("id") for entry in steps if isinstance(entry, dict)]
    if tuple(step_ids) != STEP_IDS[route] or path.get("planned") != step_ids:
        raise AlertCostError(f"the {route} run steps are not the exact planned path")
    if recording.get("id") != manifest.get("run_id") or len(recording.get("steps") or []) != 11:
        raise AlertCostError(f"the {route} recording is not the manifest's complete run")
    activity = manifest.get("activity") or {}
    jobs = activity.get("jobs")
    if not isinstance(jobs, dict) or len(jobs) != 11 or activity.get("minutes") is None:
        raise AlertCostError(f"the {route} run has no complete ordinary day")
    if any(
        not isinstance(entry, dict)
        or not (entry.get("runs") or 0) >= 1
        or not (entry.get("archived runs") or 0) >= 1
        for entry in jobs.values()
    ):
        raise AlertCostError(f"the {route} run has an ordinary job without archived work")
    capture = manifest.get("packet_capture") or {}
    if capture.get("analysed") is not True or capture.get("delivery_gap") is not False:
        raise AlertCostError(f"the {route} run has incomplete packet evidence")
    files = [
        entry
        for host in (capture.get("hosts") or {}).values()
        for entry in ((host.get("files") or {}).values() if isinstance(host, dict) else [])
    ]
    if len(files) != 3:
        raise AlertCostError(f"the {route} run does not retain its three packet captures")
    for entry in files:
        tcpdump = entry.get("tcpdump") or {}
        if (
            entry.get("whole packets") is not True
            or tcpdump.get("captured") != tcpdump.get("received by filter")
            or tcpdump.get("dropped by kernel") != 0
        ):
            raise AlertCostError(f"the {route} run has a packet delivery gap")
    score_result = manifest.get("score") or {}
    judged = score_result.get("defenses")
    if not isinstance(judged, list) or tuple(entry.get("id") for entry in judged) != DEFENSES:
        raise AlertCostError(f"the {route} run was not judged by the exact five defenses")
    if any(
        entry.get("judged") is not True or (entry.get("ordinary") or {}).get("scored") is not True
        for entry in judged
    ):
        raise AlertCostError(f"the {route} run has an unjudged defense or unscored ordinary day")
    sets = score_result.get("rule sets") or {}
    if not sets or any(entry.get("evaluated") is not True for entry in sets.values()):
        raise AlertCostError(f"the {route} run has an unevaluated retained rule set")
    return manifest, recording


def _native_severity(match: dict, kind: str) -> int | str:
    if kind == "wazuh":
        level = match.get("level")
        if type(level) is not int or level not in WAZUH_LEVELS:
            raise AlertCostError("a Wazuh rule match has no native level from 0 through 16")
        return level
    if kind == "sigma":
        level = match.get("level")
        if level not in LEVELS:
            raise AlertCostError("a Sigma rule match has no native severity category")
        return str(level)
    if kind == "suricata":
        priority = match.get("priority")
        if type(priority) is not int or priority < 1:
            raise AlertCostError("a Suricata rule match has no positive native priority")
        return priority
    raise AlertCostError(f"unknown rule-set kind {kind!r} in alert-cost metrics")


def _match_buckets(matches: list[dict], kind: str, severities: tuple[int | str, ...]) -> list[dict]:
    occurrences: Counter = Counter()
    rules: dict[int | str, set[tuple[str, str]]] = {severity: set() for severity in severities}
    for match in matches:
        severity = _native_severity(match, kind)
        if severity not in rules:
            raise AlertCostError(
                f"native {kind} severity {severity!r} is outside the declared scale"
            )
        occurrences[severity] += 1
        rules[severity].add((str(match.get("detector")), str(match.get("rule"))))
    return [
        {
            "severity": severity,
            "match_occurrences": occurrences[severity],
            "distinct_rules": len(rules[severity]),
        }
        for severity in severities
    ]


def _strictest(matches: list[dict], kind: str) -> int | str:
    values = [_native_severity(match, kind) for match in matches]
    if kind == "suricata":
        return min(values)
    if kind == "sigma":
        return max(values, key=LEVELS.index)
    return max(values)


def _alert_cost(
    defense: Defense,
    matches: list[dict],
    archive_matches: list[dict],
    rule_kinds: dict[str, str],
    path: dict,
    started: set[str],
    ordinary: dict,
) -> dict:
    grouped: dict[str, list[str]] = {}
    for rule_set in defense.rules:
        kind = rule_kinds.get(rule_set)
        if kind not in ("wazuh", "sigma", "suricata"):
            raise AlertCostError(
                f"the judged defense {defense.id} has no native scale for {rule_set}"
            )
        detector = score.detector_id(rule_set)
        grouped.setdefault(kind, [])
        if detector not in grouped[kind]:
            grouped[kind].append(detector)

    by_detector: dict[str, list[dict]] = {}
    for match in matches:
        by_detector.setdefault(str(match.get("detector")), []).append(match)
    archive_by_detector: dict[str, list[dict]] = {}
    for match in archive_matches:
        archive_by_detector.setdefault(str(match.get("detector")), []).append(match)

    scales = []
    scale_matches: dict[str, list[dict]] = {}
    for kind, detectors in grouped.items():
        selected = [match for detector in detectors for match in by_detector.get(detector, [])]
        if kind == "wazuh":
            retained = [
                match for detector in detectors for match in archive_by_detector.get(detector, [])
            ]
            scale = {
                "id": "wazuh",
                "kind": kind,
                "native_severity": "level",
                "strictness": "higher_is_stricter",
                "detectors": detectors,
                "rule_matches": _match_buckets(
                    [match for match in retained if match.get("origin") == ORDINARY],
                    kind,
                    WAZUH_LEVELS,
                ),
                "emitted_alerts": {
                    "floor": WAZUH_EMISSION_FLOOR,
                    "below_floor": {
                        "status": "not_emitted",
                        "severities": list(range(WAZUH_EMISSION_FLOOR)),
                    },
                    "buckets": _match_buckets(
                        [match for match in selected if match.get("origin") == ORDINARY],
                        kind,
                        tuple(range(WAZUH_EMISSION_FLOOR, len(WAZUH_LEVELS))),
                    ),
                },
            }
            scale_matches[kind] = retained
        elif kind == "sigma":
            scale = {
                "id": "sigma",
                "kind": kind,
                "native_severity": "category",
                "strictness": "higher_is_stricter",
                "detectors": detectors,
                "rule_matches": _match_buckets(
                    [match for match in selected if match.get("origin") == ORDINARY],
                    kind,
                    LEVELS,
                ),
            }
            scale_matches[kind] = selected
        else:
            observed = {_native_severity(match, kind) for match in selected}
            severities = tuple(sorted(set(SURICATA_PRIORITIES) | observed))
            scale = {
                "id": "suricata",
                "kind": kind,
                "native_severity": "priority",
                "strictness": "lower_is_stricter",
                "detectors": detectors,
                "rule_matches": _match_buckets(
                    [match for match in selected if match.get("origin") == ORDINARY],
                    kind,
                    severities,
                ),
            }
            scale_matches[kind] = selected
        scales.append(scale)

    step_costs = []
    for record in path.get("steps") or []:
        step_id = record["id"]
        thresholds = []
        for scale in scales:
            kind = scale["kind"]
            on_step = [
                match
                for match in scale_matches[kind]
                if match.get("origin") == STEP
                and match.get("step") == step_id
                and match.get("tied_by") in COUNTED_TIES
            ]
            if step_id not in started:
                status, strictest = "not_started", None
            elif not on_step:
                status, strictest = "no_match", None
            else:
                status, strictest = "matched", _strictest(on_step, kind)
            thresholds.append(
                {
                    "id": scale["id"],
                    "status": status,
                    "strictest_native_cutoff": strictest,
                }
            )
        step_costs.append({"id": step_id, "scales": thresholds})

    scored = ordinary.get("scored") is True
    return {
        "version": ALERT_COST_VERSION,
        "ordinary": {
            "status": "scored" if scored else "not_scored",
            "not_scored": None if scored else ordinary.get("not scored"),
            "scales": scales,
        },
        "steps": step_costs,
    }


def _checked_cost(defense: Defense, made: dict, step_ids: tuple[str, ...]) -> dict:
    ordinary = made.get("ordinary") or {}
    scales = ordinary.get("scales")
    if ordinary.get("status") != "scored" or ordinary.get("not_scored") is not None:
        raise AlertCostError(f"the {defense.id} ordinary alert cost is not scored")
    if (
        not isinstance(scales, list)
        or tuple(scale.get("id") for scale in scales) != SCALES[defense.id]
    ):
        raise AlertCostError(f"the {defense.id} alert cost is missing a native scale")
    for scale in scales:
        buckets = scale.get("rule_matches")
        if not isinstance(buckets, list) or not buckets:
            raise AlertCostError(f"the {defense.id} {scale['id']} scale has no severity buckets")
        if any(
            set(bucket) != {"severity", "match_occurrences", "distinct_rules"}
            or type(bucket["match_occurrences"]) is not int
            or type(bucket["distinct_rules"]) is not int
            for bucket in buckets
        ):
            raise AlertCostError(f"the {defense.id} {scale['id']} buckets are incomplete")
        if scale["id"] == "wazuh":
            emitted = scale.get("emitted_alerts") or {}
            if emitted.get("floor") != WAZUH_EMISSION_FLOOR or any(
                bucket.get("severity", -1) < WAZUH_EMISSION_FLOOR
                for bucket in emitted.get("buckets") or []
            ):
                raise AlertCostError("the Wazuh scale does not separate archive-only matches")
            if sum(bucket["match_occurrences"] for bucket in buckets) < 1:
                raise AlertCostError("the Wazuh archive scale has no retained rule match")
    steps = made.get("steps")
    if not isinstance(steps, list) or tuple(step.get("id") for step in steps) != step_ids:
        raise AlertCostError(f"the {defense.id} alert cost is missing a path step")
    for step in steps:
        thresholds = step.get("scales")
        if (
            not isinstance(thresholds, list)
            or tuple(item.get("id") for item in thresholds) != SCALES[defense.id]
        ):
            raise AlertCostError(
                f"the {defense.id} {step.get('id')} threshold is missing a native scale"
            )
        for threshold in thresholds:
            status, cutoff = threshold.get("status"), threshold.get("strictest_native_cutoff")
            if status not in ("matched", "no_match") or (status == "no_match") != (cutoff is None):
                raise AlertCostError(f"the {defense.id} {step['id']} threshold is incomplete")
    return made


def route_result(artifact: Artifact, source_run: int) -> dict:
    root, route = artifact.folder, artifact.route
    manifest, _ = _complete_run(root, route, source_run)
    defenses, kinds = _spec(manifest)
    score_defenses = {entry["id"]: entry for entry in manifest["score"]["defenses"]}
    matches: dict[str, list[dict]] = {}
    live = []
    for document in _documents(root / score.ALERTS_FILE):
        match = _native_match(document, score.PINNED, "wazuh")
        if match is not None:
            live.append(match)
    matches[score.PINNED] = live
    archive = []
    for document in _documents(root / score.EVENTS_FILE):
        match = _native_match(document, score.PINNED, "wazuh", allow_no_rule=True)
        if match is not None:
            archive.append(match)
    if not archive:
        raise AlertCostError(f"the {route} run has no native Wazuh archive rule matches")
    for name, kind in kinds.items():
        if name == WAZUH_RULES:
            continue
        matches[name] = [
            match
            for document in _documents(root / score.MATCHES_FILE.format(name))
            if (match := _native_match(document, name, kind)) is not None
        ]
    agents = (manifest.get("defense") or {}).get("agents") or []
    capture_hosts = sorted((manifest.get("packet_capture") or {}).get("hosts") or {})
    started = {entry["id"] for entry in manifest["path"]["steps"]}
    made = []
    for defense in defenses:
        watched = {
            score.sensor_id(kind, host)
            for kind in defense.sensors
            for host in (
                agents if kind == WAZUH_AGENT else capture_hosts if kind == PACKET_CAPTURE else []
            )
        }
        detectors = {score.detector_id(rule) for rule in defense.rules}
        mine = [
            match
            for detector in detectors
            for match in matches.get(detector, [])
            if match["sensor"] in watched
        ]
        archive_mine = [match for match in archive if match["sensor"] in watched]
        cost = _alert_cost(
            defense,
            mine,
            archive_mine,
            kinds,
            manifest["path"],
            started,
            score_defenses[defense.id]["ordinary"],
        )
        made.append(
            {
                "id": defense.id,
                "name": defense.name,
                "alert_cost": _checked_cost(defense, cost, STEP_IDS[route]),
            }
        )
    jobs = (manifest.get("activity") or {}).get("jobs") or {}
    return {
        "route": route,
        "run_id": manifest["run_id"],
        "ordinary": {
            "minutes": manifest["activity"]["minutes"],
            "job_runs": sum(entry["runs"] for entry in jobs.values()),
            "archived_job_runs": sum(entry["archived runs"] for entry in jobs.values()),
        },
        "defenses": made,
    }


def result(artifacts: tuple[Artifact, ...], source_run: int, source_head: str) -> dict:
    if tuple(artifact.route for artifact in artifacts) != ROUTES:
        raise AlertCostError("the result needs the SSH route followed by the shop route")
    if COMMIT.fullmatch(source_head) is None:
        raise AlertCostError("the source workflow has no exact 40-character head commit")
    for artifact in artifacts:
        if artifact.artifact_id < 1 or SHA256.fullmatch(artifact.digest) is None:
            raise AlertCostError(f"the {artifact.route} artifact has no API id and SHA-256 digest")
    routes = [route_result(artifact, source_run) for artifact in artifacts]
    sources = []
    for artifact in artifacts:
        manifest = artifact.folder / "manifest.json"
        recording = artifact.folder / "recording.json"
        sources.append(
            {
                "route": artifact.route,
                "artifact": {
                    "id": artifact.artifact_id,
                    "name": f"range-one-{artifact.route}-run",
                    "api_digest": artifact.digest,
                },
                "manifest_sha256": _sha256(manifest),
                "recording_sha256": _sha256(recording),
            }
        )
    return {
        "schema": SCHEMA,
        "source": {
            "repository": REPOSITORY,
            "workflow_run": source_run,
            "workflow_head": source_head,
            "workflow_conclusion": "success",
            "artifacts": sources,
        },
        "routes": routes,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--ssh", type=Path, required=True)
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--ssh-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--ssh-artifact-digest", required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    parser.add_argument("--out", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    artifacts = (
        Artifact("ssh", arguments.ssh_artifact_id, arguments.ssh_artifact_digest, arguments.ssh),
        Artifact(
            "shop", arguments.shop_artifact_id, arguments.shop_artifact_digest, arguments.shop
        ),
    )
    try:
        made = result(artifacts, arguments.source_run, arguments.source_head)
        if arguments.out.is_symlink():
            raise AlertCostError("the output is a symbolic link")
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps(made, indent=2) + "\n", encoding="utf-8")
    except (AlertCostError, OSError) as error:
        raise SystemExit(f"alert-cost result: {error}") from error
    print(f"wrote {arguments.out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
