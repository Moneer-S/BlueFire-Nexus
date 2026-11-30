#!/usr/bin/env python3
"""Independently derive and verify the two retained alert-cost results."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

SCHEMA = "bluefire.alert-cost-result/1"
COST_VERSION = "bluefire.alert-costs/1"
REPOSITORY = "Moneer-S/BlueFire-Nexus"
LEVELS = ("informational", "low", "medium", "high", "critical")
WAZUH_LEVELS = tuple(range(17))
PRIORITIES = (1, 2, 3)
COUNTED_TIES = ("session", "account", "address", "content")
ORIGINS = ("engine", "cleanup", "ordinary", "step", "unattributed")
STEPS = {
    "ssh": ("s01", "s02", "s03", "s04", "s05a", "s05b", "s06", "s07", "s08", "s09", "s10"),
    "shop": ("t01", "t02", "t03", "t04", "t05a", "t05b", "t06", "t07", "t08", "t09", "t10"),
}
HOST_SENSORS = ("wazuh-agent-web", "wazuh-agent-db", "wazuh-agent-build")
PACKET_SENSORS = ("packet-capture-web",)
KNOWN_SENSORS = HOST_SENSORS + PACKET_SENSORS + ("wazuh-agent-manager",)
DEFENSES = (
    {
        "id": "wazuh-stock",
        "sensors": HOST_SENSORS,
        "rules": ("wazuh",),
        "scales": (("wazuh", ("pinned",)),),
    },
    {
        "id": "sigma-public",
        "sensors": HOST_SENSORS,
        "rules": ("sigma",),
        "scales": (("sigma", ("sigma",)),),
    },
    {
        "id": "packets-et-open",
        "sensors": PACKET_SENSORS,
        "rules": ("et-open",),
        "scales": (("suricata", ("et-open",)),),
    },
    {
        "id": "ai-tool-packs",
        "sensors": HOST_SENSORS + PACKET_SENSORS,
        "rules": ("aipt-sigma", "aipt-suricata", "agentic-sigma", "agentic-suricata"),
        "scales": (
            ("sigma", ("aipt-sigma", "agentic-sigma")),
            ("suricata", ("aipt-suricata", "agentic-suricata")),
        ),
    },
    {
        "id": "ordered-credential",
        "sensors": HOST_SENSORS,
        "rules": ("ordered-credential",),
        "scales": (("sigma", ("ordered-credential",)),),
    },
)
KINDS = {
    "pinned": "wazuh",
    "sigma": "sigma",
    "et-open": "suricata",
    "aipt-sigma": "sigma",
    "aipt-suricata": "suricata",
    "agentic-sigma": "sigma",
    "agentic-suricata": "suricata",
    "ordered-credential": "sigma",
}
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class VerificationError(ValueError):
    """The result does not follow from the retained raw evidence."""


def _json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path} is not a regular retained file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable JSON: {error}") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{path.name} is not a JSON object")
    return value


def _documents(path: Path) -> list[dict]:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path} is not a regular retained file")
    values = []
    try:
        with path.open(encoding="utf-8") as source:
            for number, text in enumerate(source, 1):
                if not text.strip():
                    continue
                value = json.loads(text)
                if not isinstance(value, dict):
                    raise VerificationError(f"{path.name}:{number} is not a JSON object")
                values.append(value)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable NDJSON: {error}") from error
    return values


def _match(document: dict, detector: str, *, allow_ruleless: bool = False) -> dict | None:
    kind = KINDS[detector]
    rule = document.get("rule") or {}
    if not rule and allow_ruleless:
        return None
    rule_id = rule.get("id")
    if rule_id is None:
        raise VerificationError(f"a {detector} match has no rule.id")
    labels = document.get("labels") or {}
    if not isinstance(labels, dict) or labels.get("origin") not in ORIGINS:
        raise VerificationError(f"a {detector} match has no valid origin")
    if kind == "wazuh":
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        if type(severity) is not int or severity not in WAZUH_LEVELS or severity != raw:
            raise VerificationError(f"Wazuh rule {rule_id} has inconsistent native level")
        host = (document.get("agent") or document.get("host") or {}).get("name")
        sensor = f"wazuh-agent-{host}" if isinstance(host, str) and host else None
    elif kind == "sigma":
        severity = labels.get("level")
        if severity not in LEVELS:
            raise VerificationError(f"Sigma rule {rule_id} has no native severity category")
        host = (document.get("agent") or document.get("host") or {}).get("name")
        sensor = f"wazuh-agent-{host}" if isinstance(host, str) and host else None
    else:
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("suricata") or {}).get("alert") or {}).get("severity")
        if type(severity) is not int or severity < 1 or severity != raw:
            raise VerificationError(f"Suricata rule {rule_id} has inconsistent native priority")
        sensor = labels.get("sensor")
    if sensor not in KNOWN_SENSORS:
        raise VerificationError(f"a {detector} match has an unexpected sensor {sensor!r}")
    return {
        "detector": detector,
        "rule": str(rule_id),
        "sensor": sensor,
        "severity": severity,
        "origin": labels["origin"],
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
    }


def _streams(root: Path) -> tuple[dict[str, list[dict]], list[dict]]:
    streams = {
        "pinned": [
            match
            for document in _documents(root / "alerts.ecs.ndjson")
            if (match := _match(document, "pinned")) is not None
        ]
    }
    archive = [
        match
        for document in _documents(root / "events.ecs.ndjson")
        if (match := _match(document, "pinned", allow_ruleless=True)) is not None
    ]
    if not archive:
        raise VerificationError("the retained Wazuh archive has no native rule matches")
    for detector in tuple(KINDS)[1:]:
        streams[detector] = [
            match
            for document in _documents(root / f"alerts.{detector}.ecs.ndjson")
            if (match := _match(document, detector)) is not None
        ]
    return streams, archive


def _buckets(matches: list[dict], severities: tuple[int | str, ...]) -> list[dict]:
    occurrences = Counter(match["severity"] for match in matches)
    distinct = {severity: set() for severity in severities}
    for match in matches:
        if match["severity"] not in distinct:
            raise VerificationError(
                f"native severity {match['severity']!r} is outside its declared scale"
            )
        distinct[match["severity"]].add((match["detector"], match["rule"]))
    return [
        {
            "severity": severity,
            "match_occurrences": occurrences[severity],
            "distinct_rules": len(distinct[severity]),
        }
        for severity in severities
    ]


def _strictest(kind: str, matches: list[dict]) -> int | str:
    severities = [match["severity"] for match in matches]
    if kind == "suricata":
        return min(severities)
    if kind == "sigma":
        return max(severities, key=LEVELS.index)
    return max(severities)


def _alert_cost(
    defense: dict, streams: dict[str, list[dict]], archive: list[dict], steps: tuple[str, ...]
) -> dict:
    scales = []
    threshold_matches = {}
    watched = set(defense["sensors"])
    for kind, detectors in defense["scales"]:
        selected = [
            match
            for detector in detectors
            for match in streams[detector]
            if match["sensor"] in watched
        ]
        if kind == "wazuh":
            retained = [match for match in archive if match["sensor"] in watched]
            scale = {
                "id": "wazuh",
                "kind": "wazuh",
                "native_severity": "level",
                "strictness": "higher_is_stricter",
                "detectors": list(detectors),
                "rule_matches": _buckets(
                    [match for match in retained if match["origin"] == "ordinary"], WAZUH_LEVELS
                ),
                "emitted_alerts": {
                    "floor": 3,
                    "below_floor": {"status": "not_emitted", "severities": [0, 1, 2]},
                    "buckets": _buckets(
                        [match for match in selected if match["origin"] == "ordinary"],
                        tuple(range(3, 17)),
                    ),
                },
            }
            threshold_matches[kind] = retained
        elif kind == "sigma":
            scale = {
                "id": "sigma",
                "kind": "sigma",
                "native_severity": "category",
                "strictness": "higher_is_stricter",
                "detectors": list(detectors),
                "rule_matches": _buckets(
                    [match for match in selected if match["origin"] == "ordinary"], LEVELS
                ),
            }
            threshold_matches[kind] = selected
        else:
            severities = tuple(sorted(set(PRIORITIES) | {match["severity"] for match in selected}))
            scale = {
                "id": "suricata",
                "kind": "suricata",
                "native_severity": "priority",
                "strictness": "lower_is_stricter",
                "detectors": list(detectors),
                "rule_matches": _buckets(
                    [match for match in selected if match["origin"] == "ordinary"], severities
                ),
            }
            threshold_matches[kind] = selected
        scales.append(scale)
    path = []
    for step in steps:
        thresholds = []
        for kind, _ in defense["scales"]:
            matches = [
                match
                for match in threshold_matches[kind]
                if match["origin"] == "step"
                and match["step"] == step
                and match["tied_by"] in COUNTED_TIES
            ]
            thresholds.append(
                {
                    "id": kind,
                    "status": "matched" if matches else "no_match",
                    "strictest_native_cutoff": _strictest(kind, matches) if matches else None,
                }
            )
        path.append({"id": step, "scales": thresholds})
    return {
        "version": COST_VERSION,
        "ordinary": {"status": "scored", "not_scored": None, "scales": scales},
        "steps": path,
    }


def _source(root: Path, route: str, artifact_id: int, digest: str) -> dict:
    return {
        "route": route,
        "artifact": {"id": artifact_id, "name": f"range-one-{route}-run", "api_digest": digest},
        "manifest_sha256": hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest(),
        "recording_sha256": hashlib.sha256((root / "recording.json").read_bytes()).hexdigest(),
    }


def _route(root: Path, route: str, source_run: int) -> dict:
    manifest, recording = _json(root / "manifest.json"), _json(root / "recording.json")
    run_url = f"https://github.com/{REPOSITORY}/actions/runs/{source_run}"
    if (
        manifest.get("run_url") != run_url
        or (recording.get("source") or {}).get("run_url") != run_url
    ):
        raise VerificationError(f"the {route} evidence is not from workflow run {source_run}")
    if manifest.get("result") != "sealed" or manifest.get("exit_code") != 0:
        raise VerificationError(f"the {route} evidence is not a sealed successful run")
    path = manifest.get("path") or {}
    step_ids = tuple(step.get("id") for step in path.get("steps") or [] if isinstance(step, dict))
    if (
        path.get("route") != route
        or step_ids != STEPS[route]
        or tuple(path.get("planned") or ()) != step_ids
    ):
        raise VerificationError(f"the {route} evidence is not the exact complete path")
    judged = (manifest.get("score") or {}).get("defenses")
    if not isinstance(judged, list) or len(judged) != len(DEFENSES):
        raise VerificationError(f"the {route} evidence does not contain five judged defenses")
    names = {}
    for found, expected in zip(judged, DEFENSES, strict=True):
        if (
            not isinstance(found, dict)
            or found.get("id") != expected["id"]
            or tuple(found.get("sensors") or ()) != expected["sensors"]
            or tuple(found.get("rules") or ()) != expected["rules"]
            or found.get("judged") is not True
            or (found.get("ordinary") or {}).get("scored") is not True
        ):
            raise VerificationError(f"the {route} {expected['id']} defense is incomplete")
        names[expected["id"]] = found.get("name")
    streams, archive = _streams(root)
    defenses = [
        {
            "id": defense["id"],
            "name": names[defense["id"]],
            "alert_cost": _alert_cost(defense, streams, archive, step_ids),
        }
        for defense in DEFENSES
    ]
    jobs = (manifest.get("activity") or {}).get("jobs")
    if not isinstance(jobs, dict) or len(jobs) != 11:
        raise VerificationError(f"the {route} ordinary activity is incomplete")
    try:
        ordinary = {
            "minutes": manifest["activity"]["minutes"],
            "job_runs": sum(job["runs"] for job in jobs.values()),
            "archived_job_runs": sum(job["archived runs"] for job in jobs.values()),
        }
    except (KeyError, TypeError) as error:
        raise VerificationError(f"the {route} ordinary activity has no exact counts") from error
    return {
        "route": route,
        "run_id": manifest["run_id"],
        "ordinary": ordinary,
        "defenses": defenses,
    }


def _first_difference(expected: object, found: object, path: str = "result") -> str:
    if type(expected) is not type(found):
        return f"{path} has type {type(found).__name__}, expected {type(expected).__name__}"
    if isinstance(expected, dict):
        if expected.keys() != found.keys():
            return f"{path} keys differ: found {sorted(found)}, expected {sorted(expected)}"
        for key in expected:
            if expected[key] != found[key]:
                return _first_difference(expected[key], found[key], f"{path}.{key}")
    elif isinstance(expected, list):
        if len(expected) != len(found):
            return f"{path} has {len(found)} entries, expected {len(expected)}"
        for number, (left, right) in enumerate(zip(expected, found, strict=True)):
            if left != right:
                return _first_difference(left, right, f"{path}[{number}]")
    return f"{path} is {found!r}, expected {expected!r}"


def verify(
    result_path: Path,
    source_run: int,
    source_head: str,
    ssh: Path,
    shop: Path,
    ssh_artifact_id: int,
    shop_artifact_id: int,
    ssh_digest: str,
    shop_digest: str,
) -> None:
    if COMMIT.fullmatch(source_head) is None:
        raise VerificationError("the workflow head is not an exact commit")
    if (
        ssh_artifact_id < 1
        or shop_artifact_id < 1
        or DIGEST.fullmatch(ssh_digest) is None
        or DIGEST.fullmatch(shop_digest) is None
    ):
        raise VerificationError("the artifacts do not have exact API ids and digests")
    found = _json(result_path)
    expected = {
        "schema": SCHEMA,
        "source": {
            "repository": REPOSITORY,
            "workflow_run": source_run,
            "workflow_head": source_head,
            "workflow_conclusion": "success",
            "artifacts": [
                _source(ssh, "ssh", ssh_artifact_id, ssh_digest),
                _source(shop, "shop", shop_artifact_id, shop_digest),
            ],
        },
        "routes": [_route(ssh, "ssh", source_run), _route(shop, "shop", source_run)],
    }
    if found != expected:
        raise VerificationError(_first_difference(expected, found))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--ssh", type=Path, required=True)
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--ssh-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--ssh-artifact-digest", required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        verify(
            arguments.result,
            arguments.source_run,
            arguments.source_head,
            arguments.ssh,
            arguments.shop,
            arguments.ssh_artifact_id,
            arguments.shop_artifact_id,
            arguments.ssh_artifact_digest,
            arguments.shop_artifact_digest,
        )
    except (OSError, VerificationError) as error:
        raise SystemExit(f"alert-cost verification: {error}") from error
    print(f"verified {arguments.result.name} from both retained routes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
