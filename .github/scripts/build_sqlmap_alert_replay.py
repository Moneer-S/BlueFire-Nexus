#!/usr/bin/env python3
"""Build a paired sqlmap alert replay from one retained shop run."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from copy import deepcopy
from pathlib import Path

SCHEMA = "bluefire.sqlmap-alert-replay/1"
BASELINE_SCHEMA = "bluefire.alert-cost-result/1"
REPOSITORY = "Moneer-S/BlueFire-Nexus"
DEFENSE_IDS = (
    "wazuh-stock",
    "sigma-public",
    "packets-et-open",
    "ai-tool-packs",
    "ordered-credential",
)
HOST_SENSORS = ("wazuh-agent-web", "wazuh-agent-db", "wazuh-agent-build")
PACKET_SENSORS = ("packet-capture-web",)
KNOWN_SENSORS = HOST_SENSORS + PACKET_SENSORS + ("wazuh-agent-manager",)
COUNTED_TIES = ("session", "account", "address", "content")
LEVELS = ("informational", "low", "medium", "high", "critical")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

STREAMS = {
    "wazuh": ("alerts.ecs.ndjson", "wazuh"),
    "sigma": ("alerts.sigma.ecs.ndjson", "sigma"),
    "et-open": ("alerts.et-open.ecs.ndjson", "suricata"),
    "aipt-sigma": ("alerts.aipt-sigma.ecs.ndjson", "sigma"),
    "aipt-suricata": ("alerts.aipt-suricata.ecs.ndjson", "suricata"),
    "agentic-sigma": ("alerts.agentic-sigma.ecs.ndjson", "sigma"),
    "agentic-suricata": ("alerts.agentic-suricata.ecs.ndjson", "suricata"),
    "ordered-credential": ("alerts.ordered-credential.ecs.ndjson", "sigma"),
}
DEFENSES = (
    {
        "id": "wazuh-stock",
        "sensors": HOST_SENSORS,
        "scales": (("wazuh", "wazuh", ("wazuh",)),),
    },
    {
        "id": "sigma-public",
        "sensors": HOST_SENSORS,
        "scales": (("sigma", "sigma", ("sigma",)),),
    },
    {
        "id": "packets-et-open",
        "sensors": PACKET_SENSORS,
        "scales": (("suricata", "suricata", ("et-open",)),),
    },
    {
        "id": "ai-tool-packs",
        "sensors": HOST_SENSORS + PACKET_SENSORS,
        "scales": (
            ("sigma", "sigma", ("aipt-sigma", "agentic-sigma")),
            ("suricata", "suricata", ("aipt-suricata", "agentic-suricata")),
        ),
    },
    {
        "id": "ordered-credential",
        "sensors": HOST_SENSORS,
        "scales": (("sigma", "sigma", ("ordered-credential",)),),
    },
)

CANDIDATE_ID = "5513deaf-f49a-46c2-a6c8-3f111b5cb453"
CANDIDATE_TITLE = "SQL Injection Strings In URI"
CANDIDATE_AUTHOR = (
    "Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)"
)
CANDIDATE_REPOSITORY = "SigmaHQ/sigma"
CANDIDATE_COMMIT = "552f3fee420ef232a8e5790c4fae591847e32347"
CANDIDATE_PATH = "rules/web/webserver_generic/web_sql_injection_in_access_logs.yml"
CANDIDATE_SHA256 = "47fb81be3fa4b09addf9ee97cd1053c3d9007d9080e343ed0e83c4eb356a6e2e"
CANDIDATE_LICENSE = "Detection Rule License 1.1"
CANDIDATE_REFERENCE = (
    f"https://github.com/{CANDIDATE_REPOSITORY}/blob/{CANDIDATE_COMMIT}/{CANDIDATE_PATH}"
)


class ReplayError(ValueError):
    """The retained inputs do not prove the paired replay result."""


def _sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ReplayError(f"{path.name} is not a regular retained file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _text(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ReplayError(f"{path.name} is not a regular retained file")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ReplayError(f"{path.name} is not readable UTF-8: {error}") from error


def _json(path: Path) -> dict:
    try:
        value = json.loads(_text(path))
    except json.JSONDecodeError as error:
        raise ReplayError(f"{path.name} is not readable JSON: {error}") from error
    if not isinstance(value, dict):
        raise ReplayError(f"{path.name} is not a JSON object")
    return value


def _documents(path: Path) -> list[dict]:
    values = []
    try:
        for number, line in enumerate(_text(path).splitlines(), 1):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ReplayError(f"{path.name}:{number} is not a JSON object")
            values.append(value)
    except json.JSONDecodeError as error:
        raise ReplayError(f"{path.name} is not readable NDJSON: {error}") from error
    return values


def _baseline_shop(
    baseline: dict,
    source_run: int,
    source_head: str,
    artifact_id: int,
    artifact_digest: str,
    manifest_sha256: str,
    recording_sha256: str,
) -> dict:
    source = baseline.get("source") or {}
    if (
        baseline.get("schema") != BASELINE_SCHEMA
        or source.get("repository") != REPOSITORY
        or source.get("workflow_run") != source_run
        or source.get("workflow_head") != source_head
        or source.get("workflow_conclusion") != "success"
    ):
        raise ReplayError("the tracked alert-cost baseline does not name the retained source")
    artifacts = source.get("artifacts")
    routes = baseline.get("routes")
    if not isinstance(artifacts, list) or not isinstance(routes, list):
        raise ReplayError("the tracked alert-cost baseline has no routes and artifacts")
    source_shop = next(
        (entry for entry in artifacts if isinstance(entry, dict) and entry.get("route") == "shop"),
        None,
    )
    route_shop = next(
        (entry for entry in routes if isinstance(entry, dict) and entry.get("route") == "shop"),
        None,
    )
    if (
        not isinstance(source_shop, dict)
        or not isinstance(route_shop, dict)
        or source_shop.get("artifact")
        != {
            "id": artifact_id,
            "name": "range-one-shop-run",
            "api_digest": artifact_digest,
        }
        or source_shop.get("manifest_sha256") != manifest_sha256
        or source_shop.get("recording_sha256") != recording_sha256
        or tuple(entry.get("id") for entry in route_shop.get("defenses") or []) != DEFENSE_IDS
    ):
        raise ReplayError("the tracked shop baseline differs from the retained artifact")
    return route_shop


def _source_run(root: Path, source_run: int) -> tuple[dict, dict, dict]:
    manifest = _json(root / "manifest.json")
    recording = _json(root / "recording.json")
    expected_url = f"https://github.com/{REPOSITORY}/actions/runs/{source_run}"
    path = manifest.get("path") or {}
    steps = path.get("steps")
    if (
        manifest.get("run_url") != expected_url
        or (recording.get("source") or {}).get("run_url") != expected_url
        or manifest.get("result") != "sealed"
        or manifest.get("exit_code") != 0
        or manifest.get("teardown_complete") is not True
        or path.get("route") != "shop"
        or not isinstance(steps, list)
        or len(steps) != 11
    ):
        raise ReplayError("the retained input is not one complete sealed shop run")
    step = next((entry for entry in steps if entry.get("id") == "t01"), None)
    recorded_step = next(
        (entry for entry in recording.get("steps") or [] if entry.get("id") == "t01"), None
    )
    if (
        not isinstance(step, dict)
        or step.get("tool") != "sqlmap"
        or step.get("happened") != "took effect"
        or not isinstance(recorded_step, dict)
        or recorded_step.get("tool") != {"name": "sqlmap", "version": "1.8.4-1"}
        or recording.get("id") != manifest.get("run_id")
    ):
        raise ReplayError("the retained shop run has no completed published sqlmap step")
    judged = (manifest.get("score") or {}).get("defenses")
    if not isinstance(judged, list) or tuple(entry.get("id") for entry in judged) != DEFENSE_IDS:
        raise ReplayError("the retained shop run was not judged by the exact five defenses")
    return manifest, recording, recorded_step


def _candidate_rule(root: Path) -> dict:
    source = _text(root / "rules" / "sigma" / "SOURCE").strip()
    licence = _text(root / "rules" / "sigma" / "LICENSE")
    rule_path = root / "rules" / "sigma" / CANDIDATE_PATH
    rule = _text(rule_path)
    if source != f"{CANDIDATE_REPOSITORY}@{CANDIDATE_COMMIT}":
        raise ReplayError("the retained Sigma rules do not have the pinned public source")
    if "Detection Rule License (DRL) 1.1" not in licence:
        raise ReplayError("the retained Sigma rules have no Detection Rule License 1.1 notice")
    if _sha256(rule_path) != CANDIDATE_SHA256:
        raise ReplayError("the retained public SQL-injection rule differs from its pinned hash")
    required = (
        f"id: {CANDIDATE_ID}",
        f"title: {CANDIDATE_TITLE}",
        "status: test",
        "level: high",
    )
    if any(line not in rule for line in required):
        raise ReplayError("the retained public SQL-injection rule metadata differs")
    return {
        "id": CANDIDATE_ID,
        "title": CANDIDATE_TITLE,
        "author": CANDIDATE_AUTHOR,
        "repository": CANDIDATE_REPOSITORY,
        "commit": CANDIDATE_COMMIT,
        "path": CANDIDATE_PATH,
        "sha256": CANDIDATE_SHA256,
        "license": CANDIDATE_LICENSE,
        "status": "test",
        "native_severity": "high",
    }


def _match(document: dict, detector: str, kind: str) -> dict:
    rule = document.get("rule") or {}
    labels = document.get("labels") or {}
    rule_id = rule.get("id")
    name = rule.get("name") or rule.get("description")
    if not isinstance(rule_id, (str, int)) or not isinstance(name, str) or not name:
        raise ReplayError(f"a {detector} match has no rule identity")
    if kind == "wazuh":
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        if type(severity) is not int or severity != raw or not 0 <= severity <= 16:
            raise ReplayError(f"Wazuh rule {rule_id} has inconsistent native severity")
    elif kind == "sigma":
        severity = labels.get("level")
        if severity not in LEVELS:
            raise ReplayError(f"Sigma rule {rule_id} has no native severity")
    else:
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("suricata") or {}).get("alert") or {}).get("severity")
        if type(severity) is not int or severity < 1 or severity != raw:
            raise ReplayError(f"Suricata rule {rule_id} has inconsistent native priority")
    if kind == "suricata":
        sensor = labels.get("sensor")
    else:
        host = (document.get("agent") or document.get("host") or {}).get("name")
        sensor = f"wazuh-agent-{host}" if isinstance(host, str) and host else None
    if sensor not in KNOWN_SENSORS:
        raise ReplayError(f"a {detector} match has an unexpected sensor {sensor!r}")
    if detector == "sigma" and str(rule_id) == CANDIDATE_ID:
        if (
            name != CANDIDATE_TITLE
            or rule.get("author") != CANDIDATE_AUTHOR
            or rule.get("reference") != CANDIDATE_REFERENCE
        ):
            raise ReplayError("a candidate match differs from the pinned public rule")
    return {
        "detector": detector,
        "rule": str(rule_id),
        "name": name,
        "sensor": sensor,
        "severity": severity,
        "origin": labels.get("origin"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
    }


def _streams(root: Path) -> dict[str, list[dict]]:
    made = {}
    for detector, (filename, kind) in STREAMS.items():
        made[detector] = [
            _match(document, detector, kind) for document in _documents(root / filename)
        ]
    return made


def _severity_order(kind: str, severity: int | str) -> int:
    if kind == "sigma":
        return LEVELS.index(str(severity))
    return int(severity)


def _bucket(matches: list[dict], kind: str) -> dict:
    occurrences = Counter((match["detector"], match["rule"], match["name"]) for match in matches)
    rules = []
    for identity in sorted(occurrences):
        detector, rule_id, name = identity
        severities = sorted(
            {
                match["severity"]
                for match in matches
                if identity == (match["detector"], match["rule"], match["name"])
            },
            key=lambda value: _severity_order(kind, value),
        )
        rules.append(
            {
                "detector": detector,
                "id": rule_id,
                "name": name,
                "match_occurrences": occurrences[identity],
                "native_severities": severities,
            }
        )
    return {
        "rule_match_occurrences": len(matches),
        "distinct_rules": len(rules),
        "rules": rules,
    }


def _state(defense: dict, streams: dict[str, list[dict]], *, candidate: bool = False) -> dict:
    watched = set(defense["sensors"])
    step_scales = []
    ordinary_scales = []
    for scale_id, kind, detectors in defense["scales"]:
        selected = [
            match
            for detector in detectors
            for match in streams[detector]
            if match["sensor"] in watched
        ]
        if candidate and defense["id"] == "ordered-credential":
            selected += [
                match
                for match in streams["sigma"]
                if match["sensor"] in watched and match["rule"] == CANDIDATE_ID
            ]
        on_step = [
            match
            for match in selected
            if match["origin"] == "step"
            and match["step"] == "t01"
            and match["tied_by"] in COUNTED_TIES
        ]
        ordinary = [match for match in selected if match["origin"] == "ordinary"]
        step_scales.append({"id": scale_id, "kind": kind, **_bucket(on_step, kind)})
        ordinary_scales.append({"id": scale_id, "kind": kind, **_bucket(ordinary, kind)})
    return {
        "step": {
            "id": "t01",
            "matched": any(scale["rule_match_occurrences"] for scale in step_scales),
            "scales": step_scales,
        },
        "ordinary": {"scales": ordinary_scales},
    }


def _delta(before: dict, after: dict, rule_files: int) -> dict:
    made = {"rule_files_added": rule_files}
    for context in ("step", "ordinary"):
        before_scales = {entry["id"]: entry for entry in before[context]["scales"]}
        after_scales = {entry["id"]: entry for entry in after[context]["scales"]}
        made[context] = [
            {
                "id": scale_id,
                "additional_rule_match_occurrences": after_scales[scale_id][
                    "rule_match_occurrences"
                ]
                - before_scale["rule_match_occurrences"],
                "additional_distinct_rules": after_scales[scale_id]["distinct_rules"]
                - before_scale["distinct_rules"],
            }
            for scale_id, before_scale in before_scales.items()
        ]
    return made


def result(
    root: Path,
    baseline_path: Path,
    source_run: int,
    source_head: str,
    artifact_id: int,
    artifact_digest: str,
) -> dict:
    if source_run < 1 or artifact_id < 1:
        raise ReplayError("the retained source has no positive run and artifact ids")
    if COMMIT.fullmatch(source_head) is None or DIGEST.fullmatch(artifact_digest) is None:
        raise ReplayError("the retained source has no exact commit and artifact digest")
    manifest_sha256 = _sha256(root / "manifest.json")
    recording_sha256 = _sha256(root / "recording.json")
    manifest, _, recorded_step = _source_run(root, source_run)
    route = _baseline_shop(
        _json(baseline_path),
        source_run,
        source_head,
        artifact_id,
        artifact_digest,
        manifest_sha256,
        recording_sha256,
    )
    candidate_rule = _candidate_rule(root)
    streams = _streams(root)
    names = {entry["id"]: entry["name"] for entry in route["defenses"]}
    defenses = []
    for defense in DEFENSES:
        before = _state(defense, streams)
        if defense["id"] == "ordered-credential":
            after = _state(defense, streams, candidate=True)
            change = {
                "status": "applied",
                "kind": "one_public_rule",
                "rule": candidate_rule,
            }
            rule_files = 1
        else:
            after = deepcopy(before)
            change = {
                "status": "not_needed",
                "kind": "stock",
                "reason": "The stock defense already has a rule match tied to t01.",
            }
            rule_files = 0
        defenses.append(
            {
                "id": defense["id"],
                "name": names[defense["id"]],
                "change": change,
                "before": before,
                "after": after,
                "delta": _delta(before, after, rule_files),
            }
        )
    if any(not entry["before"]["step"]["matched"] for entry in defenses[:4]):
        raise ReplayError("one of the four stock defenses does not match t01")
    ordered = defenses[4]
    if ordered["before"]["step"]["matched"] or not ordered["after"]["step"]["matched"]:
        raise ReplayError("the public rule does not turn ordered-credential into a t01 match")
    if any(
        scale["additional_rule_match_occurrences"] != 0 for scale in ordered["delta"]["ordinary"]
    ):
        raise ReplayError("the public rule adds an ordinary-day match in the retained run")
    activity = route.get("ordinary") or {}
    return {
        "schema": SCHEMA,
        "source": {
            "repository": REPOSITORY,
            "workflow_run": source_run,
            "workflow_head": source_head,
            "artifact": {
                "id": artifact_id,
                "name": "range-one-shop-run",
                "api_digest": artifact_digest,
            },
            "manifest_sha256": manifest_sha256,
            "recording_sha256": recording_sha256,
            "run_id": manifest["run_id"],
            "same_retained_input": True,
            "ordinary": activity,
            "step": {
                "id": "t01",
                "title": recorded_step["title"],
                "tool": recorded_step["tool"],
            },
        },
        "defenses": defenses,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    parser.add_argument("--out", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        made = result(
            arguments.shop,
            arguments.baseline,
            arguments.source_run,
            arguments.source_head,
            arguments.shop_artifact_id,
            arguments.shop_artifact_digest,
        )
        if arguments.out.is_symlink():
            raise ReplayError("the output is a symbolic link")
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps(made, indent=2) + "\n", encoding="utf-8")
    except (OSError, ReplayError) as error:
        raise SystemExit(f"sqlmap alert replay: {error}") from error
    print(f"wrote {arguments.out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
