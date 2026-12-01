#!/usr/bin/env python3
"""Independently verify a paired sqlmap alert replay against retained evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

SCHEMA = "bluefire.sqlmap-alert-replay/1"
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
LEVELS = ("informational", "low", "medium", "high", "critical")
COUNTED_TIES = ("session", "account", "address", "content")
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
    ("wazuh-stock", HOST_SENSORS, (("wazuh", "wazuh", ("wazuh",)),)),
    ("sigma-public", HOST_SENSORS, (("sigma", "sigma", ("sigma",)),)),
    (
        "packets-et-open",
        PACKET_SENSORS,
        (("suricata", "suricata", ("et-open",)),),
    ),
    (
        "ai-tool-packs",
        HOST_SENSORS + PACKET_SENSORS,
        (
            ("sigma", "sigma", ("aipt-sigma", "agentic-sigma")),
            ("suricata", "suricata", ("aipt-suricata", "agentic-suricata")),
        ),
    ),
    (
        "ordered-credential",
        HOST_SENSORS,
        (("sigma", "sigma", ("ordered-credential",)),),
    ),
)
CANDIDATE = {
    "id": "5513deaf-f49a-46c2-a6c8-3f111b5cb453",
    "title": "SQL Injection Strings In URI",
    "author": ("Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)"),
    "repository": "SigmaHQ/sigma",
    "commit": "552f3fee420ef232a8e5790c4fae591847e32347",
    "path": "rules/web/webserver_generic/web_sql_injection_in_access_logs.yml",
    "sha256": "47fb81be3fa4b09addf9ee97cd1053c3d9007d9080e343ed0e83c4eb356a6e2e",
    "license": "Detection Rule License 1.1",
    "status": "test",
    "native_severity": "high",
}
CANDIDATE_REFERENCE = (
    f"https://github.com/{CANDIDATE['repository']}/blob/{CANDIDATE['commit']}/{CANDIDATE['path']}"
)


class VerificationError(ValueError):
    """The paired result does not follow from its retained input."""


def _sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path.name} is not a regular retained file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path.name} is not a regular retained file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable JSON: {error}") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{path.name} is not a JSON object")
    return value


def _documents(path: Path) -> list[dict]:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path.name} is not a regular retained file")
    values = []
    try:
        with path.open(encoding="utf-8") as source:
            for number, line in enumerate(source, 1):
                if not line.strip():
                    continue
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise VerificationError(f"{path.name}:{number} is not a JSON object")
                values.append(value)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable NDJSON: {error}") from error
    return values


def _one_match(document: dict, detector: str, kind: str) -> dict:
    rule = document.get("rule") or {}
    labels = document.get("labels") or {}
    rule_id = str(rule.get("id"))
    name = rule.get("name") or rule.get("description")
    if rule.get("id") is None or not isinstance(name, str):
        raise VerificationError(f"a {detector} record has no rule identity")
    if kind == "wazuh":
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        if type(severity) is not int or severity != raw:
            raise VerificationError(f"Wazuh rule {rule_id} has inconsistent severity")
    elif kind == "sigma":
        severity = labels.get("level")
        if severity not in LEVELS:
            raise VerificationError(f"Sigma rule {rule_id} has no native severity")
    else:
        severity = (document.get("event") or {}).get("severity")
        raw = ((document.get("suricata") or {}).get("alert") or {}).get("severity")
        if type(severity) is not int or severity < 1 or severity != raw:
            raise VerificationError(f"Suricata rule {rule_id} has inconsistent priority")
    if kind == "suricata":
        sensor = labels.get("sensor")
    else:
        host = (document.get("agent") or document.get("host") or {}).get("name")
        sensor = f"wazuh-agent-{host}" if isinstance(host, str) and host else None
    if sensor not in KNOWN_SENSORS:
        raise VerificationError(f"a {detector} record has an unexpected sensor")
    if detector == "sigma" and rule_id == CANDIDATE["id"]:
        if (
            name != CANDIDATE["title"]
            or rule.get("author") != CANDIDATE["author"]
            or rule.get("reference") != CANDIDATE_REFERENCE
        ):
            raise VerificationError("the public-rule match metadata differs")
    return {
        "detector": detector,
        "rule": rule_id,
        "name": name,
        "sensor": sensor,
        "severity": severity,
        "origin": labels.get("origin"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
    }


def _read_streams(root: Path) -> dict[str, list[dict]]:
    return {
        detector: [_one_match(document, detector, kind) for document in _documents(root / filename)]
        for detector, (filename, kind) in STREAMS.items()
    }


def _severity_key(kind: str, value: int | str) -> int:
    return LEVELS.index(str(value)) if kind == "sigma" else int(value)


def _measure(matches: list[dict], kind: str) -> dict:
    identities = Counter((match["detector"], match["rule"], match["name"]) for match in matches)
    rules = []
    for detector, rule_id, name in sorted(identities):
        identity = (detector, rule_id, name)
        rules.append(
            {
                "detector": detector,
                "id": rule_id,
                "name": name,
                "match_occurrences": identities[identity],
                "native_severities": sorted(
                    {
                        match["severity"]
                        for match in matches
                        if (match["detector"], match["rule"], match["name"]) == identity
                    },
                    key=lambda value: _severity_key(kind, value),
                ),
            }
        )
    return {
        "rule_match_occurrences": len(matches),
        "distinct_rules": len(rules),
        "rules": rules,
    }


def _state(
    defense_id: str,
    sensors: tuple[str, ...],
    scales: tuple[tuple[str, str, tuple[str, ...]], ...],
    streams: dict[str, list[dict]],
    add_public_rule: bool,
) -> dict:
    watched = set(sensors)
    step_scales = []
    ordinary_scales = []
    for scale_id, kind, detectors in scales:
        matches = [
            match
            for detector in detectors
            for match in streams[detector]
            if match["sensor"] in watched
        ]
        if add_public_rule and defense_id == "ordered-credential":
            matches.extend(
                match
                for match in streams["sigma"]
                if match["sensor"] in watched and match["rule"] == CANDIDATE["id"]
            )
        step_matches = [
            match
            for match in matches
            if match["origin"] == "step"
            and match["step"] == "t01"
            and match["tied_by"] in COUNTED_TIES
        ]
        ordinary_matches = [match for match in matches if match["origin"] == "ordinary"]
        step_scales.append({"id": scale_id, "kind": kind, **_measure(step_matches, kind)})
        ordinary_scales.append({"id": scale_id, "kind": kind, **_measure(ordinary_matches, kind)})
    return {
        "step": {
            "id": "t01",
            "matched": any(scale["rule_match_occurrences"] for scale in step_scales),
            "scales": step_scales,
        },
        "ordinary": {"scales": ordinary_scales},
    }


def _delta(before: dict, after: dict, files_added: int) -> dict:
    result = {"rule_files_added": files_added}
    for context in ("step", "ordinary"):
        old = {scale["id"]: scale for scale in before[context]["scales"]}
        new = {scale["id"]: scale for scale in after[context]["scales"]}
        result[context] = [
            {
                "id": scale_id,
                "additional_rule_match_occurrences": new[scale_id]["rule_match_occurrences"]
                - scale["rule_match_occurrences"],
                "additional_distinct_rules": new[scale_id]["distinct_rules"]
                - scale["distinct_rules"],
            }
            for scale_id, scale in old.items()
        ]
    return result


def _rule_source(root: Path) -> None:
    source = (root / "rules" / "sigma" / "SOURCE").read_text(encoding="utf-8").strip()
    notice = (root / "rules" / "sigma" / "LICENSE").read_text(encoding="utf-8")
    rule = root / "rules" / "sigma" / CANDIDATE["path"]
    if (
        source != f"{CANDIDATE['repository']}@{CANDIDATE['commit']}"
        or "Detection Rule License (DRL) 1.1" not in notice
        or _sha256(rule) != CANDIDATE["sha256"]
    ):
        raise VerificationError("the public rule source, notice or hash differs")


def verify(
    result_path: Path,
    root: Path,
    source_run: int,
    source_head: str,
    artifact_id: int,
    artifact_digest: str,
) -> None:
    made = _json(result_path)
    manifest = _json(root / "manifest.json")
    recording = _json(root / "recording.json")
    if set(made) != {"schema", "source", "defenses"} or made.get("schema") != SCHEMA:
        raise VerificationError("the paired result has an unexpected shape")
    expected_url = f"https://github.com/{REPOSITORY}/actions/runs/{source_run}"
    if (
        manifest.get("run_url") != expected_url
        or (recording.get("source") or {}).get("run_url") != expected_url
        or manifest.get("result") != "sealed"
        or manifest.get("exit_code") != 0
        or (manifest.get("path") or {}).get("route") != "shop"
    ):
        raise VerificationError("the source is not the successful retained shop run")
    recorded_step = next(
        (step for step in recording.get("steps") or [] if step.get("id") == "t01"),
        None,
    )
    if not isinstance(recorded_step, dict) or recorded_step.get("tool") != {
        "name": "sqlmap",
        "version": "1.8.4-1",
    }:
        raise VerificationError("the recording has no published sqlmap step")
    jobs = (manifest.get("activity") or {}).get("jobs") or {}
    expected_source = {
        "repository": REPOSITORY,
        "workflow_run": source_run,
        "workflow_head": source_head,
        "artifact": {
            "id": artifact_id,
            "name": "range-one-shop-run",
            "api_digest": artifact_digest,
        },
        "manifest_sha256": _sha256(root / "manifest.json"),
        "recording_sha256": _sha256(root / "recording.json"),
        "run_id": manifest["run_id"],
        "same_retained_input": True,
        "ordinary": {
            "minutes": manifest["activity"]["minutes"],
            "job_runs": sum(entry["runs"] for entry in jobs.values()),
            "archived_job_runs": sum(entry["archived runs"] for entry in jobs.values()),
        },
        "step": {
            "id": "t01",
            "title": recorded_step["title"],
            "tool": recorded_step["tool"],
        },
    }
    if made.get("source") != expected_source:
        raise VerificationError("the paired result is not bound to the exact retained input")
    _rule_source(root)
    streams = _read_streams(root)
    judged = (manifest.get("score") or {}).get("defenses") or []
    names = {entry.get("id"): entry.get("name") for entry in judged}
    entries = made.get("defenses")
    if not isinstance(entries, list) or tuple(entry.get("id") for entry in entries) != DEFENSE_IDS:
        raise VerificationError("the paired result does not contain the exact five defenses")
    for index, (defense_id, sensors, scales) in enumerate(DEFENSES):
        before = _state(defense_id, sensors, scales, streams, False)
        changed = defense_id == "ordered-credential"
        after = _state(defense_id, sensors, scales, streams, changed)
        if changed:
            change = {"status": "applied", "kind": "one_public_rule", "rule": CANDIDATE}
        else:
            change = {
                "status": "not_needed",
                "kind": "stock",
                "reason": "The stock defense already has a rule match tied to t01.",
            }
        expected = {
            "id": defense_id,
            "name": names[defense_id],
            "change": change,
            "before": before,
            "after": after,
            "delta": _delta(before, after, 1 if changed else 0),
        }
        if entries[index] != expected:
            raise VerificationError(f"the {defense_id} before/after result differs")
    ordered = entries[-1]
    step_delta = ordered["delta"]["step"][0]
    ordinary_delta = ordered["delta"]["ordinary"][0]
    if (
        step_delta["additional_rule_match_occurrences"] != 65
        or step_delta["additional_distinct_rules"] != 1
        or ordinary_delta["additional_rule_match_occurrences"] != 0
        or ordinary_delta["additional_distinct_rules"] != 0
    ):
        raise VerificationError("the public rule does not reproduce 65 t01 and 0 ordinary matches")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        verify(
            arguments.result,
            arguments.shop,
            arguments.source_run,
            arguments.source_head,
            arguments.shop_artifact_id,
            arguments.shop_artifact_digest,
        )
    except (KeyError, OSError, TypeError, VerificationError) as error:
        raise SystemExit(f"sqlmap alert replay verification: {error}") from error
    print("verified sqlmap alert replay")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
