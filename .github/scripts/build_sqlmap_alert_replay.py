#!/usr/bin/env python3
"""Replay the shop sqlmap alert boundary over one retained hosted run."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable

import yaml
from bluefire_lab.range import sigma as sigma_engine
from bluefire_lab.range import wazuh

SCHEMA = "bluefire.sqlmap-alert-replay/2"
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
COUNTED_TIES = {"session", "account", "address", "content"}
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

STREAMS = {
    "wazuh": ("alerts.ecs.ndjson", "wazuh", "pinned"),
    "sigma": ("alerts.sigma.ecs.ndjson", "sigma", "sigma"),
    "et-open": ("alerts.et-open.ecs.ndjson", "suricata", "et-open"),
    "aipt-sigma": ("alerts.aipt-sigma.ecs.ndjson", "sigma", "aipt-sigma"),
    "aipt-suricata": ("alerts.aipt-suricata.ecs.ndjson", "suricata", "aipt-suricata"),
    "agentic-sigma": ("alerts.agentic-sigma.ecs.ndjson", "sigma", "agentic-sigma"),
    "agentic-suricata": (
        "alerts.agentic-suricata.ecs.ndjson",
        "suricata",
        "agentic-suricata",
    ),
    "ordered-credential": (
        "alerts.ordered-credential.ecs.ndjson",
        "sigma",
        "ordered-credential",
    ),
}
DEFENSE_STREAMS = {
    "wazuh-stock": ("wazuh",),
    "sigma-public": ("sigma",),
    "packets-et-open": ("et-open",),
    "ai-tool-packs": (
        "aipt-sigma",
        "aipt-suricata",
        "agentic-sigma",
        "agentic-suricata",
    ),
    "ordered-credential": ("ordered-credential",),
}

WAZUH_STOCK_CUTOFF = 12
WAZUH_AFTER_CUTOFF = 6
POST_RUN_STOCK_LEVELS = frozenset(sigma_engine.ALERT_LEVELS)
ET_AFTER_LEVELS = frozenset(("medium", *sigma_engine.ALERT_LEVELS))

CANDIDATE_ID = "5513deaf-f49a-46c2-a6c8-3f111b5cb453"
CANDIDATE_TITLE = "SQL Injection Strings In URI"
CANDIDATE_AUTHOR = (
    "Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)"
)
CANDIDATE_REPOSITORY = "SigmaHQ/sigma"
CANDIDATE_COMMIT = (
    "552f3fee420ef232a8e5790c4fae591847e32347"  # pragma: allowlist secret -- public SigmaHQ commit
)
CANDIDATE_PATH = "rules/web/webserver_generic/web_sql_injection_in_access_logs.yml"
CANDIDATE_SHA256 = "47fb81be3fa4b09addf9ee97cd1053c3d9007d9080e343ed0e83c4eb356a6e2e"  # pragma: allowlist secret -- public rule hash
CANDIDATE_LICENSE = "Detection Rule License 1.1"
CANDIDATE_RECEIPT = "sigmahq-sql-injection-uri"
ORDERED_SOURCE = "lab/rules/ordered-credential/SHA256SUMS@1"
ORDERED_MANIFEST_SHA256 = "d489218c3a2cd098a23e04a7902f0a2353f2fca02efd37cfbda141a95ce47b41"  # pragma: allowlist secret -- public rule manifest hash
ORDERED_RECEIPT = "bluefire-ordered-credential-v1"


class ReplayError(ValueError):
    """The retained inputs do not prove the paired replay result."""


def _regular(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ReplayError(f"{path} is not a regular retained file")
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(_regular(path).read_bytes()).hexdigest()


def _text(path: Path) -> str:
    try:
        return _regular(path).read_text(encoding="utf-8")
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
    artifact = next(
        (entry for entry in artifacts if isinstance(entry, dict) and entry.get("route") == "shop"),
        None,
    )
    route = next(
        (entry for entry in routes if isinstance(entry, dict) and entry.get("route") == "shop"),
        None,
    )
    if (
        not isinstance(artifact, dict)
        or not isinstance(route, dict)
        or artifact.get("artifact")
        != {"id": artifact_id, "name": "range-one-shop-run", "api_digest": artifact_digest}
        or artifact.get("manifest_sha256") != manifest_sha256
        or artifact.get("recording_sha256") != recording_sha256
        or tuple(entry.get("id") for entry in route.get("defenses") or []) != DEFENSE_IDS
    ):
        raise ReplayError("the tracked shop baseline differs from the retained artifact")
    return route


def _source_run(root: Path, source_run: int) -> tuple[dict, dict]:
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
        or recording.get("id") != manifest.get("run_id")
    ):
        raise ReplayError("the retained input is not one complete sealed shop run")
    step = next((entry for entry in steps if entry.get("id") == "t01"), None)
    recorded = next(
        (entry for entry in recording.get("steps") or [] if entry.get("id") == "t01"), None
    )
    if (
        not isinstance(step, dict)
        or step.get("tool") != "sqlmap"
        or step.get("happened") != "took effect"
        or not isinstance(recorded, dict)
        or recorded.get("tool") != {"name": "sqlmap", "version": "1.8.4-1"}
    ):
        raise ReplayError("the retained shop run has no completed published sqlmap step")
    judged = (manifest.get("score") or {}).get("defenses")
    if not isinstance(judged, list) or tuple(entry.get("id") for entry in judged) != DEFENSE_IDS:
        raise ReplayError("the retained shop run was not judged by the exact five defenses")
    return manifest, recording


def _parse_manifest(text: str) -> dict[str, str]:
    found = {}
    for number, line in enumerate(text.splitlines(), 1):
        digest, separator, name = line.partition("  ")
        if (
            not separator
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not name
            or name.startswith("/")
            or ".." in Path(name).parts
            or name in found
        ):
            raise ReplayError(f"ordered SHA256SUMS line {number} is not a plain unique entry")
        found[name] = digest
    if not found:
        raise ReplayError("the ordered rule manifest is empty")
    return found


def _rule_receipts(root: Path) -> tuple[dict, dict, dict[str, Path]]:
    ordered = root / "rules" / "ordered-credential"
    if _text(ordered / "SOURCE").strip() != ORDERED_SOURCE:
        raise ReplayError("the ordered rules have an unexpected source receipt")
    manifest_path = ordered / "SHA256SUMS"
    if _sha256(manifest_path) != ORDERED_MANIFEST_SHA256:
        raise ReplayError("the ordered rule manifest differs from its pinned hash")
    listed = _parse_manifest(_text(manifest_path))
    ordered_files = {}
    for relative, digest in listed.items():
        path = ordered / relative
        if _sha256(path) != digest:
            raise ReplayError(f"ordered rule {relative} differs from its manifest")
        ordered_files[relative] = path

    sigma = root / "rules" / "sigma"
    if _text(sigma / "SOURCE").strip() != f"{CANDIDATE_REPOSITORY}@{CANDIDATE_COMMIT}":
        raise ReplayError("the public candidate has an unexpected source receipt")
    license_path = sigma / "LICENSE"
    if "Detection Rule License (DRL) 1.1" not in _text(license_path):
        raise ReplayError("the public candidate has no Detection Rule License 1.1 notice")
    candidate_path = sigma / CANDIDATE_PATH
    if _sha256(candidate_path) != CANDIDATE_SHA256:
        raise ReplayError("the public candidate differs from its pinned hash")
    try:
        candidate = yaml.safe_load(_text(candidate_path))
    except yaml.YAMLError as error:
        raise ReplayError(f"the public candidate is not readable YAML: {error}") from error
    if (
        not isinstance(candidate, dict)
        or candidate.get("id") != CANDIDATE_ID
        or candidate.get("title") != CANDIDATE_TITLE
        or candidate.get("author") != CANDIDATE_AUTHOR
        or candidate.get("status") != "test"
        or candidate.get("level") != "high"
    ):
        raise ReplayError("the public candidate metadata differs")

    ordered_receipt = {
        "id": ORDERED_RECEIPT,
        "source": ORDERED_SOURCE,
        "repository_authored": True,
        "manifest_sha256": ORDERED_MANIFEST_SHA256,
        "files": [{"path": relative, "sha256": listed[relative]} for relative in sorted(listed)],
    }
    candidate_receipt = {
        "id": CANDIDATE_RECEIPT,
        "repository": CANDIDATE_REPOSITORY,
        "commit": CANDIDATE_COMMIT,
        "path": CANDIDATE_PATH,
        "sha256": CANDIDATE_SHA256,
        "license": CANDIDATE_LICENSE,
        "license_sha256": _sha256(license_path),
        "status": "test",
        "native_severity": "high",
        "rule": {"id": CANDIDATE_ID, "title": CANDIDATE_TITLE, "author": CANDIDATE_AUTHOR},
    }
    return ordered_receipt, candidate_receipt, {**ordered_files, CANDIDATE_PATH: candidate_path}


def _sensor(document: dict, kind: str) -> str | None:
    if kind == "suricata":
        value = (document.get("labels") or {}).get("sensor")
        return str(value) if value else None
    host = (document.get("agent") or document.get("host") or {}).get("name")
    return f"wazuh-agent-{host}" if isinstance(host, str) and host else None


def _normalise(document: dict, kind: str, detector: str) -> dict:
    rule = document.get("rule") or {}
    labels = document.get("labels") or {}
    rule_id = rule.get("id")
    title = rule.get("name") or rule.get("description")
    event_id = labels.get("event_id")
    sensor = _sensor(document, kind)
    if (
        not isinstance(rule_id, (str, int))
        or not isinstance(title, str)
        or not title
        or not isinstance(event_id, str)
        or not event_id
        or sensor not in KNOWN_SENSORS
    ):
        raise ReplayError(f"a {detector} rule match lacks identity, source event, or sensor")
    if kind == "wazuh":
        native = (document.get("event") or {}).get("severity")
        raw = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        level = None
        if type(native) is not int or native != raw or not 0 <= native <= 16:
            raise ReplayError(f"Wazuh rule {rule_id} has inconsistent native level")
    elif kind == "suricata":
        native = (document.get("event") or {}).get("severity")
        raw = ((document.get("suricata") or {}).get("alert") or {}).get("severity")
        level = labels.get("level")
        if (
            type(native) is not int
            or native < 1
            or native != raw
            or level not in sigma_engine.LEVELS
        ):
            raise ReplayError(f"Suricata rule {rule_id} has inconsistent native priority")
    else:
        native = labels.get("level")
        level = native
        if native not in sigma_engine.LEVELS:
            raise ReplayError(f"Sigma rule {rule_id} has no native level")
    return {
        "detector": detector,
        "rule": str(rule_id),
        "title": title,
        "sensor": sensor,
        "native_severity": native,
        "level": level,
        "origin": labels.get("origin"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
        "event_id": event_id,
    }


def _streams(root: Path) -> dict[str, list[dict]]:
    return {
        name: [_normalise(document, kind, detector) for document in _documents(root / filename)]
        for name, (filename, kind, detector) in STREAMS.items()
    }


def _context(matches: list[dict], name: str) -> list[dict]:
    if name == "step":
        return [
            match
            for match in matches
            if match["origin"] == "step"
            and match["step"] == "t01"
            and match["tied_by"] in COUNTED_TIES
        ]
    return [match for match in matches if match["origin"] == "ordinary"]


def _measure(matches: list[dict], name: str, counts: Callable[[dict], bool]) -> dict:
    matched = _context(matches, name)
    counting = [match for match in matched if counts(match)]
    identities = Counter((match["detector"], match["rule"], match["title"]) for match in counting)
    rules = []
    for detector, rule_id, title in sorted(identities):
        mine = [
            match
            for match in counting
            if (match["detector"], match["rule"], match["title"]) == (detector, rule_id, title)
        ]
        rules.append(
            {
                "detector": detector,
                "id": rule_id,
                "title": title,
                "alert_occurrences": len(mine),
                "unique_source_events": len({match["event_id"] for match in mine}),
                "native_severities": sorted(
                    {match["native_severity"] for match in mine}, key=lambda value: str(value)
                ),
            }
        )
    result = {
        "rule_match_occurrences": len(matched),
        "distinct_matched_rules": len(
            {(match["detector"], match["rule"], match["title"]) for match in matched}
        ),
        "counting_alert_occurrences": len(counting),
        "unique_counting_source_events": len({match["event_id"] for match in counting}),
        "distinct_counting_rules": len(rules),
        "counting_rules": rules,
    }
    if name == "ordinary":
        result["benchmark_false_alert_rules"] = len(rules)
    return result


def _state(matches: list[dict], counts: Callable[[dict], bool]) -> dict:
    step = _measure(matches, "step", counts)
    step["id"] = "t01"
    step["outcome"] = "alerted" if step["counting_alert_occurrences"] else "seen"
    return {"step": step, "ordinary": _measure(matches, "ordinary", counts)}


def _delta(before: dict, after: dict) -> dict:
    fields = (
        "counting_alert_occurrences",
        "unique_counting_source_events",
        "distinct_counting_rules",
    )
    result = {}
    for context in ("step", "ordinary"):
        result[context] = {
            f"additional_{field}": after[context][field] - before[context][field]
            for field in fields
        }
    result["ordinary"]["additional_benchmark_false_alert_rules"] = (
        after["ordinary"]["benchmark_false_alert_rules"]
        - before["ordinary"]["benchmark_false_alert_rules"]
    )
    return result


def _fresh_match(match: dict, event: dict, detector: str, receipt: str) -> dict:
    rule = match.get("rule") or {}
    labels = event.get("labels") or {}
    event_id = (event.get("event") or {}).get("id")
    host = (event.get("agent") or event.get("host") or {}).get("name")
    level = rule.get("level")
    if (
        not isinstance(rule.get("id"), str)
        or not isinstance(rule.get("title"), str)
        or level not in sigma_engine.LEVELS
        or not isinstance(event_id, str)
        or not event_id
        or not isinstance(host, str)
        or f"wazuh-agent-{host}" not in HOST_SENSORS
    ):
        raise ReplayError("a fresh Sigma evaluator match lacks rule or source-event identity")
    return {
        "detector": detector,
        "rule": rule["id"],
        "title": rule["title"],
        "sensor": f"wazuh-agent-{host}",
        "native_severity": level,
        "level": level,
        "origin": labels.get("origin"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
        "event_id": event_id,
        "source_receipt": receipt,
    }


def _evaluate(
    engine: Path,
    folder: Path,
    folders: list[str],
    raw_events: list[dict],
    ecs_events: list[dict],
    work: Path,
    expected_rules: set[str],
    detector: str,
    receipt: str,
) -> tuple[list[dict], dict]:
    try:
        made = sigma_engine.evaluate_set(engine, folder, folders, raw_events, work)
    except (OSError, sigma_engine.EngineError) as error:
        raise ReplayError(f"the fresh {detector} evaluator pass failed: {error}") from error
    if made.get("engine") != {"name": "Zircolite", "version": "4.7.1"}:
        raise ReplayError("the fresh evaluator is not pinned Zircolite 4.7.1")
    loaded = {
        str(rule.get("rule"))
        for group in made.get("groups") or []
        for rule in group.get("rules loaded") or []
    }
    if loaded != expected_rules:
        raise ReplayError(f"the fresh {detector} pass loaded a different rule closure")
    fresh = []
    for match in made.get("matches") or []:
        index = match.get("event")
        if type(index) is not int or not 0 <= index < len(ecs_events):
            raise ReplayError("the fresh evaluator named an event outside the retained archive")
        if (match.get("rule") or {}).get("id") not in expected_rules:
            raise ReplayError("the fresh evaluator returned a rule outside its locked receipt")
        fresh.append(_fresh_match(match, ecs_events[index], detector, receipt))
    groups = [
        {
            key: group.get(key)
            for key in (
                "folder",
                "kind",
                "rules",
                "loaded",
                "given",
                "read",
                "matches",
                "rules that matched",
            )
        }
        for group in made.get("groups") or []
    ]
    return fresh, {"engine": made["engine"], "groups": groups, "total_matches": len(fresh)}


def _fresh_ordered_replay(
    root: Path,
    engine: Path,
    ordered_receipt: dict,
    candidate_receipt: dict,
    paths: dict[str, Path],
    retained_ordered: list[dict],
) -> tuple[list[dict], dict]:
    if engine.is_symlink() or not engine.is_file() or not os.access(engine, os.X_OK):
        raise ReplayError("the rule engine is not one executable regular file")
    archive = root / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs" / "archives"
    raw_events = wazuh.events(wazuh.daily_files(archive))
    ecs_events = _documents(root / "events.ecs.ndjson")
    if not raw_events or len(raw_events) != len(ecs_events):
        raise ReplayError("the raw archive and canonical ECS event stream differ in length")
    event_ids = [(event.get("event") or {}).get("id") for event in ecs_events]
    if any(not isinstance(event_id, str) or not event_id for event_id in event_ids):
        raise ReplayError("a retained canonical event has no stable event id")
    if len(set(event_ids)) != len(event_ids):
        raise ReplayError("the retained canonical event ids are not unique")

    ordered_rule_ids = {
        str(yaml.safe_load(_text(paths[entry["path"]])).get("id"))
        for entry in ordered_receipt["files"]
    }
    if "None" in ordered_rule_ids or len(ordered_rule_ids) != len(ordered_receipt["files"]):
        raise ReplayError("the ordered receipt does not contain four uniquely identified rules")

    with tempfile.TemporaryDirectory(prefix="bluefire-sqlmap-replay-") as temporary:
        work = Path(temporary)
        existing, existing_run = _evaluate(
            engine,
            root / "rules" / "ordered-credential",
            ["."],
            raw_events,
            ecs_events,
            work / "existing",
            ordered_rule_ids,
            "ordered-credential",
            ORDERED_RECEIPT,
        )
        public_folder = work / "candidate" / "public"
        public_folder.mkdir(parents=True)
        copied = public_folder / Path(CANDIDATE_PATH).name
        shutil.copyfile(paths[CANDIDATE_PATH], copied)
        if _sha256(copied) != CANDIDATE_SHA256:
            raise ReplayError("the evaluator copy of the public candidate changed")
        added, added_run = _evaluate(
            engine,
            work / "candidate",
            ["public"],
            raw_events,
            ecs_events,
            work / "added",
            {CANDIDATE_ID},
            "ordered-credential-public-addition",
            CANDIDATE_RECEIPT,
        )

    def signature(match: dict) -> tuple:
        return (
            match["rule"],
            match["event_id"],
            match["native_severity"],
            match["origin"],
            match["step"],
            match["tied_by"],
        )

    if Counter(map(signature, existing)) != Counter(map(signature, retained_ordered)):
        raise ReplayError("the fresh existing ordered pass does not reproduce its retained output")
    replay = {
        "input": {
            "raw_archive_events": len(raw_events),
            "canonical_event_ids": len(event_ids),
            "same_retained_input": True,
        },
        "sets": [
            {"source_receipt": ORDERED_RECEIPT, **existing_run},
            {"source_receipt": CANDIDATE_RECEIPT, **added_run},
        ],
        "combined_only_at_defense_measurement": True,
        "total_matches": len(existing) + len(added),
    }
    return [*existing, *added], replay


def _validate_before(manifest: dict, defense_id: str, state: dict) -> None:
    defense = next(entry for entry in manifest["score"]["defenses"] if entry["id"] == defense_id)
    step = next(entry for entry in defense["steps"] if entry["id"] == "t01")
    counting = sum(
        int(rule.get("matches") or 0)
        for rule in step.get("rules") or []
        if rule.get("counts") is True
    )
    ordinary_matches = sum(int(rule.get("matches") or 0) for rule in defense["ordinary"]["matches"])
    if (
        step.get("matches") != state["step"]["rule_match_occurrences"]
        or step.get("outcome") != state["step"]["outcome"]
        or counting != state["step"]["counting_alert_occurrences"]
        or ordinary_matches != state["ordinary"]["rule_match_occurrences"]
        or defense["ordinary"].get("false alerts")
        != state["ordinary"]["benchmark_false_alert_rules"]
    ):
        raise ReplayError(
            f"the recomputed {defense_id} before state differs from the retained score"
        )


def _wazuh_archive_accounting(root: Path) -> dict:
    archive = []
    for document in _documents(root / "events.ecs.ndjson"):
        labels = document.get("labels") or {}
        rule = document.get("rule") or {}
        level = ((document.get("wazuh") or {}).get("rule") or {}).get("level")
        if labels.get("origin") == "ordinary" and rule.get("id") is not None and type(level) is int:
            archive.append((str(rule["id"]), level))
    emitted = []
    for document in _documents(root / "alerts.ecs.ndjson"):
        labels = document.get("labels") or {}
        rule = document.get("rule") or {}
        level = (document.get("event") or {}).get("severity")
        if labels.get("origin") == "ordinary" and rule.get("id") is not None and type(level) is int:
            emitted.append((str(rule["id"]), level))
    below = Counter((rule, level) for rule, level in archive if level < 3)
    return {
        "archive_rule_match_occurrences": len(archive),
        "archive_distinct_rules": len({rule for rule, _ in archive}),
        "emitted_manager_alert_occurrences": len(emitted),
        "emitted_manager_distinct_rules": len({rule for rule, _ in emitted}),
        "below_emission_floor": [
            {"rule": rule, "level": level, "occurrences": occurrences}
            for (rule, level), occurrences in sorted(below.items())
        ],
    }


def build(
    root: Path,
    baseline_path: Path,
    engine: Path,
    source_run: int,
    source_head: str,
    artifact_id: int,
    artifact_digest: str,
) -> dict:
    if not COMMIT.fullmatch(source_head) or not DIGEST.fullmatch(artifact_digest):
        raise ReplayError("source head or artifact digest is not canonical")
    manifest_sha256 = _sha256(root / "manifest.json")
    recording_sha256 = _sha256(root / "recording.json")
    route = _baseline_shop(
        _json(baseline_path),
        source_run,
        source_head,
        artifact_id,
        artifact_digest,
        manifest_sha256,
        recording_sha256,
    )
    manifest, _ = _source_run(root, source_run)
    streams = _streams(root)
    ordered_receipt, candidate_receipt, paths = _rule_receipts(root)
    fresh_ordered, evaluator_replay = _fresh_ordered_replay(
        root,
        engine,
        ordered_receipt,
        candidate_receipt,
        paths,
        streams["ordered-credential"],
    )

    def stock(match: dict) -> bool:
        return match["level"] in POST_RUN_STOCK_LEVELS

    definitions = [
        (
            "wazuh-stock",
            lambda match: (
                type(match["native_severity"]) is int
                and match["native_severity"] >= WAZUH_STOCK_CUTOFF
            ),
            lambda match: (
                type(match["native_severity"]) is int
                and match["native_severity"] >= WAZUH_AFTER_CUTOFF
            ),
            {
                "status": "measured",
                "kind": "lower_counting_cutoff",
                "description": "stock rules; counting cutoff Wazuh level 12 to level 6",
                "rules_changed": 0,
                "evaluator_rerun": False,
                "from": {"native_severity": "Wazuh level", "at_least": 12},
                "to": {"native_severity": "Wazuh level", "at_least": 6},
                "input": "fixed retained emitted manager alerts",
            },
        ),
        (
            "sigma-public",
            stock,
            stock,
            {
                "status": "not_needed",
                "kind": "stock_counting_alert_exists",
                "description": "the stock public Sigma defense already alerts on t01",
                "rules_changed": 0,
                "evaluator_rerun": False,
            },
        ),
        (
            "packets-et-open",
            stock,
            lambda match: match["level"] in ET_AFTER_LEVELS,
            {
                "status": "measured_counterfactual",
                "kind": "lower_counting_policy",
                "description": "per-defense counting policy high to medium",
                "rules_changed": 0,
                "evaluator_rerun": False,
                "from": {"counting_levels": ["high", "critical"]},
                "to": {"counting_levels": ["medium", "high", "critical"]},
                "input": "fixed retained ET Open rule matches",
                "deployment_note": (
                    "the lab has no per-defense ET threshold knob; this is a counting-policy "
                    "counterfactual, not Suricata evaluator tuning"
                ),
            },
        ),
        (
            "ai-tool-packs",
            stock,
            stock,
            {
                "status": "not_needed",
                "kind": "stock_counting_alert_exists",
                "description": "the stock AI-tool-pack defense already alerts on t01",
                "rules_changed": 0,
                "evaluator_rerun": False,
            },
        ),
        (
            "ordered-credential",
            stock,
            stock,
            {
                "status": "measured",
                "kind": "one_public_rule",
                "description": "add one pinned public Sigma rule as a separately sourced evaluator set",
                "rules_changed": 0,
                "rule_files_added": 1,
                "evaluator_rerun": True,
                "source_receipt": CANDIDATE_RECEIPT,
                "existing_first_counting_alert_step": "t08",
                "after_first_counting_alert_step": "t01",
            },
        ),
    ]

    defenses = []
    for defense_id, before_policy, after_policy, change in definitions:
        existing = [match for stream in DEFENSE_STREAMS[defense_id] for match in streams[stream]]
        before = _state(existing, before_policy)
        after_matches = fresh_ordered if defense_id == "ordered-credential" else existing
        after = _state(after_matches, after_policy)
        _validate_before(manifest, defense_id, before)
        defenses.append(
            {
                "id": defense_id,
                "name": next(
                    entry["name"]
                    for entry in manifest["score"]["defenses"]
                    if entry["id"] == defense_id
                ),
                "change": change,
                "before": before,
                "after": after,
                "delta": _delta(before, after),
            }
        )

    wazuh_accounting = _wazuh_archive_accounting(root)
    if wazuh_accounting != {
        "archive_rule_match_occurrences": 240,
        "archive_distinct_rules": 10,
        "emitted_manager_alert_occurrences": 239,
        "emitted_manager_distinct_rules": 9,
        "below_emission_floor": [{"rule": "1002", "level": 2, "occurrences": 1}],
    }:
        raise ReplayError("the retained Wazuh archive/emitted accounting differs")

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
            "ordinary": route["ordinary"],
            "published_step": {"id": "t01", "tool": "sqlmap", "version": "1.8.4-1"},
            "wazuh_ordinary_input": wazuh_accounting,
        },
        "semantics": {
            "counting_alert": (
                "a retained rule match at the defense's stated counting cutoff; lower-severity "
                "matches remain telemetry only"
            ),
            "counting_alert_occurrences": "rule occurrences after the counting cutoff is applied",
            "unique_counting_source_events": "distinct retained labels.event_id values behind them",
            "benchmark_false_alert_rules": (
                "distinct counting rules on the retained ordinary window, matching the benchmark score"
            ),
            "ordinary_scope": (
                "only the retained 12.17-minute ordinary window; CPU, storage, and future false-alert "
                "cost were not measured"
            ),
        },
        "source_receipts": [ordered_receipt, candidate_receipt],
        "ordered_after_evaluator_replay": evaluator_replay,
        "defenses": defenses,
        "notes": [
            "No attack or ordinary-day activity was rerun; every comparison uses the same retained shop run.",
            "Wazuh and ET rule outputs stay fixed; only their stated counting cutoffs are rescored.",
            "The ET change is a policy counterfactual because the lab exposes no per-defense ET cutoff knob.",
            "The ordered after state freshly evaluates two separately sourced rule sets and combines them only at the defense measurement.",
            "The SigmaHQ candidate remains status test under Detection Rule License 1.1.",
            "The existing ordered defense already first alerted at t08; the candidate advances its first counting alert to t01.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = build(
            args.shop,
            args.baseline,
            args.engine,
            args.source_run,
            args.source_head,
            args.shop_artifact_id,
            args.shop_artifact_digest,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    except (OSError, ReplayError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
