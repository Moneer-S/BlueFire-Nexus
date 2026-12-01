#!/usr/bin/env python3
"""Independently verify the shop sqlmap alert-boundary replay."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable

import yaml
from bluefire_lab.range import sigma as sigma_engine
from bluefire_lab.range import wazuh

SCHEMA = "bluefire.sqlmap-alert-replay/2"
REPOSITORY = "Moneer-S/BlueFire-Nexus"
DEFENSE_IDS = (
    "wazuh-stock",
    "sigma-public",
    "packets-et-open",
    "ai-tool-packs",
    "ordered-credential",
)
COUNTED_TIES = {"session", "account", "address", "content"}
STREAMS = {
    "wazuh-stock": (("alerts.ecs.ndjson", "wazuh", "pinned"),),
    "sigma-public": (("alerts.sigma.ecs.ndjson", "sigma", "sigma"),),
    "packets-et-open": (("alerts.et-open.ecs.ndjson", "suricata", "et-open"),),
    "ai-tool-packs": (
        ("alerts.aipt-sigma.ecs.ndjson", "sigma", "aipt-sigma"),
        ("alerts.aipt-suricata.ecs.ndjson", "suricata", "aipt-suricata"),
        ("alerts.agentic-sigma.ecs.ndjson", "sigma", "agentic-sigma"),
        ("alerts.agentic-suricata.ecs.ndjson", "suricata", "agentic-suricata"),
    ),
    "ordered-credential": (
        ("alerts.ordered-credential.ecs.ndjson", "sigma", "ordered-credential"),
    ),
}
POST_RUN_LEVELS = frozenset(sigma_engine.ALERT_LEVELS)
ET_AFTER_LEVELS = frozenset(("medium", *sigma_engine.ALERT_LEVELS))

CANDIDATE_ID = "5513deaf-f49a-46c2-a6c8-3f111b5cb453"
CANDIDATE_TITLE = "SQL Injection Strings In URI"
CANDIDATE_AUTHOR = (
    "Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)"
)
CANDIDATE_COMMIT = (
    "552f3fee420ef232a8e5790c4fae591847e32347"  # pragma: allowlist secret -- public SigmaHQ commit
)
CANDIDATE_PATH = "rules/web/webserver_generic/web_sql_injection_in_access_logs.yml"
CANDIDATE_SHA256 = "47fb81be3fa4b09addf9ee97cd1053c3d9007d9080e343ed0e83c4eb356a6e2e"  # pragma: allowlist secret -- public rule hash
CANDIDATE_RECEIPT = "sigmahq-sql-injection-uri"
ORDERED_RECEIPT = "bluefire-ordered-credential-v1"
ORDERED_SOURCE = "lab/rules/ordered-credential/SHA256SUMS@1"
ORDERED_MANIFEST_SHA256 = "d489218c3a2cd098a23e04a7902f0a2353f2fca02efd37cfbda141a95ce47b41"  # pragma: allowlist secret -- public rule manifest hash


class VerificationError(ValueError):
    """The published replay does not follow from its retained evidence."""


def _regular(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"{path} is not a regular file")
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(_regular(path).read_bytes()).hexdigest()


def _json(path: Path) -> dict:
    try:
        value = json.loads(_regular(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable JSON: {error}") from error
    if not isinstance(value, dict):
        raise VerificationError(f"{path.name} is not a JSON object")
    return value


def _documents(path: Path) -> list[dict]:
    values = []
    try:
        for line in _regular(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise VerificationError(f"{path.name} contains a non-object line")
                values.append(value)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{path.name} is not readable NDJSON: {error}") from error
    return values


def _one(document: dict, kind: str, detector: str) -> dict:
    labels = document.get("labels") or {}
    rule = document.get("rule") or {}
    title = rule.get("name") or rule.get("description")
    event_id = labels.get("event_id")
    if rule.get("id") is None or not isinstance(title, str) or not isinstance(event_id, str):
        raise VerificationError(f"a {detector} match has no rule or source-event identity")
    if kind == "wazuh":
        native = (document.get("event") or {}).get("severity")
        if type(native) is not int or native != (
            (document.get("wazuh") or {}).get("rule") or {}
        ).get("level"):
            raise VerificationError("a Wazuh match has inconsistent level")
        level = None
    elif kind == "suricata":
        native = (document.get("event") or {}).get("severity")
        level = labels.get("level")
        if (
            type(native) is not int
            or native != ((document.get("suricata") or {}).get("alert") or {}).get("severity")
            or level not in sigma_engine.LEVELS
        ):
            raise VerificationError("a Suricata match has inconsistent priority or level")
    else:
        native = level = labels.get("level")
        if level not in sigma_engine.LEVELS:
            raise VerificationError("a Sigma match has no native level")
    return {
        "detector": detector,
        "rule": str(rule["id"]),
        "title": title,
        "native_severity": native,
        "level": level,
        "event_id": event_id,
        "origin": labels.get("origin"),
        "step": labels.get("step_id"),
        "tied_by": labels.get("tied_by"),
    }


def _matches(root: Path, defense_id: str) -> list[dict]:
    return [
        _one(document, kind, detector)
        for filename, kind, detector in STREAMS[defense_id]
        for document in _documents(root / filename)
    ]


def _measure(matches: list[dict], context: str, counts: Callable[[dict], bool]) -> dict:
    if context == "step":
        relevant = [
            match
            for match in matches
            if match["origin"] == "step"
            and match["step"] == "t01"
            and match["tied_by"] in COUNTED_TIES
        ]
    else:
        relevant = [match for match in matches if match["origin"] == "ordinary"]
    alerting = [match for match in relevant if counts(match)]
    identities = sorted({(m["detector"], m["rule"], m["title"]) for m in alerting})
    rules = []
    for detector, rule_id, title in identities:
        mine = [
            match
            for match in alerting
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
    answer = {
        "rule_match_occurrences": len(relevant),
        "distinct_matched_rules": len(
            {(match["detector"], match["rule"], match["title"]) for match in relevant}
        ),
        "counting_alert_occurrences": len(alerting),
        "unique_counting_source_events": len({match["event_id"] for match in alerting}),
        "distinct_counting_rules": len(rules),
        "counting_rules": rules,
    }
    if context == "ordinary":
        answer["benchmark_false_alert_rules"] = len(rules)
    return answer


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
    answer = {
        context: {
            f"additional_{field}": after[context][field] - before[context][field]
            for field in fields
        }
        for context in ("step", "ordinary")
    }
    answer["ordinary"]["additional_benchmark_false_alert_rules"] = (
        after["ordinary"]["benchmark_false_alert_rules"]
        - before["ordinary"]["benchmark_false_alert_rules"]
    )
    return answer


def _ordered_receipt(root: Path) -> tuple[dict, set[str]]:
    folder = root / "rules" / "ordered-credential"
    if _regular(folder / "SOURCE").read_text(encoding="utf-8").strip() != ORDERED_SOURCE:
        raise VerificationError("the ordered source receipt differs")
    manifest = folder / "SHA256SUMS"
    if _sha256(manifest) != ORDERED_MANIFEST_SHA256:
        raise VerificationError("the ordered manifest hash differs")
    files = []
    rule_ids = set()
    for line in _regular(manifest).read_text(encoding="utf-8").splitlines():
        digest, separator, relative = line.partition("  ")
        if not separator or _sha256(folder / relative) != digest:
            raise VerificationError("an ordered rule differs from its manifest")
        rule = yaml.safe_load(_regular(folder / relative).read_text(encoding="utf-8"))
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise VerificationError("an ordered rule has no id")
        rule_ids.add(rule["id"])
        files.append({"path": relative, "sha256": digest})
    if len(files) != 4 or len(rule_ids) != 4:
        raise VerificationError("the ordered receipt is not exactly four rules")
    return {
        "id": ORDERED_RECEIPT,
        "source": ORDERED_SOURCE,
        "repository_authored": True,
        "manifest_sha256": ORDERED_MANIFEST_SHA256,
        "files": sorted(files, key=lambda entry: entry["path"]),
    }, rule_ids


def _candidate_receipt(root: Path) -> tuple[dict, Path]:
    folder = root / "rules" / "sigma"
    if (
        _regular(folder / "SOURCE").read_text(encoding="utf-8").strip()
        != f"SigmaHQ/sigma@{CANDIDATE_COMMIT}"
    ):
        raise VerificationError("the candidate source receipt differs")
    license_path = folder / "LICENSE"
    if "Detection Rule License (DRL) 1.1" not in _regular(license_path).read_text(encoding="utf-8"):
        raise VerificationError("the candidate license notice differs")
    path = folder / CANDIDATE_PATH
    if _sha256(path) != CANDIDATE_SHA256:
        raise VerificationError("the candidate rule hash differs")
    rule = yaml.safe_load(_regular(path).read_text(encoding="utf-8"))
    if not isinstance(rule, dict) or (
        rule.get("id"),
        rule.get("title"),
        rule.get("author"),
        rule.get("status"),
        rule.get("level"),
    ) != (CANDIDATE_ID, CANDIDATE_TITLE, CANDIDATE_AUTHOR, "test", "high"):
        raise VerificationError("the candidate rule metadata differs")
    return {
        "id": CANDIDATE_RECEIPT,
        "repository": "SigmaHQ/sigma",
        "commit": CANDIDATE_COMMIT,
        "path": CANDIDATE_PATH,
        "sha256": CANDIDATE_SHA256,
        "license": "Detection Rule License 1.1",
        "license_sha256": _sha256(license_path),
        "status": "test",
        "native_severity": "high",
        "rule": {"id": CANDIDATE_ID, "title": CANDIDATE_TITLE, "author": CANDIDATE_AUTHOR},
    }, path


def _fresh(
    engine: Path,
    folder: Path,
    folders: list[str],
    raw: list[dict],
    events: list[dict],
    work: Path,
    rule_ids: set[str],
    detector: str,
    receipt: str,
) -> tuple[list[dict], dict]:
    made = sigma_engine.evaluate_set(engine, folder, folders, raw, work)
    if made.get("engine") != {"name": "Zircolite", "version": "4.7.1"}:
        raise VerificationError("the fresh replay did not use Zircolite 4.7.1")
    loaded = {
        str(rule.get("rule"))
        for group in made.get("groups") or []
        for rule in group.get("rules loaded") or []
    }
    if loaded != rule_ids:
        raise VerificationError("the fresh replay loaded a different rule closure")
    matches = []
    for match in made.get("matches") or []:
        index = match.get("event")
        rule = match.get("rule") or {}
        if type(index) is not int or not 0 <= index < len(events) or rule.get("id") not in rule_ids:
            raise VerificationError("the fresh replay returned a rule or event outside its input")
        event = events[index]
        labels = event.get("labels") or {}
        event_id = (event.get("event") or {}).get("id")
        level = rule.get("level")
        if not isinstance(event_id, str) or level not in sigma_engine.LEVELS:
            raise VerificationError("the fresh replay match has no canonical event id or level")
        matches.append(
            {
                "detector": detector,
                "rule": rule["id"],
                "title": rule["title"],
                "native_severity": level,
                "level": level,
                "event_id": event_id,
                "origin": labels.get("origin"),
                "step": labels.get("step_id"),
                "tied_by": labels.get("tied_by"),
                "source_receipt": receipt,
            }
        )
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
    return matches, {"engine": made["engine"], "groups": groups, "total_matches": len(matches)}


def _fresh_ordered(
    root: Path, engine: Path, retained: list[dict]
) -> tuple[list[dict], list[dict], dict]:
    ordered_receipt, ordered_ids = _ordered_receipt(root)
    candidate_receipt, candidate_path = _candidate_receipt(root)
    archive = root / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs" / "archives"
    raw = wazuh.events(wazuh.daily_files(archive))
    events = _documents(root / "events.ecs.ndjson")
    if len(raw) != len(events) or not raw:
        raise VerificationError("raw and canonical retained event counts differ")
    event_ids = [(event.get("event") or {}).get("id") for event in events]
    if any(not isinstance(item, str) for item in event_ids) or len(set(event_ids)) != len(
        event_ids
    ):
        raise VerificationError("canonical retained event ids are missing or duplicated")
    with tempfile.TemporaryDirectory(prefix="bluefire-sqlmap-verify-") as temporary:
        work = Path(temporary)
        existing, existing_run = _fresh(
            engine,
            root / "rules" / "ordered-credential",
            ["."],
            raw,
            events,
            work / "existing",
            ordered_ids,
            "ordered-credential",
            ORDERED_RECEIPT,
        )
        public = work / "candidate" / "public"
        public.mkdir(parents=True)
        copied = public / candidate_path.name
        shutil.copyfile(candidate_path, copied)
        if _sha256(copied) != CANDIDATE_SHA256:
            raise VerificationError("the evaluator copy of the candidate changed")
        added, added_run = _fresh(
            engine,
            work / "candidate",
            ["public"],
            raw,
            events,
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

    if Counter(map(signature, existing)) != Counter(map(signature, retained)):
        raise VerificationError(
            "the fresh ordered pass does not reproduce retained ordered matches"
        )
    replay = {
        "input": {
            "raw_archive_events": len(raw),
            "canonical_event_ids": len(events),
            "same_retained_input": True,
        },
        "sets": [
            {"source_receipt": ORDERED_RECEIPT, **existing_run},
            {"source_receipt": CANDIDATE_RECEIPT, **added_run},
        ],
        "combined_only_at_defense_measurement": True,
        "total_matches": len(existing) + len(added),
    }
    return [ordered_receipt, candidate_receipt], [*existing, *added], replay


def _wazuh_accounting(root: Path) -> dict:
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


def verify(result: dict, root: Path, engine: Path, args: argparse.Namespace) -> None:
    if engine.is_symlink() or not engine.is_file() or not os.access(engine, os.X_OK):
        raise VerificationError("the supplied evaluator is not one executable regular file")
    if (
        result.get("schema") != SCHEMA
        or tuple(entry.get("id") for entry in result.get("defenses") or []) != DEFENSE_IDS
    ):
        raise VerificationError("the result schema or defense order differs")
    source = result.get("source") or {}
    expected_source = {
        "repository": REPOSITORY,
        "workflow_run": args.source_run,
        "workflow_head": args.source_head,
        "artifact": {
            "id": args.shop_artifact_id,
            "name": "range-one-shop-run",
            "api_digest": args.shop_artifact_digest,
        },
        "manifest_sha256": _sha256(root / "manifest.json"),
        "recording_sha256": _sha256(root / "recording.json"),
    }
    if any(source.get(key) != value for key, value in expected_source.items()):
        raise VerificationError("the result source identity differs from the retained artifact")
    manifest = _json(root / "manifest.json")
    if (
        source.get("run_id") != manifest.get("run_id")
        or source.get("same_retained_input") is not True
    ):
        raise VerificationError("the result does not bind one retained run id")
    if source.get("ordinary") != {"minutes": 12.17, "job_runs": 126, "archived_job_runs": 126}:
        raise VerificationError("the result ordinary window differs")
    if source.get("published_step") != {"id": "t01", "tool": "sqlmap", "version": "1.8.4-1"}:
        raise VerificationError("the result published-step identity differs")
    if source.get("wazuh_ordinary_input") != _wazuh_accounting(root):
        raise VerificationError("the result Wazuh archive/emitted accounting differs")

    existing = {defense_id: _matches(root, defense_id) for defense_id in DEFENSE_IDS}
    receipts, fresh_ordered, replay = _fresh_ordered(root, engine, existing["ordered-credential"])
    if (
        result.get("source_receipts") != receipts
        or result.get("ordered_after_evaluator_replay") != replay
    ):
        raise VerificationError("the result evaluator receipts or fresh replay record differs")

    def stock(match: dict) -> bool:
        return match["level"] in POST_RUN_LEVELS

    policies = {
        "wazuh-stock": (
            lambda match: type(match["native_severity"]) is int and match["native_severity"] >= 12,
            lambda match: type(match["native_severity"]) is int and match["native_severity"] >= 6,
        ),
        "sigma-public": (stock, stock),
        "packets-et-open": (stock, lambda match: match["level"] in ET_AFTER_LEVELS),
        "ai-tool-packs": (stock, stock),
        "ordered-credential": (stock, stock),
    }
    for entry in result["defenses"]:
        defense_id = entry["id"]
        before = _state(existing[defense_id], policies[defense_id][0])
        after_input = fresh_ordered if defense_id == "ordered-credential" else existing[defense_id]
        after = _state(after_input, policies[defense_id][1])
        if entry.get("before") != before or entry.get("after") != after:
            raise VerificationError(f"the {defense_id} before/after counts differ")
        if entry.get("delta") != _delta(before, after):
            raise VerificationError(f"the {defense_id} delta differs")
        change = entry.get("change") or {}
        if defense_id in ("sigma-public", "ai-tool-packs"):
            valid = change.get("status") == "not_needed" and before["step"]["outcome"] == "alerted"
        elif defense_id == "wazuh-stock":
            valid = (
                change.get("kind") == "lower_counting_cutoff"
                and change.get("from", {}).get("at_least") == 12
                and change.get("to", {}).get("at_least") == 6
                and change.get("evaluator_rerun") is False
            )
        elif defense_id == "packets-et-open":
            valid = (
                change.get("status") == "measured_counterfactual"
                and change.get("kind") == "lower_counting_policy"
                and "no per-defense ET threshold knob" in change.get("deployment_note", "")
            )
        else:
            scored = next(
                defense
                for defense in manifest["score"]["defenses"]
                if defense["id"] == "ordered-credential"
            )
            first_existing = next(
                step["id"] for step in scored["steps"] if step.get("first_alert") is not None
            )
            valid = (
                change.get("kind") == "one_public_rule"
                and change.get("rule_files_added") == 1
                and change.get("source_receipt") == CANDIDATE_RECEIPT
                and change.get("evaluator_rerun") is True
                and change.get("existing_first_counting_alert_step") == first_existing == "t08"
                and change.get("after_first_counting_alert_step") == "t01"
            )
        if not valid:
            raise VerificationError(f"the {defense_id} change label differs from what was measured")

    if result["defenses"][0]["delta"]["ordinary"] != {
        "additional_counting_alert_occurrences": 35,
        "additional_unique_counting_source_events": 35,
        "additional_distinct_counting_rules": 2,
        "additional_benchmark_false_alert_rules": 2,
    }:
        raise VerificationError("the Wazuh ordinary cost differs")
    if result["defenses"][2]["delta"]["ordinary"] != {
        "additional_counting_alert_occurrences": 2,
        "additional_unique_counting_source_events": 2,
        "additional_distinct_counting_rules": 1,
        "additional_benchmark_false_alert_rules": 1,
    }:
        raise VerificationError("the ET ordinary cost differs")
    if result["defenses"][4]["delta"]["ordinary"] != {
        "additional_counting_alert_occurrences": 0,
        "additional_unique_counting_source_events": 0,
        "additional_distinct_counting_rules": 0,
        "additional_benchmark_false_alert_rules": 0,
    }:
        raise VerificationError("the ordered ordinary cost differs")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--shop", type=Path, required=True)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--source-run", type=int, required=True)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--shop-artifact-id", type=int, required=True)
    parser.add_argument("--shop-artifact-digest", required=True)
    args = parser.parse_args()
    try:
        verify(_json(args.result), args.shop, args.engine, args)
    except (OSError, sigma_engine.EngineError, VerificationError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
