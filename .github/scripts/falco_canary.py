#!/usr/bin/env python3
"""Run the exact stock Falco image only on a GitHub-hosted Ubuntu runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any

import tomllib

SCHEMA = "bluefire.falco-hosted-canary/1"
SUPPLY_SCHEMA = "bluefire.falco-hosted-canary-supply/1"
SENSOR_NAME = "bluefire-falco-stock-canary"
EVENT_NAME = "bluefire-falco-event-canary"
INVENTORY_NAME = "bluefire-falco-stock-inventory"
VERSION_NAME = "bluefire-falco-stock-version"
CANARY_LABEL = "bluefire.falco.canary"
EVENT_LABEL = "bluefire.falco.event-canary"
EXPECTED_CAPS = ("BPF", "PERFMON", "SYS_PTRACE", "SYS_RESOURCE")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")
SAFE_CODE = re.compile(r"[a-z0-9][a-z0-9-]{0,79}\Z")
IPV4 = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/]")
ABSOLUTE_PRIVATE_PATH = re.compile(r"(?:^|[\s\"'])/(?:home|tmp|var|run|proc|sys|etc)(?:/|\Z)")
RULE_LINE = re.compile(r"^-\s+rule:\s*(.+?)\s*$")
ENABLED_LINE = re.compile(r"^\s+enabled:\s*(true|false)\s*$", re.IGNORECASE)
TOP_LEVEL_ITEM = re.compile(r"^-\s+")
TIMESTAMP = re.compile(
    r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})T"
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?Z\Z"
)


class CanaryError(RuntimeError):
    """A fail-closed canary stage did not prove its contract."""

    def __init__(self, stage: str, code: str) -> None:
        if not SAFE_CODE.fullmatch(stage) or not SAFE_CODE.fullmatch(code):
            raise ValueError("canary failures must use bounded public codes")
        super().__init__(f"{stage}:{code}")
        self.stage = stage
        self.code = code


def require(value: bool, stage: str, code: str) -> None:
    if not value:
        raise CanaryError(stage, code)


def _keys(value: dict[str, Any], expected: set[str], stage: str, code: str) -> None:
    require(set(value) == expected, stage, code)


def _string(value: Any, stage: str, code: str) -> str:
    require(isinstance(value, str) and bool(value), stage, code)
    return value


def load_supply(path: Path) -> dict[str, Any]:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise CanaryError("supply", "unreadable-metadata") from error
    require(isinstance(document, dict), "supply", "metadata-not-table")
    _keys(document, {"schema", "falco", "rules", "canary"}, "supply", "metadata-keys")
    require(document["schema"] == SUPPLY_SCHEMA, "supply", "metadata-schema")

    falco = document["falco"]
    rules = document["rules"]
    canary = document["canary"]
    require(isinstance(falco, dict), "supply", "falco-not-table")
    require(isinstance(rules, dict), "supply", "rules-not-table")
    require(isinstance(canary, dict), "supply", "canary-not-table")
    _keys(falco, {"version", "license", "image"}, "supply", "falco-keys")
    _keys(
        rules,
        {"release", "embedded_file", "sha256"},
        "supply",
        "rules-keys",
    )
    _keys(
        canary,
        {
            "rule",
            "priority",
            "source",
            "process",
            "argument_marker",
            "event_types",
            "engine",
            "engine_metric",
        },
        "supply",
        "canary-keys",
    )

    image = falco["image"]
    require(isinstance(image, dict), "supply", "image-not-table")
    _keys(
        image,
        {"repository", "reference", "index_digest", "platform", "manifest_digest", "labels"},
        "supply",
        "image-keys",
    )
    labels = image["labels"]
    require(isinstance(labels, dict), "supply", "labels-not-table")
    _keys(
        labels,
        {
            "org.opencontainers.image.licenses",
            "org.opencontainers.image.revision",
            "org.opencontainers.image.version",
        },
        "supply",
        "label-keys",
    )

    for value in (
        image["index_digest"],
        image["manifest_digest"],
        f"sha256:{rules['sha256']}",
    ):
        require(
            isinstance(value, str) and DIGEST.fullmatch(value) is not None, "supply", "bad-digest"
        )
    require(
        isinstance(labels["org.opencontainers.image.revision"], str)
        and COMMIT.fullmatch(labels["org.opencontainers.image.revision"]) is not None,
        "supply",
        "bad-commit",
    )
    require(image["platform"] == "linux/amd64", "supply", "bad-platform")
    require(image["reference"].endswith("@" + image["index_digest"]), "supply", "unpinned-image")
    require(
        labels["org.opencontainers.image.version"] == falco["version"], "supply", "label-version"
    )
    require(
        labels["org.opencontainers.image.licenses"] == falco["license"], "supply", "label-license"
    )
    require(canary["engine"] == "modern_ebpf", "supply", "engine-not-modern-ebpf")
    require(canary["engine_metric"] == "modern_bpf", "supply", "engine-metric")
    require(canary["argument_marker"] == "id_rsa", "supply", "marker-not-stock")
    require(canary["event_types"] == ["execve", "execveat"], "supply", "event-types")
    return document


def _yaml_scalar(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1]
    return text


def rule_inventory(text: str) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        match = RULE_LINE.match(line)
        if match:
            if current is not None:
                rules.append(current)
            current = {"name": _yaml_scalar(match.group(1)), "enabled": True}
            continue
        if current is not None:
            enabled = ENABLED_LINE.match(line)
            if enabled:
                current["enabled"] = enabled.group(1).lower() == "true"
            elif TOP_LEVEL_ITEM.match(line):
                rules.append(current)
                current = None
    if current is not None:
        rules.append(current)
    names = [item["name"] for item in rules]
    require(bool(rules), "rules", "empty-inventory")
    require(all(isinstance(name, str) and name for name in names), "rules", "invalid-rule-name")
    require(len(names) == len(set(names)), "rules", "duplicate-rule-name")
    return rules


def json_documents(data: bytes, stage: str, code: str) -> list[dict[str, Any]]:
    documents: list[dict[str, Any]] = []
    try:
        text = data.decode("utf-8")
        for line in text.splitlines():
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("not an object")
            documents.append(value)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise CanaryError(stage, code) from error
    return documents


def _number(value: Any) -> bool:
    return type(value) in (int, float) and value >= 0


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if type(value) is int:
        return "integer"
    if type(value) is float:
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "invalid"


def metrics_shape_receipt(documents: list[dict[str, Any]]) -> dict[str, Any]:
    shapes: dict[tuple[tuple[str, ...], tuple[tuple[str, str], ...]], int] = {}
    for document in documents:
        require(all(isinstance(key, str) for key in document), "metrics", "invalid-top-level-key")
        keys = tuple(sorted(document))
        types = tuple((key, _json_type(document[key])) for key in keys)
        shapes[(keys, types)] = shapes.get((keys, types), 0) + 1
    return {
        "documents": len(documents),
        "shapes": [
            {"count": count, "keys": list(keys), "types": dict(types)}
            for (keys, types), count in sorted(shapes.items())
        ],
    }


def metrics_summary(documents: list[dict[str, Any]], supply: dict[str, Any]) -> dict[str, Any]:
    require(bool(documents), "metrics", "no-snapshots")
    snapshots: list[dict[str, Any]] = []
    drop_counters: dict[str, int | float] = {}
    record_shapes = metrics_shape_receipt(documents)
    previous_sample = -1
    health_keys: set[str] = set()
    previous_processed = -1
    previous_events = -1
    rules_hash_key = "falco.sha256_rules_file.falco_rules_yaml"
    target_key = "falco.rules." + supply["canary"]["rule"].replace(" ", "_")
    for document in documents:
        require(set(document) == {"sample", "output_fields"}, "metrics", "wrong-record")
        sample = document.get("sample")
        require(type(sample) is int and sample >= 0, "metrics", "bad-sample")
        require(sample >= previous_sample, "metrics", "sample-regressed")
        previous_sample = sample
        fields = document.get("output_fields")
        require(isinstance(fields, dict), "metrics", "missing-fields")
        require(
            fields.get("falco.version") == supply["falco"]["version"], "metrics", "wrong-version"
        )
        require(
            fields.get("scap.engine_name") == supply["canary"]["engine_metric"],
            "metrics",
            "wrong-engine",
        )
        rule_hashes = {
            key: value
            for key, value in fields.items()
            if key.startswith("falco.sha256_rules_file.")
        }
        require(
            rule_hashes == {rules_hash_key: supply["rules"]["sha256"]}, "metrics", "wrong-rules"
        )
        events = fields.get("scap.n_evts")
        require(type(events) is int and events >= 0, "metrics", "bad-event-counter")
        require(events >= previous_events, "metrics", "event-counter-regressed")
        previous_events = events
        processed = fields.get("falco.num_evts")
        require(type(processed) is int and processed >= 0, "metrics", "bad-processed-counter")
        require(processed >= previous_processed, "metrics", "processed-counter-regressed")
        previous_processed = processed
        for key, value in fields.items():
            if "drop" in key.lower():
                require(_number(value), "metrics", "bad-drop-counter")
                previous_drop = drop_counters.get(key)
                require(
                    previous_drop is None or value >= previous_drop,
                    "metrics",
                    "drop-counter-regressed",
                )
                drop_counters[key] = value
            if (
                key
                in {
                    "falco.version",
                    "falco.num_evts",
                    "scap.engine_name",
                    "scap.n_evts",
                    "falco.outputs_queue_num_drops",
                    rules_hash_key,
                    target_key,
                }
                or "drop" in key.lower()
            ):
                health_keys.add(key)
        snapshots.append(fields)
    final = snapshots[-1]
    require("scap.n_drops" in drop_counters, "metrics", "missing-kernel-drop-total")
    require(
        "falco.outputs_queue_num_drops" in drop_counters, "metrics", "missing-output-drop-total"
    )
    incomplete_metric_keys = sorted(key for key, value in drop_counters.items() if value > 0)
    return {
        "snapshots": len(snapshots),
        "first_events": snapshots[0]["scap.n_evts"],
        "captured_events": final["scap.n_evts"],
        "first_processed_events": snapshots[0]["falco.num_evts"],
        "processed_events": final["falco.num_evts"],
        "dropped_events": drop_counters["scap.n_drops"],
        "output_drops": drop_counters["falco.outputs_queue_num_drops"],
        "complete": not incomplete_metric_keys,
        "incomplete_metric_keys": incomplete_metric_keys,
        "target_rule_matches": final.get(target_key),
        "drop_counters": dict(sorted(drop_counters.items())),
        "observed_keys": sorted(health_keys),
        "record_shapes": record_shapes,
    }


def timestamp_ns(value: Any) -> int:
    require(isinstance(value, str), "event", "bad-time")
    match = TIMESTAMP.fullmatch(value)
    require(match is not None, "event", "bad-time")
    import datetime as dt

    base = dt.datetime.strptime(
        f"{match.group('date')}T{match.group('clock')}", "%Y-%m-%dT%H:%M:%S"
    ).replace(tzinfo=dt.timezone.utc)
    fraction = (match.group("fraction") or "").ljust(9, "0")
    return int(base.timestamp()) * 1_000_000_000 + int(fraction or "0")


def scoped_events(
    documents: list[dict[str, Any]],
    supply: dict[str, Any],
    marker: str,
    container_id: str,
    tag: str,
    started_ns: int,
    finished_ns: int,
) -> list[dict[str, Any]]:
    require(CONTAINER_ID.fullmatch(container_id) is not None, "event", "bad-container-id")
    expected_container_id = container_id[:12]
    matches: list[dict[str, Any]] = []
    for document in documents:
        if document.get("rule") != supply["canary"]["rule"]:
            continue
        fields = document.get("output_fields")
        if not isinstance(fields, dict):
            continue
        arguments = fields.get("proc.args")
        if not isinstance(arguments, str) or marker not in arguments:
            continue
        require(document.get("priority") == supply["canary"]["priority"], "event", "wrong-priority")
        require(document.get("source") == supply["canary"]["source"], "event", "wrong-source")
        require(fields.get("proc.name") == supply["canary"]["process"], "event", "wrong-process")
        require(fields.get("evt.type") in supply["canary"]["event_types"], "event", "wrong-type")
        require(fields.get("container.id") == expected_container_id, "event", "wrong-container")
        require(
            fields.get("proc.aenv[BLUEFIRE_TAG]") == tag,
            "event",
            "wrong-environment-tag",
        )
        event_ns = timestamp_ns(document.get("time"))
        require(
            started_ns - 1_000_000_000 <= event_ns <= finished_ns + 1_000_000_000,
            "event",
            "outside-window",
        )
        matches.append(document)
    require(bool(matches), "event", "stock-rule-not-observed")
    return matches


def verify_boundary(document: dict[str, Any], sensor_dir: Path, tracefs: Path) -> dict[str, Any]:
    require(isinstance(document, dict), "boundary", "inspect-not-object")
    host = document.get("HostConfig")
    config = document.get("Config")
    mounts = document.get("Mounts")
    require(
        isinstance(host, dict) and isinstance(config, dict) and isinstance(mounts, list),
        "boundary",
        "inspect-shape",
    )
    require(host.get("Privileged") is False, "boundary", "privileged")
    require(host.get("NetworkMode") == "none", "boundary", "network")
    require(host.get("PidMode") in ("", "private"), "boundary", "pid-mode")
    require(host.get("IpcMode") in ("", "private"), "boundary", "ipc-mode")
    require(host.get("ReadonlyRootfs") is True, "boundary", "root-writable")
    cap_add = host.get("CapAdd") or []
    require(all(isinstance(item, str) for item in cap_add), "boundary", "capabilities")
    capabilities = [item.upper().removeprefix("CAP_") for item in cap_add]
    require(sorted(capabilities) == sorted(EXPECTED_CAPS), "boundary", "capabilities")
    cap_drop = host.get("CapDrop") or []
    require(all(isinstance(item, str) for item in cap_drop), "boundary", "cap-drop")
    require(
        [item.upper().removeprefix("CAP_") for item in cap_drop] == ["ALL"],
        "boundary",
        "cap-drop",
    )
    require(host.get("Devices") in (None, []), "boundary", "devices")
    require(not host.get("PortBindings"), "boundary", "ports")
    require(not host.get("Links"), "boundary", "links")
    security = host.get("SecurityOpt") or []
    require(
        len(security) == 1 and security[0] in ("no-new-privileges", "no-new-privileges:true"),
        "boundary",
        "security-options",
    )
    require(config.get("Hostname") == "falco-hosted-canary", "boundary", "hostname")
    labels = config.get("Labels") or {}
    require(labels.get(CANARY_LABEL) == "true", "boundary", "label")
    require(
        not any(key.startswith("bluefire.lab.range") for key in labels), "boundary", "range-label"
    )

    expected = {
        ("/proc", "/host/proc", False),
        (str(tracefs), "/sys/kernel/tracing", False),
        (str(sensor_dir), "/canary-private", True),
    }
    actual = {
        (item.get("Source"), item.get("Destination"), bool(item.get("RW")))
        for item in mounts
        if item.get("Type") == "bind"
    }
    require(actual == expected and len(mounts) == 3, "boundary", "mounts")
    require(
        all("/var/run/docker.sock" not in str(item) for item in mounts),
        "boundary",
        "docker-socket",
    )
    return {
        "network": "none",
        "pid_namespace": "private",
        "ipc_namespace": "private",
        "read_only_root": True,
        "capabilities": list(EXPECTED_CAPS),
        "no_new_privileges": True,
        "docker_socket": False,
        "device_mounts": 0,
        "bind_mounts": 3,
    }


def verify_event_container(
    document: dict[str, Any],
    probe_dir: Path,
    reference: str,
    image_id: str,
    marker: str,
    tag: str,
) -> tuple[str, dict[str, Any]]:
    require(isinstance(document, dict), "event", "container-inspect-not-object")
    host = document.get("HostConfig")
    config = document.get("Config")
    mounts = document.get("Mounts")
    require(
        isinstance(host, dict) and isinstance(config, dict) and isinstance(mounts, list),
        "event",
        "container-inspect-shape",
    )
    container_id = document.get("Id")
    require(
        isinstance(container_id, str) and CONTAINER_ID.fullmatch(container_id) is not None,
        "event",
        "bad-container-id",
    )
    require(document.get("Name") == f"/{EVENT_NAME}", "event", "wrong-container-name")
    require(document.get("Image") == image_id, "event", "wrong-container-image-id")
    require(config.get("Image") == reference, "event", "wrong-container-image-reference")
    require(document.get("Path") == "/bin/sh", "event", "wrong-container-entrypoint")
    require(
        document.get("Args")
        == [
            "-c",
            '/usr/bin/find /canary-probe -name "$1" -print',
            "bluefire-canary",
            marker,
        ],
        "event",
        "wrong-container-command",
    )
    require(host.get("Privileged") is False, "event", "container-privileged")
    require(host.get("NetworkMode") == "none", "event", "container-network")
    require(host.get("PidMode") in ("", "private"), "event", "container-pid-mode")
    require(host.get("IpcMode") in ("", "private"), "event", "container-ipc-mode")
    require(host.get("ReadonlyRootfs") is True, "event", "container-root-writable")
    require(not (host.get("CapAdd") or []), "event", "container-cap-add")
    cap_drop = host.get("CapDrop") or []
    require(all(isinstance(item, str) for item in cap_drop), "event", "container-cap-drop")
    require(
        [item.upper().removeprefix("CAP_") for item in cap_drop] == ["ALL"],
        "event",
        "container-cap-drop",
    )
    require(host.get("Devices") in (None, []), "event", "container-devices")
    require(not host.get("PortBindings"), "event", "container-ports")
    require(not host.get("Links"), "event", "container-links")
    security = host.get("SecurityOpt") or []
    require(
        len(security) == 1 and security[0] in ("no-new-privileges", "no-new-privileges:true"),
        "event",
        "container-security-options",
    )
    labels = config.get("Labels") or {}
    require(labels.get(EVENT_LABEL) == "true", "event", "container-label")
    require(CANARY_LABEL not in labels, "event", "sensor-label-on-event-container")
    environment = config.get("Env") or []
    require(f"BLUEFIRE_TAG={tag}" in environment, "event", "container-tag")
    actual_mounts = {
        (item.get("Source"), item.get("Destination"), bool(item.get("RW")))
        for item in mounts
        if item.get("Type") == "bind"
    }
    require(
        actual_mounts == {(str(probe_dir), "/canary-probe", False)} and len(mounts) == 1,
        "event",
        "container-mounts",
    )
    require(
        all("/var/run/docker.sock" not in str(item) for item in mounts),
        "event",
        "container-docker-socket",
    )
    return container_id, {
        "name": EVENT_NAME,
        "image_reference_verified": True,
        "image_config_digest_verified": True,
        "network": "none",
        "pid_namespace": "private",
        "ipc_namespace": "private",
        "read_only_root": True,
        "capabilities": [],
        "no_new_privileges": True,
        "docker_socket": False,
        "device_mounts": 0,
        "bind_mounts": 1,
        "container_id_prefix_length": 12,
    }


def bpf_ids(document: Any) -> set[int]:
    require(isinstance(document, list), "bpf", "snapshot-not-list")
    values: set[int] = set()
    for item in document:
        require(isinstance(item, dict) and type(item.get("id")) is int, "bpf", "snapshot-item")
        values.add(item["id"])
    return values


def bpf_closure(
    before: dict[str, set[int]],
    during: dict[str, set[int]],
    after: dict[str, set[int]],
) -> dict[str, Any]:
    introduced = {kind: during[kind] - before[kind] for kind in ("programs", "maps", "links")}
    require(bool(introduced["programs"]), "bpf", "no-programs-loaded")
    for kind in introduced:
        require(not (introduced[kind] & after[kind]), "bpf", f"{kind}-remain")
    return {
        "programs_loaded": len(introduced["programs"]),
        "maps_loaded": len(introduced["maps"]),
        "links_loaded": len(introduced["links"]),
        "introduced_state_removed": True,
    }


def commitment(data: bytes) -> dict[str, Any]:
    return {
        "bytes": len(data),
        "lines": len(data.splitlines()),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _walk_strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [text for item in value.values() for text in _walk_strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _walk_strings(item)]
    return [value] if isinstance(value, str) else []


def _validate_terminal_health(health: Any) -> None:
    require(isinstance(health, dict), "result", "health-shape")
    _keys(
        health,
        {
            "metrics_snapshots",
            "metrics_record_shapes",
            "captured_events",
            "captured_events_increased",
            "processed_events",
            "dropped_events",
            "output_drops",
            "target_rule_matches",
            "drop_counters",
            "incomplete_metric_keys",
            "observed_metric_keys",
            "falco_incomplete",
            "zero_loss",
        },
        "result",
        "health-keys",
    )
    require(
        type(health["metrics_snapshots"]) is int and health["metrics_snapshots"] > 0,
        "result",
        "health-snapshots",
    )
    require(health["captured_events_increased"] is True, "result", "health-event-counter")
    require(_number(health["captured_events"]), "result", "health-captured-events")
    require(_number(health["processed_events"]), "result", "health-processed-events")
    drop_counters = health["drop_counters"]
    require(
        isinstance(drop_counters, dict)
        and bool(drop_counters)
        and all(
            isinstance(key, str) and "drop" in key.lower() and _number(value)
            for key, value in drop_counters.items()
        ),
        "result",
        "health-drop-counters",
    )
    require(
        "scap.n_drops" in drop_counters and "falco.outputs_queue_num_drops" in drop_counters,
        "result",
        "health-required-drop-counters",
    )
    require(
        health["dropped_events"] == drop_counters["scap.n_drops"],
        "result",
        "health-kernel-drops",
    )
    require(
        health["output_drops"] == drop_counters["falco.outputs_queue_num_drops"],
        "result",
        "health-output-drops",
    )
    incomplete_keys = health["incomplete_metric_keys"]
    expected_incomplete = sorted(key for key, value in drop_counters.items() if value > 0)
    require(incomplete_keys == expected_incomplete, "result", "health-incomplete-keys")
    require(
        health["falco_incomplete"] is bool(incomplete_keys),
        "result",
        "health-incomplete-flag",
    )
    require(health["zero_loss"] is (not incomplete_keys), "result", "health-loss-flag")


def validate_public_result(document: dict[str, Any]) -> None:
    require(isinstance(document, dict), "result", "not-object")
    _keys(
        document,
        {
            "schema",
            "status",
            "failure",
            "supply",
            "runner",
            "boundary",
            "inventory",
            "startup",
            "event",
            "health",
            "drain",
            "cleanup",
            "raw_commitments",
        },
        "result",
        "top-level-keys",
    )
    require(document["schema"] == SCHEMA, "result", "schema")
    status = document["status"]
    require(status in ("passed", "incomplete", "failed"), "result", "status")
    failure = document["failure"]
    if status in ("passed", "incomplete"):
        require(failure is None, "result", "nonfailed-with-failure")
        _validate_terminal_health(document["health"])
        expected_status = "incomplete" if document["health"]["falco_incomplete"] else "passed"
        require(status == expected_status, "result", "status-health-mismatch")
    else:
        require(isinstance(failure, dict), "result", "failure-shape")
        _keys(failure, {"stage", "code"}, "result", "failure-keys")
        require(
            SAFE_CODE.fullmatch(str(failure["stage"])) is not None
            and SAFE_CODE.fullmatch(str(failure["code"])) is not None,
            "result",
            "failure-code",
        )
    encoded = json.dumps(document, sort_keys=True)
    require(IPV4.search(encoded) is None, "result", "address-leak")
    for text in _walk_strings(document):
        require(WINDOWS_PATH.search(text) is None, "result", "windows-path")
        require(ABSOLUTE_PRIVATE_PATH.search(text) is None, "result", "absolute-path")
        require("\n" not in text and "\r" not in text, "result", "multiline-string")
    cleanup = document["cleanup"]
    require(isinstance(cleanup, dict), "result", "cleanup-shape")
    _keys(
        cleanup,
        {
            "container_removed",
            "event_container_removed",
            "inventory_containers_removed",
            "private_data_removed",
            "probe_data_removed",
            "bpf_state_checked",
        },
        "result",
        "cleanup-keys",
    )


def _empty_report(supply: dict[str, Any]) -> dict[str, Any]:
    image = supply["falco"]["image"]
    return {
        "schema": SCHEMA,
        "status": "failed",
        "failure": {"stage": "preflight", "code": "not-run"},
        "supply": {
            "falco_version": supply["falco"]["version"],
            "falco_source_commit": image["labels"]["org.opencontainers.image.revision"],
            "image_index_digest": image["index_digest"],
            "image_manifest_digest": image["manifest_digest"],
            "image_config_digest": None,
            "image_verified": False,
            "rules_release": supply["rules"]["release"],
            "rules_sha256": supply["rules"]["sha256"],
            "rules_verified": False,
        },
        "runner": {
            "image_os": None,
            "image_version": None,
            "architecture": None,
            "kernel_release": None,
            "docker_version": None,
            "bpftool_version": None,
            "btf": False,
            "tracefs": False,
        },
        "boundary": None,
        "inventory": None,
        "startup": None,
        "event": None,
        "health": None,
        "drain": None,
        "cleanup": {
            "container_removed": False,
            "event_container_removed": False,
            "inventory_containers_removed": False,
            "private_data_removed": False,
            "probe_data_removed": False,
            "bpf_state_checked": False,
        },
        "raw_commitments": {},
    }


class CommandRunner:
    """Capture every command result privately and expose no raw stderr."""

    def __init__(self, private_dir: Path) -> None:
        self.private_dir = private_dir
        self.log_dir = private_dir / "commands"
        self.log_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.counter = 0

    def run(
        self,
        args: list[str],
        slug: str,
        stage: str,
        *,
        check: bool = True,
        timeout: int = 180,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        require(
            all(isinstance(arg, str) and "\x00" not in arg and "\n" not in arg for arg in args),
            stage,
            "bad-command",
        )
        self.counter += 1
        try:
            result = subprocess.run(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=timeout,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CanaryError(stage, f"{slug}-unavailable") from error
        stem = self.log_dir / f"{self.counter:03d}-{slug}"
        stem.with_suffix(".stdout").write_bytes(result.stdout)
        stem.with_suffix(".stderr").write_bytes(result.stderr)
        os.chmod(stem.with_suffix(".stdout"), 0o600)
        os.chmod(stem.with_suffix(".stderr"), 0o600)
        if check and result.returncode != 0:
            raise CanaryError(stage, f"{slug}-failed")
        return result


def hosted_policy(
    environ: dict[str, str], private_dir: Path, result: Path
) -> tuple[Path, Path, Path]:
    require(environ.get("GITHUB_ACTIONS") == "true", "runner-policy", "not-actions")
    require(
        environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "runner-policy", "not-github-hosted"
    )
    require(environ.get("RUNNER_OS") == "Linux", "runner-policy", "not-linux")
    require(environ.get("ImageOS") == "ubuntu24", "runner-policy", "not-ubuntu-24")
    require(platform.machine() == "x86_64", "runner-policy", "not-amd64")
    runner_temp_text = environ.get("RUNNER_TEMP")
    require(
        isinstance(runner_temp_text, str) and runner_temp_text.startswith("/"),
        "runner-policy",
        "runner-temp",
    )
    runner_temp = Path(runner_temp_text).resolve()
    private = private_dir.resolve(strict=False)
    public = result.resolve(strict=False)
    require(
        private.parent == runner_temp and private.name.startswith("falco-private-"),
        "runner-policy",
        "private-dir",
    )
    require(runner_temp in public.parents, "runner-policy", "result-dir")
    return runner_temp, private, public


def find_tracefs() -> Path:
    mounts: dict[str, str] = {}
    try:
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
            left, right = line.split(" - ", 1)
            mountpoint = left.split()[4].replace("\\040", " ")
            filesystem = right.split()[0]
            mounts[mountpoint] = filesystem
    except (OSError, UnicodeDecodeError, ValueError, IndexError) as error:
        raise CanaryError("runner-policy", "mountinfo-unreadable") from error
    for candidate in (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing")):
        if mounts.get(str(candidate)) == "tracefs" and candidate.is_dir():
            return candidate
    raise CanaryError("runner-policy", "tracefs-unavailable")


def _json_output(result: subprocess.CompletedProcess[bytes], stage: str, code: str) -> Any:
    try:
        return json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CanaryError(stage, code) from error


def _docker_inspect(runner: CommandRunner, name: str, slug: str, stage: str) -> dict[str, Any]:
    value = _json_output(
        runner.run(["docker", "inspect", name], slug, stage),
        stage,
        f"{slug}-json",
    )
    require(
        isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict),
        stage,
        f"{slug}-shape",
    )
    return value[0]


def _remove_container(runner: CommandRunner, name: str, slug: str) -> bool:
    inspect = runner.run(
        ["docker", "container", "inspect", name],
        f"{slug}-inspect",
        "cleanup",
        check=False,
    )
    if inspect.returncode == 0:
        runner.run(["docker", "rm", "--force", name], f"{slug}-remove", "cleanup", check=False)
    final = runner.run(
        ["docker", "container", "inspect", name],
        f"{slug}-verify",
        "cleanup",
        check=False,
    )
    if final.returncode == 0:
        return False
    listed = runner.run(
        ["docker", "container", "ls", "--all", "--no-trunc", "--format", "{{json .Names}}"],
        f"{slug}-list",
        "cleanup",
        check=False,
    )
    if listed.returncode != 0:
        return False
    try:
        names = {json.loads(line) for line in listed.stdout.decode("utf-8").splitlines()}
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return name not in names


def verify_image_and_rules(
    runner: CommandRunner, supply: dict[str, Any], report: dict[str, Any], private_dir: Path
) -> tuple[list[dict[str, Any]], str]:
    image = supply["falco"]["image"]
    reference = image["reference"]
    manifest_result = runner.run(
        [
            "docker",
            "buildx",
            "imagetools",
            "inspect",
            "--format",
            "{{json .Manifest}}",
            reference,
        ],
        "image-index",
        "supply",
    )
    manifest = _json_output(manifest_result, "supply", "image-index-json")
    require(isinstance(manifest, dict), "supply", "image-index-shape")
    require(manifest.get("digest") == image["index_digest"], "supply", "image-index-digest")
    platform_manifests = [
        item
        for item in manifest.get("manifests", [])
        if isinstance(item, dict)
        and item.get("platform") == {"architecture": "amd64", "os": "linux"}
    ]
    require(len(platform_manifests) == 1, "supply", "amd64-manifest-count")
    require(
        platform_manifests[0].get("digest") == image["manifest_digest"],
        "supply",
        "amd64-manifest-digest",
    )
    platform_result = runner.run(
        [
            "docker",
            "buildx",
            "imagetools",
            "inspect",
            "--format",
            "{{json .Manifest}}",
            f"{image['repository']}@{image['manifest_digest']}",
        ],
        "image-platform-manifest",
        "supply",
    )
    platform_manifest = _json_output(platform_result, "supply", "platform-manifest-json")
    require(
        isinstance(platform_manifest, dict)
        and platform_manifest.get("digest") == image["manifest_digest"],
        "supply",
        "platform-manifest",
    )

    runner.run(
        ["docker", "pull", "--platform", image["platform"], reference],
        "image-pull",
        "supply",
        timeout=300,
    )
    inspected = _json_output(
        runner.run(["docker", "image", "inspect", reference], "image-inspect", "supply"),
        "supply",
        "image-inspect-json",
    )
    require(isinstance(inspected, list) and len(inspected) == 1, "supply", "image-inspect-shape")
    local = inspected[0]
    require(
        local.get("Architecture") == "amd64" and local.get("Os") == "linux",
        "supply",
        "local-platform",
    )
    repo_digests = local.get("RepoDigests") or []
    require(
        any(
            isinstance(value, str) and value.endswith("@" + image["index_digest"])
            for value in repo_digests
        ),
        "supply",
        "local-index-digest",
    )
    labels = (local.get("Config") or {}).get("Labels") or {}
    require(
        all(labels.get(key) == value for key, value in image["labels"].items()),
        "supply",
        "image-labels",
    )
    image_id = local.get("Id")
    require(
        isinstance(image_id, str) and DIGEST.fullmatch(image_id) is not None,
        "supply",
        "image-config-digest",
    )
    report["supply"]["image_config_digest"] = image_id
    report["supply"]["image_verified"] = True

    rules_file = private_dir / "falco_rules.yaml"
    try:
        runner.run(
            [
                "docker",
                "create",
                "--name",
                INVENTORY_NAME,
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                reference,
                "/usr/bin/falco",
                "--version",
            ],
            "inventory-create",
            "rules",
        )
        runner.run(
            [
                "docker",
                "cp",
                f"{INVENTORY_NAME}:{supply['rules']['embedded_file']}",
                str(rules_file),
            ],
            "rules-copy",
            "rules",
        )
    finally:
        runner.run(
            ["docker", "rm", "--force", INVENTORY_NAME], "inventory-remove", "rules", check=False
        )
    require(rules_file.is_file() and not rules_file.is_symlink(), "rules", "copied-file")
    rules_data = rules_file.read_bytes()
    require(
        hashlib.sha256(rules_data).hexdigest() == supply["rules"]["sha256"], "rules", "file-digest"
    )
    inventory = rule_inventory(rules_data.decode("utf-8"))
    target = supply["canary"]["rule"]
    require(
        any(item == {"name": target, "enabled": True} for item in inventory),
        "rules",
        "target-not-enabled",
    )

    version_result = runner.run(
        [
            "docker",
            "run",
            "--rm",
            "--name",
            VERSION_NAME,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            reference,
            "/usr/bin/falco",
            "--version",
        ],
        "falco-version",
        "rules",
    )
    version_text = (version_result.stdout + version_result.stderr).decode("utf-8", errors="replace")
    expected_version = re.compile(
        rf"Falco version:\s*{re.escape(supply['falco']['version'])}(?:\s|\(|\Z)"
    )
    require(expected_version.search(version_text) is not None, "rules", "version-output")
    report["supply"]["rules_verified"] = True
    report["inventory"] = {
        "rules_total": len(inventory),
        "rules_enabled": sum(item["enabled"] for item in inventory),
        "rules_disabled": sum(not item["enabled"] for item in inventory),
        "enabled_rule_names": sorted(item["name"] for item in inventory if item["enabled"]),
        "disabled_rule_names": sorted(item["name"] for item in inventory if not item["enabled"]),
        "target_rule_enabled": True,
    }
    return inventory, image_id


def _bpftool_path() -> str:
    found = shutil.which("bpftool")
    if found:
        return found
    candidate = Path("/usr/sbin/bpftool")
    require(candidate.is_file(), "runner-policy", "bpftool-unavailable")
    return str(candidate)


def snapshot_bpf(runner: CommandRunner, bpftool: str, slug: str) -> dict[str, set[int]]:
    commands = {
        "programs": ["sudo", "-n", bpftool, "-j", "prog", "show"],
        "maps": ["sudo", "-n", bpftool, "-j", "map", "show"],
        "links": ["sudo", "-n", bpftool, "-j", "link", "show"],
    }
    return {
        kind: bpf_ids(
            _json_output(runner.run(command, f"bpf-{slug}-{kind}", "bpf"), "bpf", f"{kind}-json")
        )
        for kind, command in commands.items()
    }


def _read_root_file(
    runner: CommandRunner, path: Path, slug: str, *, allow_missing: bool = False
) -> bytes:
    result = runner.run(
        ["sudo", "-n", "cat", "--", str(path)],
        slug,
        "sensor",
        check=not allow_missing,
        timeout=30,
    )
    if allow_missing and result.returncode != 0:
        return b""
    return result.stdout


def _docker_logs(runner: CommandRunner) -> bytes:
    result = runner.run(
        ["docker", "logs", SENSOR_NAME],
        "sensor-logs",
        "sensor",
        check=False,
        timeout=30,
    )
    return result.stdout + result.stderr


def _sensor_state(runner: CommandRunner) -> dict[str, Any] | None:
    result = runner.run(
        ["docker", "inspect", "--format", "{{json .State}}", SENSOR_NAME],
        "sensor-state",
        "sensor",
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise CanaryError("sensor", "state-json") from error
    require(isinstance(value, dict), "sensor", "state-shape")
    return value


def _startup_markers(log: bytes, version: str) -> dict[str, bool]:
    text = log.decode("utf-8", errors="replace")
    return {
        "version": f"Falco version: {version}" in text,
        "stock_rules": "/etc/falco/falco_rules.yaml" in text,
        "loaded_syscall_source": "Loaded event sources: syscall" in text,
        "enabled_syscall_source": "Enabled event sources: syscall" in text,
        "modern_ebpf_open": "Opening 'syscall' source with modern BPF probe." in text,
        "ring_buffer": "One ring buffer every '2' CPUs." in text,
    }


def _operational_error_count(log: bytes) -> int:
    text = log.decode("utf-8", errors="replace")
    needles = (
        "An error occurred in an event source",
        "Error:",
        "[error]",
        "BPF program load failed",
        "failed to load",
        "failed to attach",
        "forcing termination",
    )
    return sum(1 for line in text.splitlines() if any(needle in line for needle in needles))


def _operational_error_categories(log: bytes) -> dict[str, int]:
    text = log.decode("utf-8", errors="replace").lower()
    categories = {
        "bpf-load": (
            "bpf program load failed",
            "failed to load bpf",
            "failed loading bpf",
        ),
        "bpf-attach": ("failed to attach",),
        "permission": ("operation not permitted", "permission denied"),
        "unsupported": ("not supported", "unsupported"),
        "resource": (
            "cannot allocate memory",
            "out of memory",
            "resource temporarily unavailable",
        ),
        "event-source": ("an error occurred in an event source",),
        "metrics-queue": ("stats queue reached maximum capacity",),
        "forced-termination": ("forcing termination",),
    }
    lines = text.splitlines()
    counts = {
        category: sum(1 for line in lines if any(needle in line for needle in needles))
        for category, needles in categories.items()
    }
    return {category: count for category, count in counts.items() if count}


def _startup_exit_receipt(inspected: dict[str, Any], log: bytes, version: str) -> dict[str, Any]:
    state_value = inspected.get("State")
    state = state_value if isinstance(state_value, dict) else {}
    restart_value = inspected.get("RestartCount")
    restart_count = restart_value if type(restart_value) is int and restart_value >= 0 else None
    error_lines = _operational_error_count(log)
    categories = _operational_error_categories(log)
    if categories:
        classification = sorted(categories)
    elif error_lines:
        classification = ["unclassified-error"]
    else:
        classification = ["no-matched-error"]
    return {
        "container_state": {
            "dead": state.get("Dead") is True,
            "exit_code": state.get("ExitCode") if type(state.get("ExitCode")) is int else None,
            "oom_killed": state.get("OOMKilled") is True,
            "restarting": state.get("Restarting") is True,
            "restart_count": restart_count,
            "runtime_error_present": bool(state.get("Error")),
        },
        "markers": _startup_markers(log, version),
        "operational_error_lines": error_lines,
        "operational_error_categories": categories,
        "classification": classification,
    }


def sensor_command(reference: str, rule: str, sensor_dir: Path, tracefs: Path) -> list[str]:
    appended_fields = json.dumps(
        {
            "match": {"rule": rule, "source": "syscall"},
            "extra_fields": [
                "container.id",
                "evt.type",
                "proc.name",
                "proc.args",
                "proc.aenv[BLUEFIRE_TAG]",
            ],
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    options = (
        "engine.kind=modern_ebpf",
        "watch_config_files=false",
        "json_output=true",
        "json_include_output_property=false",
        "json_include_message_property=false",
        "json_include_output_fields_property=true",
        "json_include_tags_property=false",
        "buffered_outputs=false",
        "stdout_output.enabled=false",
        "syslog_output.enabled=false",
        "file_output.enabled=true",
        "file_output.keep_alive=true",
        "file_output.filename=/canary-private/alerts.jsonl",
        "http_output.enabled=false",
        "program_output.enabled=false",
        "webserver.enabled=false",
        "log_stderr=true",
        "log_syslog=false",
        "log_level=info",
        "outputs_queue.capacity=0",
        "metrics.enabled=true",
        "metrics.interval=1s",
        "metrics.output_rule=false",
        "metrics.output_file=/canary-private/metrics.jsonl",
        "metrics.rules_counters_enabled=true",
        "metrics.resource_utilization_enabled=false",
        "metrics.state_counters_enabled=true",
        "metrics.kernel_event_counters_enabled=true",
        "metrics.kernel_event_counters_per_cpu_enabled=true",
        "metrics.libbpf_stats_enabled=false",
        "metrics.plugins_metrics_enabled=false",
        "metrics.kernel_iter_event_counters_enabled=true",
        "metrics.jemalloc_stats_enabled=false",
        "metrics.include_empty_values=true",
        f"append_output[]={appended_fields}",
    )
    command = [
        "docker",
        "run",
        "--detach",
        "--name",
        SENSOR_NAME,
        "--label",
        f"{CANARY_LABEL}=true",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
    ]
    for capability in EXPECTED_CAPS:
        command.extend(["--cap-add", capability])
    command.extend(
        [
            "--security-opt",
            "no-new-privileges:true",
            "--stop-timeout",
            "15",
            "--hostname",
            "falco-hosted-canary",
            "--mount",
            "type=bind,src=/proc,dst=/host/proc,readonly",
            "--mount",
            f"type=bind,src={tracefs},dst=/sys/kernel/tracing,readonly",
            "--mount",
            f"type=bind,src={sensor_dir},dst=/canary-private",
            reference,
            "/usr/bin/falco",
            "-r",
            "/etc/falco/falco_rules.yaml",
        ]
    )
    for option in options:
        command.extend(["-o", option])
    return command


def wait_ready(
    runner: CommandRunner,
    sensor_dir: Path,
    supply: dict[str, Any],
    report: dict[str, Any],
    *,
    timeout: int = 45,
) -> tuple[dict[str, Any], bytes]:
    deadline = time.monotonic() + timeout
    last_log = b""
    while time.monotonic() < deadline:
        state = _sensor_state(runner)
        if state is None:
            raise CanaryError("startup", "container-missing")
        if state.get("Running") is not True:
            last_log = _docker_logs(runner)
            inspected = _docker_inspect(
                runner,
                SENSOR_NAME,
                "sensor-exit-inspect",
                "startup",
            )
            report["startup"] = _startup_exit_receipt(
                inspected, last_log, supply["falco"]["version"]
            )
            raise CanaryError("startup", "sensor-exited")
        last_log = _docker_logs(runner)
        markers = _startup_markers(last_log, supply["falco"]["version"])
        metrics_data = _read_root_file(
            runner, sensor_dir / "metrics.jsonl", "metrics-readiness", allow_missing=True
        )
        if metrics_data and all(markers.values()):
            try:
                documents = json_documents(metrics_data, "metrics", "invalid-json")
                report["health"] = {"metrics_record_shapes": metrics_shape_receipt(documents)}
                summary = metrics_summary(documents, supply)
            except CanaryError as error:
                if error.code == "no-snapshots":
                    time.sleep(1)
                    continue
                raise
            require(summary["captured_events"] > 0, "startup", "no-events-captured")
            return summary, last_log
        time.sleep(1)
    raise CanaryError("startup", "readiness-timeout")


def event_container_command(
    reference: str,
    probe_dir: Path,
    marker: str,
    tag: str,
) -> list[str]:
    return [
        "docker",
        "create",
        "--name",
        EVENT_NAME,
        "--label",
        f"{EVENT_LABEL}=true",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--env",
        f"BLUEFIRE_TAG={tag}",
        "--mount",
        f"type=bind,src={probe_dir},dst=/canary-probe,readonly",
        "--entrypoint",
        "/bin/sh",
        reference,
        "-c",
        '/usr/bin/find /canary-probe -name "$1" -print',
        "bluefire-canary",
        marker,
    ]


def run_probe(
    runner: CommandRunner,
    runner_temp: Path,
    sensor_dir: Path,
    supply: dict[str, Any],
    image_id: str,
    *,
    timeout: int = 20,
) -> tuple[
    str,
    str,
    str,
    int,
    int,
    list[dict[str, Any]],
    list[dict[str, Any]],
    Path,
    dict[str, Any],
]:
    probe_dir = runner_temp / "falco-probe-stock-canary"
    require(not probe_dir.exists(), "event", "probe-dir-exists")
    probe_dir.mkdir(mode=0o700)
    token = secrets.token_hex(8)
    marker = f"{supply['canary']['argument_marker']}-{token}"
    tag = f"canary:{token}"
    (probe_dir / marker).write_bytes(b"")
    reference = supply["falco"]["image"]["reference"]
    runner.run(
        event_container_command(reference, probe_dir, marker, tag),
        "event-container-create",
        "event",
    )
    inspected = _docker_inspect(runner, EVENT_NAME, "event-container-boundary", "event")
    container_id, boundary = verify_event_container(
        inspected,
        probe_dir,
        reference,
        image_id,
        marker,
        tag,
    )

    started_ns = time.time_ns()
    runner.run(
        ["docker", "start", "--attach", EVENT_NAME],
        "event-container-start",
        "event",
        timeout=30,
    )
    finished_ns = time.time_ns()
    finished = _docker_inspect(runner, EVENT_NAME, "event-container-finished", "event")
    state = finished.get("State") or {}
    require(state.get("Running") is False, "event", "container-still-running")
    require(state.get("ExitCode") == 0, "event", "container-nonzero-exit")
    require(state.get("OOMKilled") is False, "event", "container-oom-killed")
    require(state.get("Error") in ("", None), "event", "container-runtime-error")
    require(finished.get("RestartCount") == 0, "event", "container-restarted")

    deadline = time.monotonic() + timeout
    last_error: CanaryError | None = None
    while time.monotonic() < deadline:
        raw = _read_root_file(
            runner, sensor_dir / "alerts.jsonl", "alerts-event", allow_missing=True
        )
        if raw:
            try:
                documents = json_documents(raw, "event", "invalid-alert-json")
                matches = scoped_events(
                    documents,
                    supply,
                    marker,
                    container_id,
                    tag,
                    started_ns,
                    finished_ns,
                )
                return (
                    marker,
                    tag,
                    container_id,
                    started_ns,
                    finished_ns,
                    documents,
                    matches,
                    probe_dir,
                    boundary,
                )
            except CanaryError as error:
                last_error = error
        sensor_state = _sensor_state(runner)
        require(
            sensor_state is not None and sensor_state.get("Running") is True,
            "event",
            "sensor-exited",
        )
        time.sleep(1)
    if last_error is not None and last_error.code != "stock-rule-not-observed":
        raise last_error
    raise CanaryError("event", "stock-rule-not-observed")


def wait_complete_metrics(
    runner: CommandRunner,
    sensor_dir: Path,
    supply: dict[str, Any],
    readiness: dict[str, Any],
    target_alerts: int,
    *,
    timeout: int = 15,
) -> tuple[dict[str, Any], bytes]:
    deadline = time.monotonic() + timeout
    last_data = b""
    while time.monotonic() < deadline:
        state = _sensor_state(runner)
        require(state is not None and state.get("Running") is True, "metrics", "sensor-exited")
        last_data = _read_root_file(
            runner, sensor_dir / "metrics.jsonl", "metrics-complete", allow_missing=True
        )
        if last_data:
            summary = metrics_summary(json_documents(last_data, "metrics", "invalid-json"), supply)
            target = summary["target_rule_matches"]
            if (
                summary["snapshots"] > readiness["snapshots"]
                and summary["captured_events"] > readiness["captured_events"]
                and type(target) is int
                and target >= target_alerts
            ):
                return summary, last_data
        time.sleep(1)
    raise CanaryError("metrics", "completion-timeout")


def stop_and_collect(
    runner: CommandRunner,
    sensor_dir: Path,
    supply: dict[str, Any],
    marker: str,
    container_id: str,
    tag: str,
    started_ns: int,
    finished_ns: int,
) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes, bytes]:
    runner.run(["docker", "stop", "--time", "10", SENSOR_NAME], "sensor-stop", "drain", timeout=30)
    inspected = _docker_inspect(runner, SENSOR_NAME, "sensor-final-inspect", "drain")
    state = inspected.get("State") or {}
    require(state.get("Running") is False, "drain", "still-running")
    require(state.get("ExitCode") == 0, "drain", "nonzero-exit")
    require(state.get("OOMKilled") is False, "drain", "oom-killed")
    require(state.get("Error") in ("", None), "drain", "runtime-error")
    require(inspected.get("RestartCount") == 0, "drain", "restarted")

    operational = _docker_logs(runner)
    markers = _startup_markers(operational, supply["falco"]["version"])
    require(all(markers.values()), "drain", "startup-marker-missing")
    error_count = _operational_error_count(operational)
    require(error_count == 0, "drain", "operational-error")

    uid = str(os.getuid())
    gid = str(os.getgid())
    runner.run(
        ["sudo", "-n", "chown", "-R", f"{uid}:{gid}", str(sensor_dir)],
        "sensor-output-chown",
        "drain",
    )
    alerts_path = sensor_dir / "alerts.jsonl"
    metrics_path = sensor_dir / "metrics.jsonl"
    require(alerts_path.is_file() and not alerts_path.is_symlink(), "drain", "alerts-file")
    require(metrics_path.is_file() and not metrics_path.is_symlink(), "drain", "metrics-file")
    alerts = alerts_path.read_bytes()
    metrics = metrics_path.read_bytes()
    require(alerts.endswith(b"\n") and metrics.endswith(b"\n"), "drain", "unterminated-output")
    require(len(alerts) <= 16 * 1024 * 1024, "drain", "alerts-too-large")
    require(len(metrics) <= 16 * 1024 * 1024, "drain", "metrics-too-large")
    alert_documents = json_documents(alerts, "drain", "invalid-alert-json")
    matches = scoped_events(
        alert_documents,
        supply,
        marker,
        container_id,
        tag,
        started_ns,
        finished_ns,
    )
    health = metrics_summary(json_documents(metrics, "metrics", "invalid-json"), supply)
    target_count = sum(
        document.get("rule") == supply["canary"]["rule"] for document in alert_documents
    )
    require(
        type(health["target_rule_matches"]) is int
        and health["target_rule_matches"] >= target_count,
        "drain",
        "target-counter-incomplete",
    )
    drain = {
        "signal": "SIGTERM",
        "exit_code": state["ExitCode"],
        "restarts": inspected["RestartCount"],
        "oom_killed": state["OOMKilled"],
        "operational_errors": error_count,
        "clean": True,
        "alerts": len(alert_documents),
        "scoped_events": len(matches),
    }
    startup = {
        "engine": supply["canary"]["engine"],
        "engine_metric": supply["canary"]["engine_metric"],
        "markers": markers,
        "alive_through_probe": True,
    }
    return startup, drain, alerts, metrics, operational


def _runner_versions(
    runner: CommandRunner, bpftool: str, tracefs: Path, report: dict[str, Any]
) -> None:
    runner.run(["sudo", "-n", "true"], "sudo-check", "runner-policy")
    docker = _json_output(
        runner.run(
            ["docker", "version", "--format", "{{json .}}"], "docker-version", "runner-policy"
        ),
        "runner-policy",
        "docker-version-json",
    )
    require(isinstance(docker, dict), "runner-policy", "docker-version-shape")
    server = docker.get("Server") or {}
    docker_version = server.get("Version")
    require(isinstance(docker_version, str) and docker_version, "runner-policy", "docker-version")
    bpftool_result = runner.run(
        ["sudo", "-n", bpftool, "version"], "bpftool-version", "runner-policy"
    )
    bpftool_line = bpftool_result.stdout.decode("utf-8", errors="replace").splitlines()
    require(bool(bpftool_line), "runner-policy", "bpftool-version")
    btf = Path("/sys/kernel/btf/vmlinux")
    require(btf.is_file() and os.access(btf, os.R_OK), "runner-policy", "btf-unavailable")
    report["runner"] = {
        "image_os": os.environ["ImageOS"],
        "image_version": os.environ.get("ImageVersion") or "unknown",
        "architecture": platform.machine(),
        "kernel_release": platform.release(),
        "docker_version": docker_version,
        "bpftool_version": bpftool_line[0],
        "btf": True,
        "tracefs": tracefs.is_dir(),
    }


def _remove_probe(probe_dir: Path) -> bool:
    if probe_dir.exists():
        shutil.rmtree(probe_dir)
    return not probe_dir.exists()


def _remove_private(runner: CommandRunner, private_dir: Path, runner_temp: Path) -> bool:
    require(private_dir.parent == runner_temp, "cleanup", "private-dir-boundary")
    if private_dir.exists():
        runner.run(
            [
                "sudo",
                "-n",
                "chown",
                "-R",
                f"{os.getuid()}:{os.getgid()}",
                str(private_dir),
            ],
            "private-chown",
            "cleanup",
            check=False,
        )
        try:
            shutil.rmtree(private_dir)
        except OSError:
            return False
    return not private_dir.exists()


def _write_report(path: Path, document: dict[str, Any]) -> None:
    validate_public_result(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def _read_report(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CanaryError("result", "unreadable") from error
    require(isinstance(value, dict), "result", "not-object")
    return value


def run_hosted(supply_path: Path, private_arg: Path, result_arg: Path) -> int:
    supply = load_supply(supply_path)
    runner_temp, private_dir, result = hosted_policy(os.environ, private_arg, result_arg)
    require(not private_dir.exists(), "runner-policy", "private-dir-exists")
    private_dir.mkdir(mode=0o700)
    runner = CommandRunner(private_dir)
    report = _empty_report(supply)
    probe_dir = runner_temp / "falco-probe-stock-canary"
    sensor_dir = private_dir / "sensor-output"
    baseline: dict[str, set[int]] | None = None
    during: dict[str, set[int]] | None = None
    closure_checked = False
    measurement_finished = False
    operational = b""
    alerts = b""
    metrics = b""
    failure: CanaryError | None = None

    try:
        tracefs = find_tracefs()
        bpftool = _bpftool_path()
        _runner_versions(runner, bpftool, tracefs, report)
        _, image_id = verify_image_and_rules(runner, supply, report, private_dir)

        baseline = snapshot_bpf(runner, bpftool, "before")
        runner.run(
            [
                "sudo",
                "-n",
                "install",
                "-d",
                "-m",
                "0700",
                "-o",
                "root",
                "-g",
                "root",
                str(sensor_dir),
            ],
            "sensor-output-create",
            "startup",
        )
        runner.run(
            sensor_command(
                supply["falco"]["image"]["reference"],
                supply["canary"]["rule"],
                sensor_dir,
                tracefs,
            ),
            "sensor-start",
            "startup",
            timeout=60,
        )
        inspect = _docker_inspect(runner, SENSOR_NAME, "sensor-boundary", "boundary")
        report["boundary"] = verify_boundary(inspect, sensor_dir, tracefs)
        readiness, operational = wait_ready(runner, sensor_dir, supply, report)
        during = snapshot_bpf(runner, bpftool, "during")

        (
            marker,
            tag,
            event_container_id,
            started_ns,
            finished_ns,
            alert_documents,
            matches,
            probe_dir,
            event_boundary,
        ) = run_probe(runner, runner_temp, sensor_dir, supply, image_id)
        report["event"] = {
            "rule": supply["canary"]["rule"],
            "priority": supply["canary"]["priority"],
            "source": supply["canary"]["source"],
            "event_types": sorted(
                {str((document.get("output_fields") or {}).get("evt.type")) for document in matches}
            ),
            "process": supply["canary"]["process"],
            "occurrences": len(matches),
            "origin": "digest-pinned-container",
            "scope": "standalone-compatibility-canary",
            "range_container_coverage_claimed": False,
            "route_or_ordinary_result_claimed": False,
            "container_boundary": event_boundary,
            "container_id_correlated": True,
            "environment_tag_correlated": True,
            "scoped_by_unique_argument_container_tag_and_time": True,
            "top_level_keys": sorted({key for document in matches for key in document}),
            "output_field_keys": sorted(
                {key for document in matches for key in (document.get("output_fields") or {})}
            ),
        }
        target_alerts = sum(
            document.get("rule") == supply["canary"]["rule"] for document in alert_documents
        )
        wait_complete_metrics(
            runner,
            sensor_dir,
            supply,
            readiness,
            target_alerts,
        )

        startup, drain, alerts, metrics, operational = stop_and_collect(
            runner,
            sensor_dir,
            supply,
            marker,
            event_container_id,
            tag,
            started_ns,
            finished_ns,
        )
        report["startup"] = startup
        report["drain"] = drain
        final_health = metrics_summary(json_documents(metrics, "metrics", "invalid-json"), supply)
        require(
            final_health["captured_events"] > readiness["captured_events"],
            "metrics",
            "event-counter-did-not-increase",
        )
        report["health"] = {
            "metrics_snapshots": final_health["snapshots"],
            "metrics_record_shapes": final_health["record_shapes"],
            "captured_events": final_health["captured_events"],
            "captured_events_increased": True,
            "processed_events": final_health["processed_events"],
            "dropped_events": final_health["dropped_events"],
            "output_drops": final_health["output_drops"],
            "target_rule_matches": final_health["target_rule_matches"],
            "drop_counters": final_health["drop_counters"],
            "incomplete_metric_keys": final_health["incomplete_metric_keys"],
            "observed_metric_keys": final_health["observed_keys"],
            "falco_incomplete": not final_health["complete"],
            "zero_loss": final_health["complete"],
        }
        after = snapshot_bpf(runner, bpftool, "after")
        report["startup"]["bpf"] = bpf_closure(baseline, during, after)
        closure_checked = True
        report["cleanup"]["bpf_state_checked"] = True
        require(_remove_container(runner, SENSOR_NAME, "sensor"), "cleanup", "sensor-remains")
        report["cleanup"]["container_removed"] = True
        require(
            _remove_container(runner, EVENT_NAME, "event-container"),
            "cleanup",
            "event-container-remains",
        )
        report["cleanup"]["event_container_removed"] = True
        report["raw_commitments"] = {
            "alerts": commitment(alerts),
            "metrics": commitment(metrics),
            "operational": commitment(operational),
        }
        measurement_finished = True
    except CanaryError as error:
        failure = error
        report["failure"] = {"stage": error.stage, "code": error.code}
    except Exception:
        failure = CanaryError("internal", "unexpected-error")
        report["failure"] = {"stage": failure.stage, "code": failure.code}
        try:
            (private_dir / "unexpected.txt").write_text(traceback.format_exc(), encoding="utf-8")
            os.chmod(private_dir / "unexpected.txt", 0o600)
        except OSError:
            pass
    finally:
        try:
            state = _sensor_state(runner)
        except CanaryError:
            state = None
        if state is not None:
            try:
                operational = _docker_logs(runner)
                if state.get("Running") is True:
                    runner.run(
                        ["docker", "stop", "--time", "10", SENSOR_NAME],
                        "sensor-final-stop",
                        "cleanup",
                        check=False,
                        timeout=30,
                    )
            except CanaryError:
                pass

        if baseline is not None and during is not None and not closure_checked:
            try:
                bpftool = _bpftool_path()
                after = snapshot_bpf(runner, bpftool, "cleanup-after")
                bpf_closure(baseline, during, after)
                report["cleanup"]["bpf_state_checked"] = True
            except CanaryError:
                report["cleanup"]["bpf_state_checked"] = False

        try:
            report["cleanup"]["container_removed"] = _remove_container(
                runner, SENSOR_NAME, "sensor-final"
            )
        except CanaryError:
            report["cleanup"]["container_removed"] = False
        try:
            report["cleanup"]["event_container_removed"] = _remove_container(
                runner, EVENT_NAME, "event-container-final"
            )
        except CanaryError:
            report["cleanup"]["event_container_removed"] = False
        inventory_removed = True
        for name, slug in (
            (INVENTORY_NAME, "inventory-final"),
            (VERSION_NAME, "version-final"),
        ):
            try:
                inventory_removed = _remove_container(runner, name, slug) and inventory_removed
            except CanaryError:
                inventory_removed = False
        report["cleanup"]["inventory_containers_removed"] = inventory_removed

        if not report["raw_commitments"]:
            try:
                raw_alerts = _read_root_file(
                    runner, sensor_dir / "alerts.jsonl", "alerts-final", allow_missing=True
                )
                raw_metrics = _read_root_file(
                    runner, sensor_dir / "metrics.jsonl", "metrics-final", allow_missing=True
                )
                if raw_alerts:
                    report["raw_commitments"]["alerts"] = commitment(raw_alerts)
                if raw_metrics:
                    report["raw_commitments"]["metrics"] = commitment(raw_metrics)
                if operational:
                    report["raw_commitments"]["operational"] = commitment(operational)
            except CanaryError:
                pass

        try:
            report["cleanup"]["probe_data_removed"] = _remove_probe(probe_dir)
        except OSError:
            report["cleanup"]["probe_data_removed"] = False
        try:
            report["cleanup"]["private_data_removed"] = _remove_private(
                runner, private_dir, runner_temp
            )
        except CanaryError:
            report["cleanup"]["private_data_removed"] = False

        cleanup_complete = all(report["cleanup"].values())
        if measurement_finished and cleanup_complete:
            report["status"] = "incomplete" if report["health"]["falco_incomplete"] else "passed"
            report["failure"] = None
        elif measurement_finished and not cleanup_complete:
            report["status"] = "failed"
            report["failure"] = {"stage": "cleanup", "code": "incomplete"}
        else:
            report["status"] = "failed"
            if failure is None:
                report["failure"] = {"stage": "internal", "code": "unproved"}
        _write_report(result, report)

    if report["status"] in ("passed", "incomplete"):
        if report["status"] == "incomplete":
            print("stock Falco hosted canary: INCOMPLETE measured-loss")
            return 0
        print("stock Falco hosted canary: PASS")
        return 0
    print(
        f"stock Falco hosted canary: FAIL {report['failure']['stage']}/{report['failure']['code']}",
        file=sys.stderr,
    )
    return 1


def cleanup_hosted(supply_path: Path, private_arg: Path, result_arg: Path) -> int:
    supply = load_supply(supply_path)
    runner_temp, private_dir, result = hosted_policy(os.environ, private_arg, result_arg)
    private_dir.mkdir(mode=0o700, exist_ok=True)
    runner = CommandRunner(private_dir)
    try:
        document = _read_report(result) if result.is_file() else _empty_report(supply)
    except CanaryError:
        document = _empty_report(supply)
        document["failure"] = {"stage": "result", "code": "unreadable"}

    removed = True
    try:
        document["cleanup"]["container_removed"] = _remove_container(
            runner, SENSOR_NAME, "cleanup-sensor"
        )
    except CanaryError:
        document["cleanup"]["container_removed"] = False
    removed = removed and document["cleanup"]["container_removed"]

    try:
        document["cleanup"]["event_container_removed"] = _remove_container(
            runner, EVENT_NAME, "cleanup-event-container"
        )
    except CanaryError:
        document["cleanup"]["event_container_removed"] = False
    removed = removed and document["cleanup"]["event_container_removed"]

    inventory_removed = True
    for name, slug in (
        (INVENTORY_NAME, "cleanup-inventory"),
        (VERSION_NAME, "cleanup-version"),
    ):
        try:
            inventory_removed = _remove_container(runner, name, slug) and inventory_removed
        except CanaryError:
            inventory_removed = False
    document["cleanup"]["inventory_containers_removed"] = inventory_removed
    removed = removed and inventory_removed

    probe_dir = runner_temp / "falco-probe-stock-canary"
    try:
        document["cleanup"]["probe_data_removed"] = _remove_probe(probe_dir)
    except OSError:
        document["cleanup"]["probe_data_removed"] = False
    removed = removed and document["cleanup"]["probe_data_removed"]

    try:
        document["cleanup"]["private_data_removed"] = _remove_private(
            runner, private_dir, runner_temp
        )
    except CanaryError:
        document["cleanup"]["private_data_removed"] = False
    removed = removed and document["cleanup"]["private_data_removed"]

    if document["status"] in ("passed", "incomplete") and not all(document["cleanup"].values()):
        document["status"] = "failed"
        document["failure"] = {"stage": "cleanup", "code": "incomplete"}
    _write_report(result, document)
    if removed:
        print("stock Falco canary cleanup: complete")
        return 0
    print("stock Falco canary cleanup: incomplete", file=sys.stderr)
    return 1


def validate_result(path: Path) -> int:
    document = _read_report(path)
    validate_public_result(document)
    print(f"stock Falco canary record: {document['status'].upper()}")
    return 0


def require_pass(path: Path) -> int:
    document = _read_report(path)
    validate_public_result(document)
    require(document["status"] in ("passed", "incomplete"), "result", "canary-did-not-finish")
    require(all(document["cleanup"].values()), "result", "cleanup-incomplete")
    require(document["supply"]["image_verified"] is True, "result", "image-unverified")
    require(document["supply"]["rules_verified"] is True, "result", "rules-unverified")
    require(document["startup"]["engine"] == "modern_ebpf", "result", "wrong-engine")
    boundary = document["boundary"]
    require(isinstance(boundary, dict), "result", "boundary-unproved")
    require(
        boundary.get("network") == "none"
        and boundary.get("pid_namespace") == "private"
        and boundary.get("ipc_namespace") == "private"
        and boundary.get("read_only_root") is True
        and sorted(boundary.get("capabilities") or []) == sorted(EXPECTED_CAPS)
        and boundary.get("no_new_privileges") is True
        and boundary.get("docker_socket") is False
        and boundary.get("device_mounts") == 0
        and boundary.get("bind_mounts") == 3,
        "result",
        "boundary-unproved",
    )
    require(
        document["event"]["scoped_by_unique_argument_container_tag_and_time"] is True,
        "result",
        "event-unscoped",
    )
    require(document["event"]["container_id_correlated"] is True, "result", "container-unproved")
    require(
        document["event"]["environment_tag_correlated"] is True,
        "result",
        "tag-unproved",
    )
    require(
        document["event"]["origin"] == "digest-pinned-container",
        "result",
        "wrong-event-origin",
    )
    require(
        document["event"]["scope"] == "standalone-compatibility-canary",
        "result",
        "wrong-event-scope",
    )
    require(
        document["event"]["range_container_coverage_claimed"] is False
        and document["event"]["route_or_ordinary_result_claimed"] is False,
        "result",
        "result-overclaimed",
    )
    require(document["drain"]["clean"] is True, "result", "drain-unproved")
    if document["status"] == "incomplete":
        print("stock Falco hosted compatibility: INCOMPLETE measured-loss")
    else:
        print("stock Falco hosted compatibility: PASS")
    return 0


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    for name in ("run", "cleanup"):
        command = commands.add_parser(name)
        command.add_argument("--supply", type=Path, required=True)
        command.add_argument("--private-dir", type=Path, required=True)
        command.add_argument("--result", type=Path, required=True)
    for name in ("validate-result", "require-pass"):
        command = commands.add_parser(name)
        command.add_argument("--result", type=Path, required=True)
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "run":
            return run_hosted(arguments.supply, arguments.private_dir, arguments.result)
        if arguments.command == "cleanup":
            return cleanup_hosted(arguments.supply, arguments.private_dir, arguments.result)
        if arguments.command == "validate-result":
            return validate_result(arguments.result)
        return require_pass(arguments.result)
    except CanaryError as error:
        print(f"stock Falco canary: FAIL {error.stage}/{error.code}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
