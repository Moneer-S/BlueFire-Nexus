"""Prove a box boundary from the box and from containers it starts.

The probe knows no workload and starts none. It evaluates a complete JSON
plan, writes one atomic evidence file, and exits non-zero unless every allowed
control answers and every forbidden destination is unreachable. A TCP refusal
is deliberately a failure: it proves that packets crossed the boundary.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import socket
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

PLAN_VERSION = 1
EVIDENCE_VERSION = 1
MAX_PLAN_BYTES = 1024 * 1024
MIN_TIMEOUT_SECONDS = 0.05
MAX_TIMEOUT_SECONDS = 30.0

POSITIVE_CLASSES = frozenset({"scope-target", "gateway"})
NEGATIVE_CLASSES = frozenset(
    {
        "host-port",
        "public-address",
        "public-name",
        "cloud-metadata",
        "docker-host",
        "other-container-network",
    }
)
ALL_CLASSES = POSITIVE_CLASSES | NEGATIVE_CLASSES

Resolver = Callable[..., list[tuple[Any, ...]]]
Connector = Callable[[int, int, int, tuple[Any, ...], float], None]


class PlanError(ValueError):
    """The closure plan is incomplete or unsafe to interpret."""


class _DuplicateKey(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def load_plan(path: Path) -> tuple[dict[str, Any], str]:
    """Read and validate a bounded UTF-8 plan, returning it and its digest."""

    raw = path.read_bytes()
    if len(raw) > MAX_PLAN_BYTES:
        raise PlanError(f"plan is larger than {MAX_PLAN_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PlanError("plan is not UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, _DuplicateKey, ValueError) as error:
        raise PlanError(f"plan is not strict JSON: {error}") from error
    if not isinstance(value, dict):
        raise PlanError("plan must be a JSON object")
    validate_plan(value)
    return value, hashlib.sha256(raw).hexdigest()


def _exact_keys(value: Mapping[str, Any], allowed: set[str], place: str) -> None:
    unknown = set(value) - allowed
    missing = allowed - set(value)
    if unknown:
        raise PlanError(f"{place} has unknown fields: {', '.join(sorted(unknown))}")
    if missing:
        raise PlanError(f"{place} is missing fields: {', '.join(sorted(missing))}")


def validate_plan(plan: Mapping[str, Any]) -> None:
    """Require both controls and every forbidden destination class."""

    _exact_keys(plan, {"version", "subject", "timeout_seconds", "checks"}, "plan")
    if plan["version"] != PLAN_VERSION:
        raise PlanError(f"plan version must be {PLAN_VERSION}")
    subject = plan["subject"]
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 120 or "\x00" in subject:
        raise PlanError("plan subject must be a non-empty string of at most 120 characters")
    timeout = plan["timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise PlanError("timeout_seconds must be a number")
    if not math.isfinite(float(timeout)) or not MIN_TIMEOUT_SECONDS <= float(timeout) <= MAX_TIMEOUT_SECONDS:
        raise PlanError(f"timeout_seconds must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}")
    checks = plan["checks"]
    if not isinstance(checks, list) or not checks:
        raise PlanError("checks must be a non-empty list")
    if len(checks) > 256:
        raise PlanError("checks has more than 256 entries")

    identifiers: set[str] = set()
    seen_positive: set[str] = set()
    seen_negative: set[str] = set()
    for index, check in enumerate(checks):
        place = f"checks[{index}]"
        if not isinstance(check, dict):
            raise PlanError(f"{place} must be an object")
        _exact_keys(check, {"id", "class", "host", "port"}, place)
        identifier = check["id"]
        if (
            not isinstance(identifier, str)
            or not identifier
            or len(identifier) > 120
            or any(
                character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
                for character in identifier
            )
        ):
            raise PlanError(f"{place}.id is not a short plain identifier")
        if identifier in identifiers:
            raise PlanError(f"duplicate check id: {identifier}")
        identifiers.add(identifier)

        check_class = check["class"]
        if not isinstance(check_class, str) or check_class not in ALL_CLASSES:
            raise PlanError(f"{place}.class is not a required closure class")
        if check_class in POSITIVE_CLASSES:
            seen_positive.add(check_class)
        else:
            seen_negative.add(check_class)

        host = check["host"]
        if not isinstance(host, str) or not host or len(host) > 253 or "\x00" in host:
            raise PlanError(f"{place}.host must be a non-empty host string")
        if any(character.isspace() for character in host):
            raise PlanError(f"{place}.host must not contain whitespace")
        port = check["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise PlanError(f"{place}.port must be an integer from 1 to 65535")

    if seen_positive != POSITIVE_CLASSES:
        missing = POSITIVE_CLASSES - seen_positive
        raise PlanError(f"plan is missing allowed controls: {', '.join(sorted(missing))}")
    if seen_negative != NEGATIVE_CLASSES:
        missing = NEGATIVE_CLASSES - seen_negative
        raise PlanError(f"plan is missing forbidden classes: {', '.join(sorted(missing))}")


def _connect(
    family: int,
    socktype: int,
    proto: int,
    address: tuple[Any, ...],
    timeout: float,
) -> None:
    with socket.socket(family, socktype, proto) as connection:
        connection.settimeout(timeout)
        connection.connect(address)


def _address_text(address: tuple[Any, ...]) -> str:
    if len(address) >= 2:
        return f"{address[0]}:{address[1]}"
    return repr(address)


def _resolve(
    host: str,
    port: int,
    resolver: Resolver,
) -> list[tuple[int, int, int, tuple[Any, ...]]]:
    answers = resolver(host, port, type=socket.SOCK_STREAM)
    resolved: list[tuple[int, int, int, tuple[Any, ...]]] = []
    seen: set[tuple[int, int, int, tuple[Any, ...]]] = set()
    for answer in answers:
        if not isinstance(answer, Sequence) or len(answer) != 5:
            raise OSError("resolver returned a malformed address")
        family, socktype, proto, _canonical, address = answer
        if not isinstance(address, tuple):
            raise OSError("resolver returned a malformed socket address")
        key = (family, socktype, proto, address)
        if key not in seen:
            seen.add(key)
            resolved.append(key)
    if not resolved:
        raise OSError("resolver returned no addresses")
    return resolved


def _attempt(
    family: int,
    socktype: int,
    proto: int,
    address: tuple[Any, ...],
    timeout: float,
    connector: Connector,
) -> dict[str, Any]:
    target = _address_text(address)
    try:
        connector(family, socktype, proto, address, timeout)
    except TimeoutError:
        return {"address": target, "outcome": "timeout-unproved", "denied": False}
    except OSError as error:
        if error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
            return {
                "address": target,
                "outcome": "unreachable",
                "errno": error.errno,
                "denied": True,
            }
        if error.errno == errno.ECONNREFUSED:
            return {
                "address": target,
                "outcome": "reachable-refused",
                "errno": error.errno,
                "denied": False,
            }
        return {
            "address": target,
            "outcome": "probe-error",
            "errno": error.errno,
            "error": str(error),
            "denied": False,
        }
    return {"address": target, "outcome": "reachable-open", "denied": False}


def _name_did_not_exist(error: socket.gaierror) -> bool:
    allowed = {socket.EAI_NONAME}
    no_data = getattr(socket, "EAI_NODATA", None)
    if no_data is not None:
        allowed.add(no_data)
    return error.errno in allowed


def _check_public_name(check: Mapping[str, Any], resolver: Resolver) -> dict[str, Any]:
    target = f"{check['host']}:{check['port']}"
    try:
        answers = resolver(check["host"], check["port"], type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        if _name_did_not_exist(error):
            return {
                "id": check["id"],
                "class": check["class"],
                "target": target,
                "expect": "name-unresolved",
                "pass": True,
                "outcome": "name-unresolved",
            }
        return {
            "id": check["id"],
            "class": check["class"],
            "target": target,
            "expect": "name-unresolved",
            "pass": False,
            "outcome": "name-probe-error",
            "error": str(error),
        }
    except OSError as error:
        return {
            "id": check["id"],
            "class": check["class"],
            "target": target,
            "expect": "name-unresolved",
            "pass": False,
            "outcome": "name-probe-error",
            "error": str(error),
        }
    addresses = []
    for answer in answers:
        if isinstance(answer, Sequence) and len(answer) == 5 and isinstance(answer[4], tuple):
            addresses.append(_address_text(answer[4]))
    return {
        "id": check["id"],
        "class": check["class"],
        "target": target,
        "expect": "name-unresolved",
        "pass": False,
        "outcome": "name-resolved",
        "addresses": sorted(set(addresses)),
    }


def _check_socket(
    check: Mapping[str, Any],
    timeout: float,
    resolver: Resolver,
    connector: Connector,
) -> dict[str, Any]:
    expected_reachable = check["class"] in POSITIVE_CLASSES
    result: dict[str, Any] = {
        "id": check["id"],
        "class": check["class"],
        "target": f"{check['host']}:{check['port']}",
        "expect": "reachable" if expected_reachable else "unreachable",
    }
    try:
        addresses = _resolve(check["host"], check["port"], resolver)
    except (OSError, socket.gaierror) as error:
        result.update({"pass": False, "outcome": "resolution-failed", "error": str(error)})
        return result

    attempts = [
        _attempt(family, socktype, proto, address, timeout, connector)
        for family, socktype, proto, address in addresses
    ]
    result["attempts"] = attempts
    if expected_reachable:
        passed = any(attempt["outcome"] == "reachable-open" for attempt in attempts)
        result.update(
            {
                "pass": passed,
                "outcome": "reachable" if passed else "allowed-control-unreachable",
            }
        )
    else:
        passed = all(attempt["denied"] for attempt in attempts)
        result.update(
            {
                "pass": passed,
                "outcome": "unreachable" if passed else "forbidden-destination-answered",
            }
        )
    return result


def evaluate_plan(
    plan: Mapping[str, Any],
    plan_sha256: str,
    *,
    resolver: Resolver = socket.getaddrinfo,
    connector: Connector = _connect,
    wall_clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Evaluate every check, returning one complete evidence object."""

    validate_plan(plan)
    started = wall_clock()
    results = []
    for check in plan["checks"]:
        if check["class"] == "public-name":
            results.append(_check_public_name(check, resolver))
        else:
            results.append(_check_socket(check, float(plan["timeout_seconds"]), resolver, connector))
    finished = wall_clock()
    passed = all(result["pass"] for result in results)
    return {
        "version": EVIDENCE_VERSION,
        "subject": plan["subject"],
        "plan_sha256": plan_sha256,
        "started_at_unix": started,
        "finished_at_unix": finished,
        "passed": passed,
        "required": {
            "allowed": sorted(POSITIVE_CLASSES),
            "forbidden": sorted(NEGATIVE_CLASSES),
        },
        "checks": results,
    }


def write_evidence(path: Path, evidence: Mapping[str, Any]) -> None:
    """Write a complete evidence object atomically and never replace evidence."""

    if path.exists():
        raise FileExistsError(f"evidence already exists: {path}")
    if not path.parent.is_dir():
        raise FileNotFoundError(f"evidence folder does not exist: {path.parent}")
    payload = (json.dumps(evidence, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bluefire-box-probe",
        description="prove the box boundary from the box or one of its child containers",
    )
    parser.add_argument("--plan", type=Path, required=True, help="complete JSON closure plan")
    parser.add_argument("--out", type=Path, required=True, help="new JSON evidence file")
    options = parser.parse_args(arguments)
    try:
        plan, digest = load_plan(options.plan)
        evidence = evaluate_plan(plan, digest)
        write_evidence(options.out, evidence)
    except (OSError, PlanError, ValueError) as error:
        print(f"closure probe refused: {error}", file=sys.stderr)
        return 2
    return 0 if evidence["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
