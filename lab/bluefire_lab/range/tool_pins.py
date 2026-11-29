"""Declare and prove published Ubuntu tools used by a range path.

A host package list says only that a package was requested. It does not prove
which version the finished container holds. A spec may therefore declare the
package, host, Ubuntu snapshot and exact version of a published path tool in
its top-level ``tools`` list. The engine checks those declarations with
``dpkg-query`` in the running host before any path work.

Only the five canonical provenance fields returned here are safe to carry
into a manifest, recording or retained run. Probe stderr, tool output, home
folders and files produced by a tool are never retained as provenance.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from .spec import PACKAGE, SNAPSHOT, read

DECLARATION_KEYS = frozenset({"package", "host", "version", "snapshot"})
RECORD_KEYS = frozenset({"package", "host", "declared_version", "observed_version", "snapshot"})
MAX_TOOLS = 16
# This covers the Ubuntu binary versions used by range tools and keeps an
# observed value safe to include in an error or JSON record.
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~-]*\Z")


class ToolPinError(ValueError):
    """A tool declaration or its observed package identity is not exact."""


class ProbeResult(Protocol):
    returncode: int
    stdout: str


@dataclass(frozen=True)
class ToolPin:
    package: str
    host: str
    declared_version: str
    snapshot: str

    def record(self, observed_version: str | None) -> dict[str, str | None]:
        """The complete, deliberately small manifest form of this pin."""

        return {
            "package": self.package,
            "host": self.host,
            "declared_version": self.declared_version,
            "observed_version": observed_version,
            "snapshot": self.snapshot,
        }


class VerificationError(ToolPinError):
    """One or more probes failed, with safe partial records for the manifest."""

    def __init__(self, failures: Sequence[str], records: Sequence[dict[str, str | None]]):
        self.failures = tuple(failures)
        self.records = [dict(record) for record in records]
        super().__init__("published tool verification failed: " + "; ".join(self.failures))


def _mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise ToolPinError(f"{where} must be a mapping")
    return value


def declarations(document: object) -> tuple[ToolPin, ...]:
    """Read canonical tool pins from a raw spec document.

    This does not make an unaccepted spec valid. The range spec loader still
    decides which top-level keys are allowed before a ``Run`` is constructed.
    Keeping the reader here lets the schema owner add that one key without
    adding a second version-bearing package model to ``Host``.
    """

    spec = _mapping(document, "the spec")
    raw = spec.get("tools")
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw or len(raw) > MAX_TOOLS:
        raise ToolPinError(f"tools must be a non-empty list of at most {MAX_TOOLS} declarations")

    base = _mapping(spec.get("base"), "base")
    apt_snapshot = base.get("apt_snapshot")
    if not isinstance(apt_snapshot, str) or SNAPSHOT.fullmatch(apt_snapshot) is None:
        raise ToolPinError("base.apt_snapshot must be an Ubuntu snapshot timestamp")
    hosts = _mapping(spec.get("hosts"), "hosts")

    found: list[ToolPin] = []
    identities: set[tuple[str, str]] = set()
    packages: set[str] = set()
    for number, value in enumerate(raw, start=1):
        where = f"tools[{number}]"
        entry = _mapping(value, where)
        if set(entry) != DECLARATION_KEYS:
            missing = sorted(DECLARATION_KEYS - set(entry))
            extra = sorted(set(entry) - DECLARATION_KEYS)
            details = []
            if missing:
                details.append("lacks " + ", ".join(missing))
            if extra:
                details.append("has unknown keys " + ", ".join(extra))
            raise ToolPinError(f"{where} " + " and ".join(details))

        package = entry["package"]
        host = entry["host"]
        version = entry["version"]
        snapshot = entry["snapshot"]
        if not isinstance(package, str) or PACKAGE.fullmatch(package) is None:
            raise ToolPinError(f"{where}.package must be an Ubuntu package name")
        if not isinstance(host, str) or host not in hosts:
            raise ToolPinError(f"{where}.host must name a host in the spec")
        if not isinstance(version, str) or VERSION.fullmatch(version) is None:
            raise ToolPinError(f"{where}.version must be an exact Debian package version")
        if not isinstance(snapshot, str) or SNAPSHOT.fullmatch(snapshot) is None:
            raise ToolPinError(f"{where}.snapshot must be an Ubuntu snapshot timestamp")
        if snapshot != apt_snapshot:
            raise ToolPinError(f"{where}.snapshot differs from base.apt_snapshot")

        host_settings = _mapping(hosts[host], f"hosts.{host}")
        host_packages = host_settings.get("packages")
        if host_settings.get("kind") != "attacker":
            raise ToolPinError(f"{where}.host must be an attacker host")
        if host_settings.get("image") is not None:
            raise ToolPinError(f"{where}.host must be built from base.apt_snapshot")
        if not isinstance(host_packages, list) or package not in host_packages:
            raise ToolPinError(f"{where}.package is not in hosts.{host}.packages")

        identity = (host, package)
        if identity in identities:
            raise ToolPinError(f"tools repeats the {package} package on {host}")
        # source.tools and comparisons identify a tool by its name. Refuse an
        # ambiguous package name even if two host/package pairs differ.
        if package in packages:
            raise ToolPinError(f"tools declares {package} on more than one host")
        identities.add(identity)
        packages.add(package)
        found.append(ToolPin(package, host, version, snapshot))
    return tuple(found)


def from_text(text: str) -> tuple[ToolPin, ...]:
    """Read declarations from the exact spec text kept by ``Spec``."""

    return declarations(read(text)) if text else ()


def declared_records(pins: Sequence[ToolPin]) -> list[dict[str, str | None]]:
    """Manifest records before the running containers have been probed."""

    return [pin.record(None) for pin in pins]


def query(package: str) -> str:
    """The non-mutating command run inside the package's declared host."""

    if PACKAGE.fullmatch(package) is None:
        raise ToolPinError("the package probe was given an invalid package name")
    show = "${Package}\\t${Status}\\t${Version}\\n"
    return f"dpkg-query --show --showformat={shlex.quote(show)} -- {shlex.quote(package)}"


def verify(pins: Sequence[ToolPin], probe: Callable[[str, str], ProbeResult]) -> list[dict[str, str | None]]:
    """Probe every pin and return records only when all versions match exactly.

    The callback receives the declared host and a command. The engine binds it
    to that host's container through ``Run.execute``. Probe output is parsed,
    never copied into the records or an error.
    """

    records: list[dict[str, str | None]] = []
    failures: list[str] = []
    for pin in pins:
        observed: str | None = None
        problem: str | None = None
        try:
            done = probe(pin.host, query(pin.package))
        except Exception:  # noqa: BLE001 - probe details must not enter retained provenance
            records.append(pin.record(None))
            failures.append(f"{pin.host}: package {pin.package} could not be queried")
            continue
        if done.returncode != 0:
            problem = f"{pin.host}: package {pin.package} was not reported installed"
        else:
            rows = done.stdout.splitlines()
            fields = rows[0].split("\t") if len(rows) == 1 else []
            if len(fields) != 3:
                problem = f"{pin.host}: package {pin.package} returned malformed package status"
            else:
                package, status, version = fields
                if package != pin.package or status != "install ok installed":
                    problem = f"{pin.host}: package {pin.package} was not reported installed exactly"
                elif VERSION.fullmatch(version) is None:
                    problem = f"{pin.host}: package {pin.package} returned a malformed version"
                else:
                    observed = version
                    if observed != pin.declared_version:
                        problem = (
                            f"{pin.host}: package {pin.package} has version {observed}, "
                            f"not declared version {pin.declared_version}"
                        )
        records.append(pin.record(observed))
        if problem:
            failures.append(problem)
    if failures:
        raise VerificationError(failures, records)
    return records


def verified_records(document: object, value: object) -> list[dict[str, str | None]]:
    """Rebuild and require canonical successful provenance from stored JSON."""

    pins = declarations(document)
    if not pins:
        if value in (None, []):
            return []
        raise ToolPinError("manifest.tools has entries absent from the tracked spec")
    if not isinstance(value, list) or len(value) != len(pins):
        raise ToolPinError("manifest.tools does not exactly cover the tracked declarations")

    canonical: list[dict[str, str | None]] = []
    for number, (pin, raw) in enumerate(zip(pins, value, strict=True), start=1):
        where = f"manifest.tools[{number}]"
        entry = _mapping(raw, where)
        if set(entry) != RECORD_KEYS:
            raise ToolPinError(f"{where} is not canonical published-tool provenance")
        observed = entry.get("observed_version")
        if not isinstance(observed, str) or VERSION.fullmatch(observed) is None:
            raise ToolPinError(f"{where} has no observed package version")
        expected = pin.record(observed)
        if dict(entry) != expected:
            raise ToolPinError(f"{where} differs from the tracked declaration")
        if observed != pin.declared_version:
            raise ToolPinError(f"{where} did not observe the declared package version")
        canonical.append(expected)
    return canonical


def verified_from_text(text: str, value: object) -> list[dict[str, str | None]]:
    """Require canonical stored provenance against exact tracked spec text."""

    return verified_records(read(text), value)
