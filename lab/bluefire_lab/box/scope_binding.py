"""Bind retained plain scope names to the fixed local foundation targets.

The foundation deliberately supports only reserved ``.invalid`` names. This
module turns exact canonical scope bytes into the disposable IPv4 targets owned
by the hosted proof and emits one canonical, credential-free artifact. The
artifact never chooses its own mapping: verification recompiles it from the
retained scope bytes and the fixed edge topology.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any

from . import edge as edge_contract
from . import scope as scope_contract

BINDINGS_FILENAME = "scope-bindings.json"
BINDINGS_KIND = "bluefire-foundation-local-scope-bindings"
BINDINGS_VERSION = 1
DEFAULT_SCOPE_PORT = 8080
MAX_FOUNDATION_TARGETS = 16
MAX_BINDINGS_BYTES = 64 * 1024

_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class ScopeBindingError(ValueError):
    """The retained scope cannot produce the exact local binding contract."""


@dataclass(frozen=True, slots=True)
class ScopeBinding:
    """One ordered source target and its proof-owned numeric endpoint."""

    source: str
    identifier: str
    address: str
    port: int
    protocol: str = "tcp"
    egress: str = "scope"


@dataclass(frozen=True, slots=True)
class ScopeBindings:
    """The complete deterministic binding for one canonical scope list."""

    scope_sha256: str
    bindings: tuple[ScopeBinding, ...]

    @property
    def canonical_scope_bytes(self) -> bytes:
        """Reconstruct the exact retained plain scope from ordered sources."""

        return "".join(f"{binding.source}\n" for binding in self.bindings).encode("utf-8")

    @property
    def allowed_endpoints(self) -> tuple[edge_contract.AllowedEndpoint, ...]:
        """Return the exact endpoint objects consumed by the external edge."""

        return tuple(
            edge_contract.AllowedEndpoint(
                identifier=binding.identifier,
                address=binding.address,
                port=binding.port,
                egress="scope",
            )
            for binding in self.bindings
        )

    @property
    def sha256(self) -> str:
        """Digest the canonical ``scope-bindings.json`` bytes."""

        return hashlib.sha256(encode_scope_bindings(self)).hexdigest()


def _fail(message: str) -> ScopeBindingError:
    return ScopeBindingError(message)


def _canonical_scope(scope_bytes: bytes) -> scope_contract.Scope:
    if type(scope_bytes) is not bytes:
        raise _fail("retained scope must be exact bytes")
    try:
        declared = scope_contract.parse_scope_bytes(scope_bytes)
    except scope_contract.ScopeError as error:
        raise _fail(f"retained scope is invalid: {error}") from error
    canonical = declared.canonical_text.encode("utf-8")
    if scope_bytes != canonical:
        raise _fail("retained scope is not its exact canonical plain text")
    if len(declared.targets) > MAX_FOUNDATION_TARGETS:
        raise _fail(f"foundation scope has more than {MAX_FOUNDATION_TARGETS} local targets")
    return declared


def compile_foundation_scope(scope_bytes: bytes) -> ScopeBindings:
    """Compile exact retained scope bytes into the fixed disposable endpoints."""

    declared = _canonical_scope(scope_bytes)
    topology = edge_contract.EdgeTopology()
    try:
        scope_network = ipaddress.IPv4Network(topology.scope_network, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as error:
        raise _fail("fixed scope network is invalid") from error

    bindings: list[ScopeBinding] = []
    for index, target in enumerate(declared.targets, start=1):
        try:
            ipaddress.IPv4Address(target.host)
        except ipaddress.AddressValueError as error:
            if not target.host.endswith(".invalid"):
                raise _fail("foundation scope supports only reserved .invalid target names") from error
        else:
            raise _fail("foundation scope does not accept literal addresses without an uplink contract")

        address = scope_network.network_address + 9 + index
        if address not in scope_network or address in {
            scope_network.network_address,
            scope_network.broadcast_address,
            scope_network.network_address + 1,
        }:
            raise _fail("fixed scope binding overlaps an edge or non-host address")
        bindings.append(
            ScopeBinding(
                source=target.canonical,
                identifier=f"scope-{index}",
                address=str(address),
                port=target.port or DEFAULT_SCOPE_PORT,
            )
        )

    result = ScopeBindings(scope_sha256=declared.sha256, bindings=tuple(bindings))
    for index, endpoint in enumerate(result.allowed_endpoints):
        if endpoint.egress != "scope" or ipaddress.IPv4Address(endpoint.address) not in scope_network:
            raise _fail(f"compiled scope binding[{index}] is outside the fixed scope network")
    return result


def _artifact(bindings: ScopeBindings) -> dict[str, Any]:
    return {
        "bindings": [
            {
                "address": binding.address,
                "egress": binding.egress,
                "identifier": binding.identifier,
                "port": binding.port,
                "protocol": binding.protocol,
                "source": binding.source,
            }
            for binding in bindings.bindings
        ],
        "kind": BINDINGS_KIND,
        "scope_sha256": bindings.scope_sha256,
        "version": BINDINGS_VERSION,
    }


def _encode_unchecked(bindings: ScopeBindings) -> bytes:
    return (
        json.dumps(
            _artifact(bindings),
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("ascii")


def _validate_value(bindings: ScopeBindings) -> ScopeBindings:
    if type(bindings) is not ScopeBindings:
        raise _fail("scope bindings must use the exact contract type")
    if type(bindings.bindings) is not tuple or not bindings.bindings:
        raise _fail("scope bindings must contain at least one target")
    if type(bindings.scope_sha256) is not str or _SHA256.fullmatch(bindings.scope_sha256) is None:
        raise _fail("scope bindings digest is not canonical SHA-256")
    for index, binding in enumerate(bindings.bindings):
        if type(binding) is not ScopeBinding:
            raise _fail("scope bindings contain an invalid row type")
        if any(
            type(getattr(binding, field)) is not str
            for field in ("source", "identifier", "address", "protocol", "egress")
        ):
            raise _fail(f"scope binding[{index}] contains a non-string field")
        if type(binding.port) is not int or not 1 <= binding.port <= 65535:
            raise _fail(f"scope binding[{index}] port is not an exact integer")
    expected = compile_foundation_scope(bindings.canonical_scope_bytes)
    if bindings != expected:
        raise _fail("scope bindings differ from the deterministic retained scope mapping")
    return expected


def encode_scope_bindings(bindings: ScopeBindings) -> bytes:
    """Return the one canonical JSON encoding for a compiled binding."""

    return _encode_unchecked(_validate_value(bindings))


def _reject_constant(value: str) -> None:
    raise _fail(f"scope bindings contain non-finite JSON value {value}")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if type(key) is not str:
            raise _fail("scope bindings contain a non-string JSON key")
        if key in value:
            raise _fail(f"scope bindings contain duplicate JSON key {key}")
        value[key] = item
    return value


def _exact_object(value: Any, keys: set[str], *, place: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise _fail(f"{place} has unknown or missing fields")
    return value


def _parse_artifact(raw: bytes) -> ScopeBindings:
    if type(raw) is not bytes or not raw or len(raw) > MAX_BINDINGS_BYTES:
        raise _fail(f"scope bindings must contain 1 to {MAX_BINDINGS_BYTES} bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise _fail("scope bindings must be UTF-8 without a byte-order mark")
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except UnicodeDecodeError as error:
        raise _fail("scope bindings are not valid UTF-8") from error
    except json.JSONDecodeError as error:
        raise _fail("scope bindings are not valid JSON") from error
    except RecursionError as error:
        raise _fail("scope bindings JSON nesting is too deep") from error

    artifact = _exact_object(
        value,
        {"bindings", "kind", "scope_sha256", "version"},
        place="scope bindings artifact",
    )
    if (
        type(artifact["kind"]) is not str
        or artifact["kind"] != BINDINGS_KIND
        or type(artifact["version"]) is not int
        or artifact["version"] != BINDINGS_VERSION
    ):
        raise _fail("scope bindings kind or version is not supported")
    if type(artifact["scope_sha256"]) is not str or _SHA256.fullmatch(artifact["scope_sha256"]) is None:
        raise _fail("scope bindings digest is not canonical SHA-256")
    rows = artifact["bindings"]
    if type(rows) is not list or not 1 <= len(rows) <= MAX_FOUNDATION_TARGETS:
        raise _fail("scope bindings row count is outside the foundation limit")

    parsed: list[ScopeBinding] = []
    row_keys = {"address", "egress", "identifier", "port", "protocol", "source"}
    for index, item in enumerate(rows):
        row = _exact_object(item, row_keys, place=f"scope binding[{index}]")
        if any(
            type(row[field]) is not str for field in ("address", "egress", "identifier", "protocol", "source")
        ):
            raise _fail(f"scope binding[{index}] contains a non-string field")
        if type(row["port"]) is not int or not 1 <= row["port"] <= 65535:
            raise _fail(f"scope binding[{index}] port is not an exact integer")
        parsed.append(
            ScopeBinding(
                source=row["source"],
                identifier=row["identifier"],
                address=row["address"],
                port=row["port"],
                protocol=row["protocol"],
                egress=row["egress"],
            )
        )
    return ScopeBindings(scope_sha256=artifact["scope_sha256"], bindings=tuple(parsed))


def parse_scope_bindings(raw: bytes) -> ScopeBindings:
    """Parse one artifact and require its own fixed mapping and canonical bytes."""

    observed = _parse_artifact(raw)
    expected = _validate_value(observed)
    if raw != _encode_unchecked(expected):
        raise _fail("scope bindings are not in the exact canonical JSON encoding")
    return expected


def validate_scope_bindings(scope_bytes: bytes, raw: bytes) -> ScopeBindings:
    """Recompute an artifact from retained scope bytes and compare it exactly."""

    expected = compile_foundation_scope(scope_bytes)
    observed = parse_scope_bindings(raw)
    if observed != expected or raw != _encode_unchecked(expected):
        raise _fail("scope bindings differ from the retained canonical scope")
    return expected
