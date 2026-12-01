"""Parse the box's plain, auditable list of allowed targets.

The scope is deliberately not a policy language.  Each non-comment line is a
DNS name or IPv4 address, optionally followed by one TCP port.  The outer box
launcher turns these values into network policy and records the canonical
form's digest in the closure proof.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

MAX_SCOPE_BYTES = 64 * 1024
MAX_TARGETS = 256
MAX_LINE_LENGTH = 320

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_LEGACY_NUMERIC_ADDRESS = re.compile(
    r"(?:0x[0-9a-f]+|[0-9]+)(?:[.](?:0x[0-9a-f]+|[0-9]+)){0,3}\Z",
    re.ASCII,
)
_FORBIDDEN_NAMES = frozenset(
    {
        "gateway.docker.internal",
        "host.docker.internal",
        "instance-data",
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.azure.internal",
        "metadata.google.internal",
    }
)
_METADATA_ADDRESSES = frozenset(
    {
        ipaddress.IPv4Address("100.100.100.200"),
        ipaddress.IPv4Address("168.63.129.16"),
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
    }
)


class ScopeError(ValueError):
    """The scope cannot be enforced as a plain target list."""


@dataclass(frozen=True, slots=True)
class ScopeTarget:
    """One canonical host, with an optional TCP port."""

    host: str
    port: int | None = None

    @property
    def canonical(self) -> str:
        """Return the exact line used by policy generation and evidence."""

        if self.port is None:
            return self.host
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class Scope:
    """An immutable, canonical scope list."""

    targets: tuple[ScopeTarget, ...]

    @property
    def canonical_text(self) -> str:
        """Return UTF-8 text with one canonical target per line."""

        return "".join(f"{target.canonical}\n" for target in self.targets)

    @property
    def sha256(self) -> str:
        """Digest the exact canonical bytes installed as network policy."""

        return hashlib.sha256(self.canonical_text.encode("utf-8")).hexdigest()


def _fail(line_number: int, reason: str) -> ScopeError:
    return ScopeError(f"scope line {line_number}: {reason}")


def _split_port(value: str, line_number: int) -> tuple[str, int | None]:
    if value.count(":") > 1:
        raise _fail(line_number, "IPv6 and multi-part targets are not supported")
    if ":" not in value:
        return value, None

    host, port_text = value.rsplit(":", 1)
    if not host or not port_text or not port_text.isascii() or not port_text.isdecimal():
        raise _fail(line_number, "a port must be a decimal number from 1 to 65535")
    port = int(port_text, 10)
    if not 1 <= port <= 65535:
        raise _fail(line_number, "a port must be a decimal number from 1 to 65535")
    return host, port


def _canonical_ipv4(value: str, line_number: int) -> str | None:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None

    if address in _METADATA_ADDRESSES:
        raise _fail(line_number, "cloud metadata addresses are outside every scope")
    if address.is_loopback:
        raise _fail(line_number, "loopback addresses are outside every scope")
    if address.is_link_local:
        raise _fail(line_number, "link-local addresses are outside every scope")
    if address.is_multicast:
        raise _fail(line_number, "multicast addresses are outside every scope")
    if address.is_unspecified:
        raise _fail(line_number, "the unspecified address is outside every scope")
    if address.is_reserved or address == ipaddress.IPv4Address("255.255.255.255"):
        raise _fail(line_number, "reserved or broadcast addresses are outside every scope")
    if not (address.is_global or address.is_private):
        raise _fail(line_number, "the address is not global or private unicast")
    return str(address)


def _canonical_name(value: str, line_number: int) -> str:
    try:
        name = value.encode("ascii").decode("ascii").lower()
    except UnicodeError as error:
        raise _fail(line_number, "DNS names must use ASCII or their punycode form") from error

    if len(name) > 253:
        raise _fail(line_number, "DNS name is longer than 253 characters")
    if name.endswith("."):
        raise _fail(line_number, "DNS names must not end in a dot")
    if name in _FORBIDDEN_NAMES or name.endswith(".docker.internal"):
        raise _fail(line_number, f"{name} names a host or metadata service outside the box")
    if _LEGACY_NUMERIC_ADDRESS.fullmatch(name):
        raise _fail(line_number, "legacy numeric address forms are not accepted as DNS names")
    if not name or any(_DNS_LABEL.fullmatch(label) is None for label in name.split(".")):
        raise _fail(line_number, "target is not a conservative DNS name or IPv4 address")
    return name


def _parse_target(value: str, line_number: int) -> ScopeTarget:
    if len(value) > MAX_LINE_LENGTH:
        raise _fail(line_number, f"target is longer than {MAX_LINE_LENGTH} characters")
    host_text, port = _split_port(value, line_number)
    host = _canonical_ipv4(host_text, line_number)
    if host is None:
        host = _canonical_name(host_text, line_number)
    return ScopeTarget(host=host, port=port)


def parse_scope(text: str) -> Scope:
    """Parse already-decoded scope text and return its canonical form.

    Comments occupy a whole line after optional whitespace.  Inline comments
    are intentionally not accepted: every policy-bearing character remains
    visible in the canonical target.
    """

    if text.startswith("\ufeff"):
        raise ScopeError("scope must be UTF-8 without a byte-order mark")
    try:
        encoded_size = len(text.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise ScopeError("scope is not valid Unicode text") from error
    if encoded_size > MAX_SCOPE_BYTES:
        raise ScopeError(f"scope is larger than {MAX_SCOPE_BYTES} bytes")
    if any(ord(character) < 32 and character not in "\r\n\t" for character in text):
        raise ScopeError("scope contains a control character")

    targets: list[ScopeTarget] = []
    seen: set[str] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        value = raw_line.strip()
        if not value or value.startswith("#"):
            continue
        target = _parse_target(value, line_number)
        if target.canonical in seen:
            raise _fail(line_number, f"duplicate target {target.canonical}")
        seen.add(target.canonical)
        targets.append(target)
        if len(targets) > MAX_TARGETS:
            raise ScopeError(f"scope has more than {MAX_TARGETS} targets")

    if not targets:
        raise ScopeError("scope must name at least one target")
    return Scope(tuple(targets))


def parse_scope_bytes(data: bytes) -> Scope:
    """Decode strict UTF-8 bytes, with a size bound, and parse the scope."""

    if len(data) > MAX_SCOPE_BYTES:
        raise ScopeError(f"scope is larger than {MAX_SCOPE_BYTES} bytes")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ScopeError("scope is not valid UTF-8") from error
    return parse_scope(text)


def load_scope(path: Path) -> Scope:
    """Read and parse a scope file without accepting an oversized file."""

    size = path.stat().st_size
    if size > MAX_SCOPE_BYTES:
        raise ScopeError(f"scope is larger than {MAX_SCOPE_BYTES} bytes")
    return parse_scope_bytes(path.read_bytes())
