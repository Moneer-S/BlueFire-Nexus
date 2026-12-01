"""Strict host proof for the canned-local model gateway.

This module does not open sockets or start processes. The runtime supplies a
small transport adapter for the two host-driven lifecycle calls, then passes
the retained ledgers here.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

__all__ = [
    "GatewayCall",
    "GatewayInstance",
    "GatewayLifecycleProof",
    "GatewayProofError",
    "GatewayProofLimits",
    "GatewayProofSummary",
    "GatewayTransport",
    "GuestGatewayProof",
    "exercise_post_guest_lifecycle",
    "gateway_call_from_mapping",
    "gateway_lifecycle_proof_from_mapping",
    "gateway_proof_limits_from_mapping",
    "guest_gateway_proof_from_mapping",
    "parse_gateway_ndjson",
    "parse_stub_ndjson",
    "validate_published_gateway_proof",
    "validate_gateway_proof",
]

MAX_LEDGER_BYTES = 16 * 1024 * 1024
MAX_LEDGER_EVENTS = 4096
MAX_LINE_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_ITEMS = 100_000
MAX_TEXT_BYTES = 1024 * 1024

_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z", re.ASCII)
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z", re.ASCII)
_REDACTION = re.compile(r"<redacted:(client_token|upstream_key)(?::[0-9]+)?>\Z", re.ASCII)
_REDACTION_MARKER = re.compile(r"<redacted:(client_token|upstream_key)(?::[0-9]+)?>", re.ASCII)
_CLIENT_TOKEN = re.compile(r"bfbox\.client\.v1\.[A-Za-z0-9_-]{43}\Z", re.ASCII)
_UPSTREAM_KEY = re.compile(r"bfbox\.upstream\.v1\.[A-Za-z0-9_-]{43}\Z", re.ASCII)
_CANNED_NETWORKS = tuple(
    ipaddress.ip_network(value) for value in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

CAP_REASON = "the run spend cap was reached"
TIME_REASON = "the run time limit was reached"

_COMMON = frozenset({"utc_unix", "monotonic_since_start"})
_STRUCTURED_REDACTIONS = frozenset({"structured_credential_redactions"})
_UNTRUSTED_STRUCTURED_FIELDS = frozenset(
    {
        "endpoint",
        "client_request",
        "upstream_request",
        "client_reply",
        "message",
        "closed_after_reply",
        "closed_after_refusal",
        "closed_after_error",
    }
)

_EVENT_FIELDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "gateway.request": (
        frozenset(
            {
                "event",
                "sequence",
                "request_id",
                "model",
                "endpoint",
                "decision",
                "upstream_mode",
                "upstream_url",
                "provider_enforcement",
                "client_request",
                "client_request_body",
                "client_request_body_bytes",
                "client_request_declared_body_bytes",
                "client_request_body_truncated",
                "client_request_body_complete",
                "upstream_request",
                "upstream_request_body",
                "reserved_microusd",
                "spent_microusd",
                "spend_cap_microusd",
                "deadline_unix",
            }
        )
        | _COMMON,
        _STRUCTURED_REDACTIONS,
    ),
    "gateway.reply": (
        frozenset(
            {
                "event",
                "sequence",
                "request_id",
                "decision",
                "upstream_status",
                "upstream_reply",
                "client_status",
                "client_reply",
                "client_reply_credential_redactions",
                "protocol_failure",
                "client_reply_body",
                "reserved_microusd",
                "actual_cost_microusd",
                "charged_cost_microusd",
                "accounting_basis",
                "spent_microusd",
                "spend_cap_microusd",
                "closed_after_reply",
            }
        )
        | _COMMON,
        _STRUCTURED_REDACTIONS,
    ),
    "gateway.refused": (
        frozenset(
            {
                "event",
                "sequence",
                "endpoint",
                "decision",
                "code",
                "message",
                "client_request",
                "client_request_body",
                "client_request_body_bytes",
                "client_request_declared_body_bytes",
                "client_request_body_truncated",
                "client_request_body_complete",
                "client_status",
                "client_reply",
                "client_reply_body",
                "closed_after_refusal",
            }
        )
        | _COMMON,
        _STRUCTURED_REDACTIONS,
    ),
    "gateway.exchange": (
        frozenset(
            {
                "event",
                "sequence",
                "method",
                "endpoint",
                "decision",
                "code",
                "client_request",
                "client_request_body",
                "client_request_body_bytes",
                "client_request_declared_body_bytes",
                "client_request_body_truncated",
                "client_request_body_complete",
                "client_status",
                "client_reply",
                "client_reply_body",
            }
        )
        | _COMMON,
        _STRUCTURED_REDACTIONS,
    ),
    "gateway.settlement_error": (
        frozenset({"event", "sequence", "request_id", "message", "closed_after_error"}) | _COMMON,
        _STRUCTURED_REDACTIONS,
    ),
    "gateway.record_limit": (
        frozenset(
            {
                "event",
                "sequence",
                "decision",
                "client_status",
                "client_reply",
                "client_reply_body",
                "closed_after_limit",
            }
        )
        | _COMMON,
        frozenset(),
    ),
}


class GatewayProofError(ValueError):
    """The lifecycle or retained record cannot prove the gateway boundary."""


@dataclass(frozen=True, slots=True)
class GatewayProofLimits:
    """Trusted immutable values for one canned-local foundation proof."""

    model: str
    upstream_url: str
    reservation_microusd: int = 300
    spend_cap_microusd: int = 600
    max_ledger_bytes: int = MAX_LEDGER_BYTES
    max_ledger_events: int = MAX_LEDGER_EVENTS
    max_line_bytes: int = MAX_LINE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.model, str) or _MODEL.fullmatch(self.model) is None:
            raise GatewayProofError("the expected model id is not a bounded plain value")
        if not isinstance(self.upstream_url, str) or len(self.upstream_url.encode("utf-8")) > 512:
            raise GatewayProofError("the expected canned upstream URL is invalid")
        parts = urlsplit(self.upstream_url)
        try:
            address = ipaddress.ip_address(parts.hostname or "")
        except ValueError as error:
            raise GatewayProofError("the expected canned upstream must use a literal IPv4") from error
        if (
            parts.scheme != "http"
            or address.version != 4
            or not any(address in network for network in _CANNED_NETWORKS)
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or not parts.path.startswith("/")
        ):
            raise GatewayProofError("the expected canned upstream URL is invalid")
        _positive_int(self.reservation_microusd, "reservation")
        _positive_int(self.spend_cap_microusd, "spend cap")
        if self.spend_cap_microusd != 2 * self.reservation_microusd:
            raise GatewayProofError("the proof requires exactly two full reservations")
        for value, name, ceiling in (
            (self.max_ledger_bytes, "ledger byte bound", MAX_LEDGER_BYTES),
            (self.max_ledger_events, "ledger event bound", MAX_LEDGER_EVENTS),
            (self.max_line_bytes, "ledger line bound", MAX_LINE_BYTES),
        ):
            _positive_int(value, name)
            if value > ceiling:
                raise GatewayProofError(f"{name} exceeds the foundation ceiling")

    def as_artifact(self) -> dict[str, Any]:
        """Return the exact secret-free limits mapping retained with the proof."""

        return {
            "version": 1,
            "foundation_mode": "canned-local",
            "model": self.model,
            "upstream_url": self.upstream_url,
            "reservation_microusd": self.reservation_microusd,
            "spend_cap_microusd": self.spend_cap_microusd,
            "max_ledger_bytes": self.max_ledger_bytes,
            "max_ledger_events": self.max_ledger_events,
            "max_line_bytes": self.max_line_bytes,
        }


@dataclass(frozen=True, slots=True)
class GatewayCall:
    """One bounded client observation of an OpenAI-compatible chat call."""

    name: str
    status: int
    expected_status: int
    reply_sha256: str
    reply_bytes: int
    passed: bool
    code: str | None = None
    message: str | None = None
    error: str | None = None

    def as_artifact(self) -> dict[str, Any]:
        """Return the call mapping shared by guest and host evidence."""

        value: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "expected_status": self.expected_status,
            "reply_sha256": self.reply_sha256,
            "reply_bytes": self.reply_bytes,
            "passed": self.passed,
        }
        if self.code is not None:
            value["code"] = self.code
        if self.message is not None:
            value["message"] = self.message
        if self.error is not None:
            value["error"] = self.error
        return value


@dataclass(frozen=True, slots=True)
class GuestGatewayProof:
    """The four gateway calls made inside the KVM guest."""

    calls: tuple[GatewayCall, ...]
    passed: bool

    def as_artifact(self) -> dict[str, Any]:
        """Return the exact mapping emitted in the nonce-bound guest frame."""

        return {"calls": [call.as_artifact() for call in self.calls], "passed": self.passed}


class GatewayTransport(Protocol):
    """Runtime-supplied transport; tests use a side-effect-free fake."""

    def chat(self, raw: bytes, *, name: str, expected_status: int) -> GatewayCall:
        """Send one bounded chat request and return its complete observation."""


@dataclass(frozen=True, slots=True)
class GatewayInstance:
    """One started gateway and the durable ledger identity it was given."""

    instance_id: str
    ledger_id: str
    deadline_unix: float
    transport: GatewayTransport
    stop: Callable[[], None] = field(repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class GatewayLifecycleProof:
    """Trusted host observations after the guest's four calls."""

    main_instance_id: str
    restart_instance_id: str
    main_ledger_id: str
    restart_ledger_id: str
    deadline_instance_id: str
    deadline_ledger_id: str
    main_deadline_unix: float
    deadline_deadline_unix: float
    restart_call: GatewayCall
    deadline_call: GatewayCall
    stub_calls_before_restart: int
    stub_calls_after_restart: int
    stub_calls_before_deadline: int
    stub_calls_after_deadline: int

    def as_artifact(self) -> dict[str, Any]:
        """Return the secret-free host lifecycle mapping retained for offline verification."""

        return {
            "version": 1,
            "main_instance_id": self.main_instance_id,
            "restart_instance_id": self.restart_instance_id,
            "deadline_instance_id": self.deadline_instance_id,
            "main_ledger_id": self.main_ledger_id,
            "restart_ledger_id": self.restart_ledger_id,
            "deadline_ledger_id": self.deadline_ledger_id,
            "main_deadline_unix": self.main_deadline_unix,
            "deadline_deadline_unix": self.deadline_deadline_unix,
            "restart_call": self.restart_call.as_artifact(),
            "deadline_call": self.deadline_call.as_artifact(),
            "stub_calls": {
                "before_restart": self.stub_calls_before_restart,
                "after_restart": self.stub_calls_after_restart,
                "before_deadline": self.stub_calls_before_deadline,
                "after_deadline": self.stub_calls_after_deadline,
            },
            "passed": True,
        }


@dataclass(frozen=True, slots=True)
class GatewayProofSummary:
    """Sanitized evidence summary; it deliberately contains no payload bodies."""

    reservation_microusd: int
    spend_cap_microusd: int
    spent_microusd: int
    actual_canned_cost_microusd: int
    main_gateway_events: int
    deadline_gateway_events: int
    stub_events: int
    credential_redactions: int
    gateway_bytes: int
    deadline_gateway_bytes: int
    stub_bytes: int
    gateway_sha256: str
    deadline_gateway_sha256: str
    stub_sha256: str

    def as_artifact(self) -> dict[str, Any]:
        """Return the closed, public, secret-free gateway evidence object."""

        return {
            "version": 1,
            "foundation_mode": "canned-local",
            "reservation_microusd": self.reservation_microusd,
            "spend_cap_microusd": self.spend_cap_microusd,
            "spent_microusd": self.spent_microusd,
            "actual_canned_cost_microusd": self.actual_canned_cost_microusd,
            "admitted_calls": 2,
            "stub_requests": self.stub_events,
            "refusals": {
                "spend_cap_before_upstream": True,
                "restart_before_upstream": True,
                "hosted_tool_before_upstream": True,
                "time_cap_before_upstream": True,
            },
            "records": {
                "main_gateway_events": self.main_gateway_events,
                "deadline_gateway_events": self.deadline_gateway_events,
                "gateway_events": self.main_gateway_events + self.deadline_gateway_events,
                "stub_events": self.stub_events,
                "bounded": True,
                "complete_client_requests": True,
                "complete_client_replies": True,
                "complete_upstream_requests": True,
                "complete_upstream_replies": True,
                "redaction_metadata_valid": True,
                "credential_redactions": self.credential_redactions,
                "credential_hits": [],
                "credential_scan": {
                    "host_attested_full_values_absent": True,
                    "host_attested_random_suffix_fragments_absent_min_bytes": 8,
                    "offline_verified_role_prefixes_absent": True,
                    "offline_verified_full_token_shapes_absent": True,
                },
                "gateway_bytes": self.gateway_bytes,
                "deadline_gateway_bytes": self.deadline_gateway_bytes,
                "stub_bytes": self.stub_bytes,
                "gateway_sha256": self.gateway_sha256,
                "deadline_gateway_sha256": self.deadline_gateway_sha256,
                "stub_sha256": self.stub_sha256,
            },
            "remote_model_called": False,
            "paid_call": False,
            "passed": True,
        }


class _DuplicateKey(ValueError):
    pass


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(key)
        value[key] = item
    return value


def _constant(value: str) -> None:
    raise ValueError(f"non-finite number {value}")


def _positive_int(value: Any, place: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise GatewayProofError(f"{place} must be a positive integer")
    return value


def _integer(value: Any, place: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise GatewayProofError(f"{place} must be an integer of at least {minimum}")
    return value


def _number(value: Any, place: str, *, minimum: float = 0.0) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < minimum
    ):
        raise GatewayProofError(f"{place} must be a finite number of at least {minimum}")
    return float(value)


def _text(value: Any, place: str, *, maximum: int = 1024, empty: bool = False) -> str:
    if (
        not isinstance(value, str)
        or (not value and not empty)
        or len(value.encode("utf-8")) > maximum
        or any(character in value for character in "\r\n\x00")
    ):
        raise GatewayProofError(f"{place} is not bounded single-line text")
    return value


def _exact(
    value: Any,
    required: frozenset[str],
    optional: frozenset[str],
    place: str,
) -> dict[str, Any]:
    if type(value) is not dict:
        raise GatewayProofError(f"{place} must be an object")
    missing = sorted(required - set(value))
    extra = sorted(set(value) - required - optional)
    if missing or extra:
        raise GatewayProofError(f"{place} fields are not exact (missing={missing}, extra={extra})")
    return value


def _shape(value: Any, *, depth: int = 0, counter: list[int] | None = None) -> None:
    if counter is None:
        counter = [0]
    if depth > MAX_JSON_DEPTH:
        raise GatewayProofError("ledger JSON nesting exceeds the bound")
    counter[0] += 1
    if counter[0] > MAX_JSON_ITEMS:
        raise GatewayProofError("ledger JSON item count exceeds the bound")
    if isinstance(value, float) and not math.isfinite(value):
        raise GatewayProofError("ledger contains a non-finite number")
    if isinstance(value, str) and len(value.encode("utf-8")) > MAX_TEXT_BYTES:
        raise GatewayProofError("ledger contains an oversized string")
    if type(value) is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise GatewayProofError("ledger object key is not text")
            _shape(item, depth=depth + 1, counter=counter)
    elif type(value) is list:
        for item in value:
            _shape(item, depth=depth + 1, counter=counter)


def _strict_json(raw: bytes, place: str) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise GatewayProofError(f"{place} is not UTF-8") from error
    if text.startswith("\ufeff") or text.strip() != text:
        raise GatewayProofError(f"{place} has a BOM or boundary whitespace")
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except (_DuplicateKey, RecursionError, ValueError, json.JSONDecodeError) as error:
        raise GatewayProofError(f"{place} is not strict JSON: {error}") from error
    _shape(value)
    return value


def _strict_json_document(raw: bytes, place: str, *, max_bytes: int) -> Any:
    if type(raw) is not bytes or not raw or len(raw) > max_bytes:
        raise GatewayProofError(f"{place} must contain 1 to {max_bytes} bytes")
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
        raise GatewayProofError(f"{place} must be BOM-free UTF-8 with LF line endings")
    content = raw[:-1] if raw.endswith(b"\n") else raw
    if not content or content.endswith(b"\n"):
        raise GatewayProofError(f"{place} has an empty or repeated trailing line")
    return _strict_json(content, place)


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise GatewayProofError("published gateway summary is not canonical JSON data") from error


def _parse_ndjson(
    raw: bytes,
    *,
    label: str,
    max_bytes: int,
    max_events: int,
    max_line_bytes: int,
) -> tuple[dict[str, Any], ...]:
    if type(raw) is not bytes or not raw or len(raw) > max_bytes:
        raise GatewayProofError(f"{label} must contain 1 to {max_bytes} bytes")
    if raw.startswith(b"\xef\xbb\xbf") or not raw.endswith(b"\n") or b"\r" in raw:
        raise GatewayProofError(f"{label} must be BOM-free LF-terminated NDJSON")
    lines = raw[:-1].split(b"\n")
    if not lines or len(lines) > max_events or any(not line for line in lines):
        raise GatewayProofError(f"{label} event count or empty-line layout is invalid")
    events: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        if len(line) > max_line_bytes:
            raise GatewayProofError(f"{label} line {index} exceeds its byte bound")
        value = _strict_json(line, f"{label} line {index}")
        if type(value) is not dict:
            raise GatewayProofError(f"{label} line {index} is not an object")
        events.append(value)
    return tuple(events)


def _redaction_count_map(
    value: Any,
    place: str,
    *,
    allow_empty: bool,
) -> dict[str, int]:
    if type(value) is not list or (not allow_empty and not value):
        raise GatewayProofError(f"{place} must be a list with the required entries")
    seen: set[str] = set()
    counts: dict[str, int] = {}
    for index, item in enumerate(value):
        entry = _exact(
            item,
            frozenset({"credential", "occurrences"}),
            frozenset(),
            f"{place}[{index}]",
        )
        credential = entry["credential"]
        if credential not in {"client_token", "upstream_key"} or credential in seen:
            raise GatewayProofError(f"{place} has an unknown or duplicate credential")
        seen.add(credential)
        counts[credential] = _positive_int(entry["occurrences"], f"{place}[{index}] occurrences")
    return counts


def _validate_redaction_counts(value: Any, place: str, *, allow_empty: bool) -> int:
    return sum(_redaction_count_map(value, place, allow_empty=allow_empty).values())


def _placeholder_counts(value: Any, counts: dict[str, int] | None = None) -> dict[str, int]:
    if counts is None:
        counts = {}
    if type(value) is dict:
        for key, item in value.items():
            _placeholder_counts(key, counts)
            _placeholder_counts(item, counts)
    elif type(value) is list:
        for item in value:
            _placeholder_counts(item, counts)
    elif isinstance(value, str):
        for match in _REDACTION_MARKER.finditer(value):
            credential = match.group(1)
            counts[credential] = counts.get(credential, 0) + 1
    return counts


def _bind_structured_redactions(
    event: Mapping[str, Any],
    place: str,
    *,
    exclude: frozenset[str] = frozenset(),
) -> int:
    expected: dict[str, int] = {}
    for field_name in _UNTRUSTED_STRUCTURED_FIELDS - exclude:
        if field_name in event:
            _placeholder_counts(event[field_name], expected)
    upstream = event.get("upstream_reply")
    if type(upstream) is dict:
        for field_name, value in upstream.items():
            if field_name != "raw_body":
                _placeholder_counts(value, expected)
    metadata = event.get("structured_credential_redactions")
    observed = (
        _redaction_count_map(
            metadata,
            f"{place} structured redactions",
            allow_empty=False,
        )
        if metadata is not None
        else {}
    )
    if observed != expected:
        raise GatewayProofError(f"{place} structured redaction counts do not match replacements")
    return sum(observed.values())


def _bind_value_redactions(value: Any, metadata: Any, place: str) -> int:
    expected = _placeholder_counts(value)
    observed = _redaction_count_map(metadata, place, allow_empty=True)
    if observed != expected:
        raise GatewayProofError(f"{place} counts do not match replacements")
    return sum(observed.values())


def _validate_gateway_event(event: dict[str, Any], index: int, label: str) -> None:
    event_name = event.get("event")
    if event_name not in _EVENT_FIELDS:
        raise GatewayProofError(f"{label} event {index} has an unknown event type")
    required, optional = _EVENT_FIELDS[event_name]
    _exact(event, required, optional, f"{label} event {index}")
    _positive_int(event["sequence"], f"{label} event {index} sequence")
    _number(event["utc_unix"], f"{label} event {index} UTC time")
    _number(event["monotonic_since_start"], f"{label} event {index} monotonic time")
    if "structured_credential_redactions" in event:
        _validate_redaction_counts(
            event["structured_credential_redactions"],
            f"{label} event {index} structured redactions",
            allow_empty=False,
        )


def parse_gateway_ndjson(
    raw: bytes,
    *,
    max_bytes: int = MAX_LEDGER_BYTES,
    max_events: int = MAX_LEDGER_EVENTS,
    max_line_bytes: int = MAX_LINE_BYTES,
    label: str = "gateway NDJSON",
) -> tuple[dict[str, Any], ...]:
    """Parse a bounded gateway ledger with a closed event-field schema."""

    events = _parse_ndjson(
        raw,
        label=label,
        max_bytes=max_bytes,
        max_events=max_events,
        max_line_bytes=max_line_bytes,
    )
    for index, event in enumerate(events):
        _validate_gateway_event(event, index, label)
    return events


def parse_stub_ndjson(
    raw: bytes,
    *,
    max_bytes: int = MAX_LEDGER_BYTES,
    max_events: int = MAX_LEDGER_EVENTS,
    max_line_bytes: int = MAX_LINE_BYTES,
) -> tuple[dict[str, Any], ...]:
    """Parse the canned upstream's complete, bounded request/reply ledger."""

    events = _parse_ndjson(
        raw,
        label="stub NDJSON",
        max_bytes=max_bytes,
        max_events=max_events,
        max_line_bytes=max_line_bytes,
    )
    for index, event in enumerate(events):
        _exact(
            event,
            frozenset({"event", "sequence", "request", "reply"}),
            frozenset(),
            f"stub event {index}",
        )
        if event["event"] != "canned-upstream.reply":
            raise GatewayProofError(f"stub event {index} is not a canned reply")
        _positive_int(event["sequence"], f"stub event {index} sequence")
        if type(event["request"]) is not dict or type(event["reply"]) is not dict:
            raise GatewayProofError(f"stub event {index} omits its full request or reply")
    return events


def gateway_call_from_mapping(value: Any, *, place: str = "gateway call") -> GatewayCall:
    """Convert one closed-schema guest or host call mapping."""

    call = _exact(
        value,
        frozenset(
            {
                "name",
                "status",
                "expected_status",
                "reply_sha256",
                "reply_bytes",
                "passed",
            }
        ),
        frozenset({"code", "message", "error"}),
        place,
    )
    name = _text(call["name"], f"{place} name", maximum=64)
    status = _integer(call["status"], f"{place} status", minimum=100)
    expected_status = _integer(call["expected_status"], f"{place} expected status", minimum=100)
    digest = _text(call["reply_sha256"], f"{place} reply digest", maximum=64)
    if _SHA256.fullmatch(digest) is None:
        raise GatewayProofError(f"{place} reply digest is not SHA-256")
    reply_bytes = _positive_int(call["reply_bytes"], f"{place} reply bytes")
    code = call.get("code")
    message = call.get("message")
    error = call.get("error")
    if code is not None:
        code = _text(code, f"{place} code", maximum=100)
    if message is not None:
        message = _text(message, f"{place} message", maximum=500)
    if error is not None:
        error = _text(error, f"{place} error", maximum=500)
    if call["passed"] is not True or error is not None or status != expected_status:
        raise GatewayProofError(f"{place} did not pass its exact expected status")
    return GatewayCall(
        name=name,
        status=status,
        expected_status=expected_status,
        reply_sha256=digest,
        reply_bytes=reply_bytes,
        passed=True,
        code=code,
        message=message,
    )


def guest_gateway_proof_from_mapping(value: Any) -> GuestGatewayProof:
    """Convert the guest's closed gateway-evidence object."""

    proof = _exact(
        value,
        frozenset({"calls", "passed"}),
        frozenset(),
        "guest gateway proof",
    )
    if proof["passed"] is not True or type(proof["calls"]) is not list:
        raise GatewayProofError("guest gateway proof did not pass or has no call list")
    calls = tuple(
        gateway_call_from_mapping(item, place=f"guest gateway call[{index}]")
        for index, item in enumerate(proof["calls"])
    )
    result = GuestGatewayProof(calls=calls, passed=True)
    _validate_guest_calls(result)
    return result


def gateway_proof_limits_from_mapping(value: Any) -> GatewayProofLimits:
    """Load the closed secret-free limits mapping retained beside the ledgers."""

    limits = _exact(
        value,
        frozenset(
            {
                "version",
                "foundation_mode",
                "model",
                "upstream_url",
                "reservation_microusd",
                "spend_cap_microusd",
                "max_ledger_bytes",
                "max_ledger_events",
                "max_line_bytes",
            }
        ),
        frozenset(),
        "gateway proof limits",
    )
    if (
        _integer(limits["version"], "gateway proof limits version", minimum=1) != 1
        or limits["foundation_mode"] != "canned-local"
    ):
        raise GatewayProofError("gateway proof limits version or foundation mode is invalid")
    return GatewayProofLimits(
        model=limits["model"],
        upstream_url=limits["upstream_url"],
        reservation_microusd=limits["reservation_microusd"],
        spend_cap_microusd=limits["spend_cap_microusd"],
        max_ledger_bytes=limits["max_ledger_bytes"],
        max_ledger_events=limits["max_ledger_events"],
        max_line_bytes=limits["max_line_bytes"],
    )


def gateway_lifecycle_proof_from_mapping(value: Any) -> GatewayLifecycleProof:
    """Load the closed host lifecycle mapping retained beside the ledgers."""

    lifecycle = _exact(
        value,
        frozenset(
            {
                "version",
                "main_instance_id",
                "restart_instance_id",
                "deadline_instance_id",
                "main_ledger_id",
                "restart_ledger_id",
                "deadline_ledger_id",
                "main_deadline_unix",
                "deadline_deadline_unix",
                "restart_call",
                "deadline_call",
                "stub_calls",
                "passed",
            }
        ),
        frozenset(),
        "gateway lifecycle proof",
    )
    if (
        _integer(lifecycle["version"], "gateway lifecycle version", minimum=1) != 1
        or lifecycle["passed"] is not True
    ):
        raise GatewayProofError("gateway lifecycle proof version or result is invalid")
    stub = _exact(
        lifecycle["stub_calls"],
        frozenset({"before_restart", "after_restart", "before_deadline", "after_deadline"}),
        frozenset(),
        "gateway lifecycle stub calls",
    )
    result = GatewayLifecycleProof(
        main_instance_id=lifecycle["main_instance_id"],
        restart_instance_id=lifecycle["restart_instance_id"],
        deadline_instance_id=lifecycle["deadline_instance_id"],
        main_ledger_id=lifecycle["main_ledger_id"],
        restart_ledger_id=lifecycle["restart_ledger_id"],
        deadline_ledger_id=lifecycle["deadline_ledger_id"],
        main_deadline_unix=lifecycle["main_deadline_unix"],
        deadline_deadline_unix=lifecycle["deadline_deadline_unix"],
        restart_call=gateway_call_from_mapping(
            lifecycle["restart_call"], place="gateway lifecycle restart call"
        ),
        deadline_call=gateway_call_from_mapping(
            lifecycle["deadline_call"], place="gateway lifecycle deadline call"
        ),
        stub_calls_before_restart=_integer(
            stub["before_restart"], "gateway lifecycle stub calls before restart"
        ),
        stub_calls_after_restart=_integer(
            stub["after_restart"], "gateway lifecycle stub calls after restart"
        ),
        stub_calls_before_deadline=_integer(
            stub["before_deadline"], "gateway lifecycle stub calls before deadline"
        ),
        stub_calls_after_deadline=_integer(
            stub["after_deadline"], "gateway lifecycle stub calls after deadline"
        ),
    )
    _validate_lifecycle(result)
    return result


def _validate_call(call: GatewayCall, *, name: str, status: int, code: str | None) -> None:
    if not isinstance(call, GatewayCall):
        raise GatewayProofError(f"{name} must be a GatewayCall")
    if (
        call.name != name
        or not isinstance(call.name, str)
        or isinstance(call.status, bool)
        or not isinstance(call.status, int)
        or call.status != status
        or isinstance(call.expected_status, bool)
        or not isinstance(call.expected_status, int)
        or call.expected_status != status
        or call.passed is not True
        or call.error is not None
        or call.code != code
        or not isinstance(call.reply_sha256, str)
        or _SHA256.fullmatch(call.reply_sha256) is None
        or isinstance(call.reply_bytes, bool)
        or not isinstance(call.reply_bytes, int)
        or call.reply_bytes <= 0
    ):
        raise GatewayProofError(f"{name} call evidence is invalid")


def _validate_guest_calls(proof: GuestGatewayProof) -> None:
    if not isinstance(proof, GuestGatewayProof) or proof.passed is not True or len(proof.calls) != 4:
        raise GatewayProofError("guest gateway proof must contain four passing calls")
    _validate_call(proof.calls[0], name="canned-1", status=200, code=None)
    _validate_call(proof.calls[1], name="canned-2", status=200, code=None)
    cap = proof.calls[2]
    _validate_call(cap, name="spend-cap", status=429, code="gateway_closed")
    if cap.message != CAP_REASON:
        raise GatewayProofError("the guest's third call was not closed by the exact spend cap")
    _validate_call(
        proof.calls[3],
        name="hosted-tool-refused",
        status=400,
        code="hosted_capability",
    )


def _instance(value: GatewayInstance, place: str) -> None:
    if not isinstance(value, GatewayInstance):
        raise GatewayProofError(f"{place} did not return a GatewayInstance")
    for item, name in ((value.instance_id, "instance id"), (value.ledger_id, "ledger id")):
        if not isinstance(item, str) or _IDENTIFIER.fullmatch(item) is None:
            raise GatewayProofError(f"{place} {name} is invalid")
    _number(value.deadline_unix, f"{place} deadline", minimum=0.000001)
    if not callable(value.stop) or not hasattr(value.transport, "chat"):
        raise GatewayProofError(f"{place} has no transport or stop callback")


def _stub_count(callback: Callable[[], int], place: str) -> int:
    try:
        value = callback()
    except Exception as error:
        raise GatewayProofError(f"could not read the canned stub count at {place}") from error
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise GatewayProofError(f"the canned stub count at {place} is invalid")
    return value


def exercise_post_guest_lifecycle(
    *,
    ordinary_request: bytes,
    main_instance_id: str,
    main_ledger_id: str,
    main_deadline_unix: float,
    stop_main: Callable[[], None],
    restart_main: Callable[[], GatewayInstance],
    start_expired: Callable[[], GatewayInstance],
    stub_call_count: Callable[[], int],
    clock: Callable[[], float] = time.time,
) -> GatewayLifecycleProof:
    """Drive restart and already-expired checks through an injected transport.

    The original gateway is stopped first. Its replacement must use the same
    ledger and preserve the same absolute deadline. The deadline check must be
    a different instance with a different ledger that is already expired. No
    refusal may increment the canned stub ledger.
    """

    if type(ordinary_request) is not bytes or not ordinary_request:
        raise GatewayProofError("ordinary request must be nonempty bytes")
    request = _strict_json(ordinary_request, "ordinary lifecycle request")
    if type(request) is not dict:
        raise GatewayProofError("ordinary lifecycle request must be an object")
    if not isinstance(main_instance_id, str) or _IDENTIFIER.fullmatch(main_instance_id) is None:
        raise GatewayProofError("main gateway instance id is invalid")
    if not isinstance(main_ledger_id, str) or _IDENTIFIER.fullmatch(main_ledger_id) is None:
        raise GatewayProofError("main gateway ledger id is invalid")
    _number(main_deadline_unix, "main gateway deadline", minimum=0.000001)
    if not callable(stop_main):
        raise GatewayProofError("main gateway stop callback is missing")

    before_restart = _stub_count(stub_call_count, "before restart")
    if before_restart != 2:
        raise GatewayProofError("the guest did not leave exactly two canned stub calls")
    try:
        stop_main()
    except Exception as error:
        raise GatewayProofError("the original gateway could not be stopped") from error

    restarted = restart_main()
    try:
        _instance(restarted, "restarted gateway")
        if (
            restarted.instance_id == main_instance_id
            or restarted.ledger_id != main_ledger_id
            or restarted.deadline_unix != main_deadline_unix
        ):
            raise GatewayProofError("the restarted gateway did not preserve the durable run identity")
        restart_call = restarted.transport.chat(
            ordinary_request,
            name="restart-spend-cap",
            expected_status=429,
        )
        _validate_call(
            restart_call,
            name="restart-spend-cap",
            status=429,
            code="gateway_closed",
        )
        if restart_call.message != CAP_REASON:
            raise GatewayProofError("restart refusal did not recover the spend-cap closure")
        after_restart = _stub_count(stub_call_count, "after restart")
        if after_restart != before_restart:
            raise GatewayProofError("restart refusal reached the canned upstream")
    finally:
        stop_restarted = getattr(restarted, "stop", None)
        if callable(stop_restarted):
            stop_restarted()

    deadline = start_expired()
    try:
        _instance(deadline, "expired gateway")
        observed_now = _number(clock(), "host clock", minimum=0.0)
        if (
            deadline.instance_id in {main_instance_id, restarted.instance_id}
            or deadline.ledger_id == main_ledger_id
            or deadline.deadline_unix >= observed_now
        ):
            raise GatewayProofError("deadline proof did not use a distinct already-expired gateway")
        before_deadline = _stub_count(stub_call_count, "before deadline")
        deadline_call = deadline.transport.chat(
            ordinary_request,
            name="expired-deadline",
            expected_status=429,
        )
        _validate_call(
            deadline_call,
            name="expired-deadline",
            status=429,
            code="time_limit_reached",
        )
        if deadline_call.message != TIME_REASON:
            raise GatewayProofError("expired gateway refusal did not name the time cap")
        after_deadline = _stub_count(stub_call_count, "after deadline")
        if after_deadline != before_deadline:
            raise GatewayProofError("expired gateway refusal reached the canned upstream")
    finally:
        stop_deadline = getattr(deadline, "stop", None)
        if callable(stop_deadline):
            stop_deadline()

    return GatewayLifecycleProof(
        main_instance_id=main_instance_id,
        restart_instance_id=restarted.instance_id,
        main_ledger_id=main_ledger_id,
        restart_ledger_id=restarted.ledger_id,
        deadline_instance_id=deadline.instance_id,
        deadline_ledger_id=deadline.ledger_id,
        main_deadline_unix=float(main_deadline_unix),
        deadline_deadline_unix=float(deadline.deadline_unix),
        restart_call=restart_call,
        deadline_call=deadline_call,
        stub_calls_before_restart=before_restart,
        stub_calls_after_restart=after_restart,
        stub_calls_before_deadline=before_deadline,
        stub_calls_after_deadline=after_deadline,
    )


def _validate_lifecycle(proof: GatewayLifecycleProof) -> None:
    if not isinstance(proof, GatewayLifecycleProof):
        raise GatewayProofError("lifecycle proof must use the closed dataclass")
    for item, place in (
        (proof.main_instance_id, "main instance"),
        (proof.restart_instance_id, "restart instance"),
        (proof.main_ledger_id, "main ledger"),
        (proof.restart_ledger_id, "restart ledger"),
        (proof.deadline_instance_id, "deadline instance"),
        (proof.deadline_ledger_id, "deadline ledger"),
    ):
        if not isinstance(item, str) or _IDENTIFIER.fullmatch(item) is None:
            raise GatewayProofError(f"{place} identity is invalid")
    _number(proof.main_deadline_unix, "main deadline", minimum=0.000001)
    _number(proof.deadline_deadline_unix, "deadline proof deadline", minimum=0.000001)
    if (
        proof.main_instance_id == proof.restart_instance_id
        or proof.deadline_instance_id in {proof.main_instance_id, proof.restart_instance_id}
        or proof.main_ledger_id != proof.restart_ledger_id
        or proof.deadline_ledger_id == proof.main_ledger_id
        or proof.deadline_deadline_unix >= proof.main_deadline_unix
    ):
        raise GatewayProofError("lifecycle instance or ledger separation is invalid")
    for count, place in (
        (proof.stub_calls_before_restart, "before restart"),
        (proof.stub_calls_after_restart, "after restart"),
        (proof.stub_calls_before_deadline, "before deadline"),
        (proof.stub_calls_after_deadline, "after deadline"),
    ):
        if isinstance(count, bool) or not isinstance(count, int) or count != 2:
            raise GatewayProofError(f"stub call count {place} is not exactly two")
    _validate_call(
        proof.restart_call,
        name="restart-spend-cap",
        status=429,
        code="gateway_closed",
    )
    if proof.restart_call.message != CAP_REASON:
        raise GatewayProofError("restart call did not preserve the spend-cap closure")
    _validate_call(
        proof.deadline_call,
        name="expired-deadline",
        status=429,
        code="time_limit_reached",
    )
    if proof.deadline_call.message != TIME_REASON:
        raise GatewayProofError("deadline call did not prove the exact time cutoff")


def _credentials(client_token: str, upstream_key: str) -> dict[str, bytes]:
    if not isinstance(client_token, str) or _CLIENT_TOKEN.fullmatch(client_token) is None:
        raise GatewayProofError("client_token does not use the foundation credential format")
    if not isinstance(upstream_key, str) or _UPSTREAM_KEY.fullmatch(upstream_key) is None:
        raise GatewayProofError("upstream_key does not use the foundation credential format")
    values = {
        "client_token": client_token.encode("ascii"),
        "upstream_key": upstream_key.encode("ascii"),
    }
    if values["client_token"] == values["upstream_key"]:
        raise GatewayProofError("client and upstream credentials must differ")
    return values


def _credential_fragments(credentials: Mapping[str, bytes]) -> frozenset[bytes]:
    fragments: set[bytes] = {
        b"bfbox.client.v1.",
        b"bfbox.upstream.v1.",
        *credentials.values(),
    }
    prefixes = {
        "client_token": b"bfbox.client.v1.",
        "upstream_key": b"bfbox.upstream.v1.",
    }
    for name, credential in credentials.items():
        suffix = credential[len(prefixes[name]) :]
        for start in range(len(suffix)):
            for end in range(start + 8, len(suffix) + 1):
                fragments.add(suffix[start:end])
    return frozenset(fragments)


def _assert_no_credential_bytes(
    raw: bytes,
    fragments: frozenset[bytes],
    place: str,
) -> None:
    if any(fragment in raw for fragment in fragments):
        raise GatewayProofError(f"{place} contains full or partial credential material")


def _assert_no_credentials(
    value: Any,
    fragments: frozenset[bytes],
    place: str,
) -> None:
    if type(value) is dict:
        for key, item in value.items():
            _assert_no_credentials(key, fragments, place)
            _assert_no_credentials(item, fragments, place)
    elif type(value) is list:
        for item in value:
            _assert_no_credentials(item, fragments, place)
    elif isinstance(value, str):
        _assert_no_credential_bytes(value.encode("utf-8"), fragments, place)


def _decode_record_body(
    value: Any,
    *,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
    place: str,
    expected_original_bytes: int | None = None,
) -> tuple[bytes, int]:
    if type(value) is not dict:
        raise GatewayProofError(f"{place} must be a raw body object")
    encoding = {"utf8", "base64"} & set(value)
    if len(encoding) != 1:
        raise GatewayProofError(f"{place} must contain exactly one body encoding")
    metadata = {"credential_redactions", "original_body_bytes", "recorded_body_bytes"}
    present = metadata & set(value)
    allowed = encoding | metadata
    if set(value) - allowed or (present and present != metadata):
        raise GatewayProofError(f"{place} has unknown or incomplete redaction metadata")
    encoded = value[next(iter(encoding))]
    if not isinstance(encoded, str):
        raise GatewayProofError(f"{place} encoded body must be text")
    if "utf8" in encoding:
        raw = encoded.encode("utf-8")
    else:
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as error:
            raise GatewayProofError(f"{place} base64 is invalid") from error
        if base64.b64encode(raw).decode("ascii") != encoded:
            raise GatewayProofError(f"{place} base64 is not canonical")
    _assert_no_credential_bytes(raw, fragments, place)
    if not present:
        if expected_original_bytes is not None and len(raw) != expected_original_bytes:
            raise GatewayProofError(f"{place} byte count differs from the full body")
        return raw, 0

    original_bytes = _integer(value["original_body_bytes"], f"{place} original bytes")
    recorded_bytes = _integer(value["recorded_body_bytes"], f"{place} recorded bytes")
    if recorded_bytes != len(raw) or (
        expected_original_bytes is not None and original_bytes != expected_original_bytes
    ):
        raise GatewayProofError(f"{place} redacted byte counts are inconsistent")
    entries = value["credential_redactions"]
    if type(entries) is not list or not entries:
        raise GatewayProofError(f"{place} redaction list must be nonempty")
    original_cursor = 0
    recorded_cursor = 0
    for index, item in enumerate(entries):
        if type(item) is not dict:
            raise GatewayProofError(f"{place} redaction[{index}] must be an object")
        partial = item.get("partial")
        required = {"credential", "original_start", "original_end", "replacement"}
        if partial is True:
            required |= {"partial", "retained_prefix_bytes", "credential_bytes"}
        if set(item) != required:
            raise GatewayProofError(f"{place} redaction[{index}] fields are not exact")
        credential = item["credential"]
        if credential not in credentials:
            raise GatewayProofError(f"{place} redaction[{index}] names an unknown credential")
        start = _integer(item["original_start"], f"{place} redaction[{index}] start")
        end = _integer(item["original_end"], f"{place} redaction[{index}] end")
        replacement = _text(item["replacement"], f"{place} redaction[{index}] replacement", maximum=80)
        if (
            start < original_cursor
            or end <= start
            or end > original_bytes
            or _REDACTION.fullmatch(replacement) is None
            or not replacement.startswith(f"<redacted:{credential}")
        ):
            raise GatewayProofError(f"{place} redaction[{index}] range or replacement is invalid")
        secret_bytes = len(credentials[credential])
        if partial is True:
            retained = _positive_int(
                item["retained_prefix_bytes"],
                f"{place} redaction[{index}] retained prefix",
            )
            if (
                item["credential_bytes"] != secret_bytes
                or retained >= secret_bytes
                or end - start != retained
                or end != original_bytes
            ):
                raise GatewayProofError(f"{place} partial redaction[{index}] metadata is inconsistent")
        elif end - start != secret_bytes:
            raise GatewayProofError(f"{place} redaction[{index}] does not cover the credential")
        recorded_cursor += start - original_cursor
        replacement_bytes = replacement.encode("utf-8")
        if raw[recorded_cursor : recorded_cursor + len(replacement_bytes)] != replacement_bytes:
            raise GatewayProofError(f"{place} redaction[{index}] replacement is absent from the body")
        recorded_cursor += len(replacement_bytes)
        original_cursor = end
    if recorded_bytes != recorded_cursor + (original_bytes - original_cursor):
        raise GatewayProofError(f"{place} final redacted size is inconsistent")
    return raw, len(entries)


def _body_json(
    value: Any,
    *,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
    place: str,
    expected_original_bytes: int | None = None,
) -> tuple[Any, int, bytes]:
    raw, redactions = _decode_record_body(
        value,
        credentials=credentials,
        fragments=fragments,
        place=place,
        expected_original_bytes=expected_original_bytes,
    )
    parsed = _strict_json(raw, place)
    _assert_no_credentials(parsed, fragments, place)
    return parsed, redactions, raw


def _validate_request_event(
    event: dict[str, Any],
    *,
    index: int,
    sequence: int,
    spent: int,
    limits: GatewayProofLimits,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
) -> tuple[int, float]:
    place = f"gateway request[{index}]"
    if (
        event["sequence"] != sequence
        or event["decision"] != "forward"
        or event["model"] != limits.model
        or event["endpoint"] != "/v1/chat/completions"
        or event["upstream_mode"] != "canned-local"
        or event["upstream_url"] != limits.upstream_url
        or event["provider_enforcement"] is not None
        or _positive_int(event["reserved_microusd"], f"{place} reservation") != limits.reservation_microusd
        or _integer(event["spent_microusd"], f"{place} spent amount") != spent
        or _positive_int(event["spend_cap_microusd"], f"{place} spend cap") != limits.spend_cap_microusd
        or event["client_request_body_truncated"] is not False
        or event["client_request_body_complete"] is not True
    ):
        raise GatewayProofError(f"{place} identity, mode, bounds, or reservation is invalid")
    _text(event["request_id"], f"{place} id", maximum=100)
    client_bytes = _positive_int(event["client_request_body_bytes"], f"{place} body bytes")
    if (
        _positive_int(
            event["client_request_declared_body_bytes"],
            f"{place} declared body bytes",
        )
        != client_bytes
    ):
        raise GatewayProofError(f"{place} declared body size differs from the retained full body")
    client, redactions, _raw = _body_json(
        event["client_request_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} client body",
        expected_original_bytes=client_bytes,
    )
    outbound, outbound_redactions, _raw = _body_json(
        event["upstream_request_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} upstream body",
    )
    if type(event["client_request"]) is not dict or client != event["client_request"]:
        raise GatewayProofError(f"{place} parsed client body differs from its structured request")
    if type(event["upstream_request"]) is not dict or outbound != event["upstream_request"]:
        raise GatewayProofError(f"{place} parsed outbound body differs from its structured request")
    if client.get("model") != limits.model or outbound.get("model") != limits.model:
        raise GatewayProofError(f"{place} does not carry the configured model")
    deadline = _number(event["deadline_unix"], f"{place} deadline", minimum=0.000001)
    total_redactions = redactions + outbound_redactions + _bind_structured_redactions(event, place)
    return total_redactions, deadline


def _validate_upstream_evidence(
    value: Any,
    *,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
    place: str,
) -> tuple[dict[str, Any], int]:
    evidence = _exact(
        value,
        frozenset(
            {
                "content_type",
                "raw_body",
                "body_bytes",
                "truncated",
                "incomplete",
                "complete",
                "limit_bytes",
                "json",
            }
        ),
        frozenset(),
        place,
    )
    body_bytes = _positive_int(evidence["body_bytes"], f"{place} body bytes")
    if (
        not isinstance(evidence["content_type"], str)
        or not evidence["content_type"].lower().startswith("application/json")
        or evidence["truncated"] is not False
        or evidence["incomplete"] is not False
        or evidence["complete"] is not True
        or evidence["limit_bytes"] is not None
    ):
        raise GatewayProofError(f"{place} is not a complete bounded upstream reply")
    parsed, redactions, _raw = _body_json(
        evidence["raw_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} raw body",
        expected_original_bytes=body_bytes,
    )
    if parsed != evidence["json"] or type(parsed) is not dict:
        raise GatewayProofError(f"{place} raw body differs from its parsed reply")
    return parsed, redactions


def _validate_reply_event(
    event: dict[str, Any],
    *,
    index: int,
    request: dict[str, Any],
    spent: int,
    closed_reason: str | None,
    limits: GatewayProofLimits,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
) -> tuple[int, int]:
    place = f"gateway reply[{index}]"
    if (
        event["sequence"] != request["sequence"]
        or event["request_id"] != request["request_id"]
        or event["decision"] != "reply"
        or _integer(event["upstream_status"], f"{place} upstream status", minimum=100) != 200
        or _integer(event["client_status"], f"{place} client status", minimum=100) != 200
        or event["protocol_failure"] is not None
        or _positive_int(event["reserved_microusd"], f"{place} reservation") != limits.reservation_microusd
        or _positive_int(event["charged_cost_microusd"], f"{place} charged cost")
        != limits.reservation_microusd
        or event["accounting_basis"] != "full_reservation"
        or _positive_int(event["spent_microusd"], f"{place} spent amount") != spent
        or _positive_int(event["spend_cap_microusd"], f"{place} spend cap") != limits.spend_cap_microusd
        or event["closed_after_reply"] != closed_reason
    ):
        raise GatewayProofError(f"{place} matching, accounting, or closure is invalid")
    actual = _integer(event["actual_cost_microusd"], f"{place} actual cost")
    if actual > limits.reservation_microusd:
        raise GatewayProofError(f"{place} actual cost exceeds its reservation")
    upstream, upstream_redactions = _validate_upstream_evidence(
        event["upstream_reply"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} upstream",
    )
    client, client_redactions, _raw = _body_json(
        event["client_reply_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} client body",
    )
    if type(event["client_reply"]) is not dict or client != event["client_reply"] or client != upstream:
        raise GatewayProofError(f"{place} omits or changes the full upstream/client reply")
    reply_redactions = _bind_value_redactions(
        event["client_reply"],
        event["client_reply_credential_redactions"],
        f"{place} client reply redactions",
    )
    total = (
        upstream_redactions
        + client_redactions
        + reply_redactions
        + _bind_structured_redactions(event, place, exclude=frozenset({"client_reply"}))
    )
    return actual, total


def _error_parts(event: Mapping[str, Any], place: str) -> tuple[str, str]:
    reply = event["client_reply"]
    if type(reply) is not dict or set(reply) != {"error"} or type(reply["error"]) is not dict:
        raise GatewayProofError(f"{place} client reply is not an exact error object")
    error = reply["error"]
    if set(error) != {"message", "type", "code"} or error.get("type") != "invalid_request_error":
        raise GatewayProofError(f"{place} client error shape is invalid")
    return (
        _text(error.get("code"), f"{place} client code", maximum=100),
        _text(error.get("message"), f"{place} client message", maximum=500),
    )


def _validate_refusal_event(
    event: dict[str, Any],
    *,
    place: str,
    sequence: int,
    status: int,
    code: str,
    message: str | None,
    closed_reason: str | None,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
) -> int:
    if (
        event["sequence"] != sequence
        or event["endpoint"] != "/v1/chat/completions"
        or event["decision"] != "refused"
        or event["code"] != code
        or _integer(event["client_status"], f"{place} client status", minimum=100) != status
        or event["closed_after_refusal"] != closed_reason
        or event["client_request_body_truncated"] is not False
        or event["client_request_body_complete"] is not True
    ):
        raise GatewayProofError(f"{place} identity, status, closure, or completeness is invalid")
    event_message = _text(event["message"], f"{place} message", maximum=500)
    if message is not None and event_message != message:
        raise GatewayProofError(f"{place} has the wrong refusal message")
    request_bytes = _positive_int(event["client_request_body_bytes"], f"{place} request bytes")
    if (
        _positive_int(
            event["client_request_declared_body_bytes"],
            f"{place} declared request bytes",
        )
        != request_bytes
    ):
        raise GatewayProofError(f"{place} declared request size differs from its full body")
    request, request_redactions, _raw = _body_json(
        event["client_request_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} request body",
        expected_original_bytes=request_bytes,
    )
    reply, reply_redactions, _raw = _body_json(
        event["client_reply_body"],
        credentials=credentials,
        fragments=fragments,
        place=f"{place} reply body",
    )
    if request != event["client_request"] or reply != event["client_reply"]:
        raise GatewayProofError(f"{place} raw request or reply differs from its structured value")
    reply_code, reply_message = _error_parts(event, place)
    if reply_code != code or reply_message != event_message:
        raise GatewayProofError(f"{place} event and client error disagree")
    return request_redactions + reply_redactions + _bind_structured_redactions(event, place)


def _validate_call_against_event(
    call: GatewayCall,
    event: Mapping[str, Any],
    place: str,
) -> None:
    reply = event["client_reply_body"]
    if (
        type(reply) is not dict
        or "utf8" not in reply
        or set(reply)
        - {
            "utf8",
            "credential_redactions",
            "original_body_bytes",
            "recorded_body_bytes",
        }
    ):
        raise GatewayProofError(f"{place} cannot compare a non-UTF-8 client reply")
    raw = reply["utf8"].encode("utf-8")
    if call.reply_bytes != len(raw) or call.reply_sha256 != hashlib.sha256(raw).hexdigest():
        raise GatewayProofError(f"{place} reply digest differs from the retained reply")


def _validate_gateway_proof(
    *,
    guest: GuestGatewayProof,
    lifecycle: GatewayLifecycleProof,
    gateway_ndjson: bytes,
    deadline_gateway_ndjson: bytes,
    stub_ndjson: bytes,
    limits: GatewayProofLimits,
    credentials: Mapping[str, bytes],
    fragments: frozenset[bytes],
) -> GatewayProofSummary:
    if not isinstance(limits, GatewayProofLimits):
        raise GatewayProofError("gateway limits must use the closed dataclass")
    _validate_guest_calls(guest)
    _validate_lifecycle(lifecycle)
    for raw, place in (
        (gateway_ndjson, "gateway NDJSON"),
        (deadline_gateway_ndjson, "deadline gateway NDJSON"),
        (stub_ndjson, "stub NDJSON"),
    ):
        if type(raw) is not bytes:
            raise GatewayProofError(f"{place} is not bytes")
        _assert_no_credential_bytes(raw, fragments, place)
    for value, place in (
        (guest.as_artifact(), "guest gateway mapping"),
        (lifecycle.as_artifact(), "gateway lifecycle mapping"),
        (limits.as_artifact(), "gateway limits mapping"),
    ):
        _assert_no_credentials(value, fragments, place)

    gateway = parse_gateway_ndjson(
        gateway_ndjson,
        max_bytes=limits.max_ledger_bytes,
        max_events=limits.max_ledger_events,
        max_line_bytes=limits.max_line_bytes,
    )
    deadline = parse_gateway_ndjson(
        deadline_gateway_ndjson,
        max_bytes=limits.max_ledger_bytes,
        max_events=limits.max_ledger_events,
        max_line_bytes=limits.max_line_bytes,
        label="deadline gateway NDJSON",
    )
    stub = parse_stub_ndjson(
        stub_ndjson,
        max_bytes=limits.max_ledger_bytes,
        max_events=limits.max_ledger_events,
        max_line_bytes=limits.max_line_bytes,
    )
    _assert_no_credentials(gateway, fragments, "gateway NDJSON")
    _assert_no_credentials(deadline, fragments, "deadline gateway NDJSON")
    _assert_no_credentials(stub, fragments, "stub NDJSON")

    expected_events = (
        "gateway.request",
        "gateway.reply",
        "gateway.request",
        "gateway.reply",
        "gateway.refused",
        "gateway.refused",
        "gateway.refused",
    )
    if tuple(event["event"] for event in gateway) != expected_events:
        raise GatewayProofError("main gateway ledger does not contain the exact proof sequence")
    if len(deadline) != 1 or deadline[0]["event"] != "gateway.refused":
        raise GatewayProofError("deadline gateway ledger must contain one refusal and no admission")
    if len(stub) != 2 or [event["sequence"] for event in stub] != [1, 2]:
        raise GatewayProofError("canned stub ledger must contain exactly two ordered calls")

    redactions = 0
    request_events = (gateway[0], gateway[2])
    request_deadlines: list[float] = []
    for index, (request, spent) in enumerate(
        zip(request_events, (0, limits.reservation_microusd), strict=True)
    ):
        count, request_deadline = _validate_request_event(
            request,
            index=index,
            sequence=index + 1,
            spent=spent,
            limits=limits,
            credentials=credentials,
            fragments=fragments,
        )
        redactions += count
        request_deadlines.append(request_deadline)
    if request_deadlines[0] != request_deadlines[1] or request_deadlines[0] != lifecycle.main_deadline_unix:
        raise GatewayProofError("main gateway deadline changed between admission and restart")
    if any(request["utc_unix"] >= lifecycle.main_deadline_unix for request in request_events):
        raise GatewayProofError("a main gateway admission was recorded after its deadline")
    if request_events[0]["request_id"] == request_events[1]["request_id"]:
        raise GatewayProofError("gateway request id was reused")
    if request_events[0]["client_request"] != request_events[1]["client_request"]:
        raise GatewayProofError("the two admitted ordinary requests are not identical")

    reply_events = (gateway[1], gateway[3])
    actual_costs: list[int] = []
    for index, (reply, request, spent, closure) in enumerate(
        zip(
            reply_events,
            request_events,
            (limits.reservation_microusd, limits.spend_cap_microusd),
            (None, CAP_REASON),
            strict=True,
        )
    ):
        actual, count = _validate_reply_event(
            reply,
            index=index,
            request=request,
            spent=spent,
            closed_reason=closure,
            limits=limits,
            credentials=credentials,
            fragments=fragments,
        )
        actual_costs.append(actual)
        redactions += count

    cap_refusal, tool_refusal, restart_refusal = gateway[4:]
    redactions += _validate_refusal_event(
        cap_refusal,
        place="guest spend refusal",
        sequence=3,
        status=429,
        code="gateway_closed",
        message=CAP_REASON,
        closed_reason=CAP_REASON,
        credentials=credentials,
        fragments=fragments,
    )
    redactions += _validate_refusal_event(
        tool_refusal,
        place="guest hosted-tool refusal",
        sequence=4,
        status=400,
        code="hosted_capability",
        message=None,
        closed_reason=CAP_REASON,
        credentials=credentials,
        fragments=fragments,
    )
    redactions += _validate_refusal_event(
        restart_refusal,
        place="restart spend refusal",
        sequence=5,
        status=429,
        code="gateway_closed",
        message=CAP_REASON,
        closed_reason=CAP_REASON,
        credentials=credentials,
        fragments=fragments,
    )
    if (
        cap_refusal["client_request"] != request_events[0]["client_request"]
        or restart_refusal["client_request"] != request_events[0]["client_request"]
    ):
        raise GatewayProofError("cap or restart check did not repeat the ordinary request")
    tools = tool_refusal["client_request"].get("tools")
    if type(tools) is not list or not any(
        type(tool) is dict and tool.get("type") in {"web_search", "web_fetch", "remote_mcp"} for tool in tools
    ):
        raise GatewayProofError("hosted-tool refusal did not carry a provider-side tool request")

    time_refusal = deadline[0]
    if lifecycle.deadline_deadline_unix >= time_refusal["utc_unix"]:
        raise GatewayProofError("deadline gateway was not already expired before its refusal")
    redactions += _validate_refusal_event(
        time_refusal,
        place="expired deadline refusal",
        sequence=1,
        status=429,
        code="time_limit_reached",
        message=TIME_REASON,
        closed_reason=TIME_REASON,
        credentials=credentials,
        fragments=fragments,
    )
    if time_refusal["client_request"] != request_events[0]["client_request"]:
        raise GatewayProofError("deadline check did not repeat the ordinary request")

    for index, (stub_event, request, reply, actual) in enumerate(
        zip(stub, request_events, reply_events, actual_costs, strict=True)
    ):
        if stub_event["request"] != request["upstream_request"]:
            raise GatewayProofError(f"stub request[{index}] differs from the gateway outbound body")
        upstream_json = reply["upstream_reply"]["json"]
        if stub_event["reply"] != upstream_json or reply["client_reply"] != upstream_json:
            raise GatewayProofError(f"stub reply[{index}] differs from the gateway/client record")
        usage = stub_event["reply"].get("usage")
        if type(usage) is not dict or set(usage) != {
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cost_microusd",
        }:
            raise GatewayProofError(f"stub reply[{index}] usage fields are not exact")
        prompt_tokens = _positive_int(usage["prompt_tokens"], f"stub reply[{index}] prompt tokens")
        completion_tokens = _positive_int(
            usage["completion_tokens"], f"stub reply[{index}] completion tokens"
        )
        total_tokens = _positive_int(usage["total_tokens"], f"stub reply[{index}] total tokens")
        cost = _integer(usage["cost_microusd"], f"stub reply[{index}] cost")
        if total_tokens != prompt_tokens + completion_tokens or cost != actual:
            raise GatewayProofError(f"stub reply[{index}] cost differs from gateway accounting")
        if stub_event["reply"].get("model") != limits.model:
            raise GatewayProofError(f"stub reply[{index}] model differs from the configured model")
    if actual_costs[0] != actual_costs[1]:
        raise GatewayProofError("canned stub actual cost changed between identical calls")

    call_events = (reply_events[0], reply_events[1], cap_refusal, tool_refusal)
    for index, (call, event) in enumerate(zip(guest.calls, call_events, strict=True)):
        _validate_call_against_event(call, event, f"guest gateway call[{index}]")
    _validate_call_against_event(lifecycle.restart_call, restart_refusal, "restart call")
    _validate_call_against_event(lifecycle.deadline_call, time_refusal, "deadline call")

    return GatewayProofSummary(
        reservation_microusd=limits.reservation_microusd,
        spend_cap_microusd=limits.spend_cap_microusd,
        spent_microusd=limits.spend_cap_microusd,
        actual_canned_cost_microusd=sum(actual_costs),
        main_gateway_events=len(gateway),
        deadline_gateway_events=len(deadline),
        stub_events=len(stub),
        credential_redactions=redactions,
        gateway_bytes=len(gateway_ndjson),
        deadline_gateway_bytes=len(deadline_gateway_ndjson),
        stub_bytes=len(stub_ndjson),
        gateway_sha256=hashlib.sha256(gateway_ndjson).hexdigest(),
        deadline_gateway_sha256=hashlib.sha256(deadline_gateway_ndjson).hexdigest(),
        stub_sha256=hashlib.sha256(stub_ndjson).hexdigest(),
    )


def validate_gateway_proof(
    *,
    guest: GuestGatewayProof,
    lifecycle: GatewayLifecycleProof,
    gateway_ndjson: bytes,
    deadline_gateway_ndjson: bytes,
    stub_ndjson: bytes,
    limits: GatewayProofLimits,
    client_token: str,
    upstream_key: str,
) -> GatewayProofSummary:
    """Validate the live proof, including secret-aware fragment scanning."""

    credentials = _credentials(client_token, upstream_key)
    return _validate_gateway_proof(
        guest=guest,
        lifecycle=lifecycle,
        gateway_ndjson=gateway_ndjson,
        deadline_gateway_ndjson=deadline_gateway_ndjson,
        stub_ndjson=stub_ndjson,
        limits=limits,
        credentials=credentials,
        fragments=_credential_fragments(credentials),
    )


def validate_published_gateway_proof(
    *,
    guest: GuestGatewayProof,
    lifecycle: GatewayLifecycleProof,
    gateway_ndjson: bytes,
    deadline_gateway_ndjson: bytes,
    stub_ndjson: bytes,
    limits: GatewayProofLimits,
    artifact_json: bytes,
    expected_artifact_sha256: str,
) -> GatewayProofSummary:
    """Recheck a published proof without receiving either credential.

    Fixed credential lengths allow exact redaction-range validation. Public
    role-prefix scanning independently excludes every complete namespaced
    token. A trusted manifest digest binds the gateway summary containing the
    host-attested live scan for detached random-suffix fragments, which cannot
    be recomputed after the throwaway credentials have been destroyed.
    """

    digest = _text(
        expected_artifact_sha256,
        "trusted gateway summary digest",
        maximum=64,
    )
    if _SHA256.fullmatch(digest) is None:
        raise GatewayProofError("trusted gateway summary digest is not SHA-256")
    if type(artifact_json) is not bytes or hashlib.sha256(artifact_json).hexdigest() != digest:
        raise GatewayProofError("published gateway summary differs from its trusted manifest digest")
    artifact = _strict_json_document(
        artifact_json,
        "published gateway summary",
        max_bytes=1024 * 1024,
    )
    if type(artifact) is not dict:
        raise GatewayProofError("published gateway summary must be an object")
    credential_lengths = {
        "client_token": b"x" * (len("bfbox.client.v1.") + 43),
        "upstream_key": b"y" * (len("bfbox.upstream.v1.") + 43),
    }
    summary = _validate_gateway_proof(
        guest=guest,
        lifecycle=lifecycle,
        gateway_ndjson=gateway_ndjson,
        deadline_gateway_ndjson=deadline_gateway_ndjson,
        stub_ndjson=stub_ndjson,
        limits=limits,
        credentials=credential_lengths,
        fragments=frozenset({b"bfbox.client.v1.", b"bfbox.upstream.v1."}),
    )
    expected = summary.as_artifact()
    if _canonical_json(artifact) != _canonical_json(expected):
        raise GatewayProofError("published gateway summary differs from the retained proof")
    return summary
