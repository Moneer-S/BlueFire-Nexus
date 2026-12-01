"""Fail-closed OpenAI-compatible gateway for the boxed runner.

The gateway deliberately implements a small subset of chat completions.  It
rebuilds every upstream request from validated fields, reserves the maximum
configured cost before forwarding, consumes that full reservation without a
refund, and records a complete request/reply pair before releasing a reply to
the client.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_JSON_DEPTH = 24
MAX_COLLECTION_ITEMS = 512
RECORD_LIMIT_MARKER_RESERVE = 1_024
RECORD_LIMIT_REASON = "the gateway record limit was reached"
FUNCTION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
UNSAFE_MODEL_ID = re.compile(
    r"(?:^|[/_.:-])(?:online|search|web|browser|deep-research|computer-use|"
    r"code-interpreter|hosted|execution|operator|sonar)(?:$|[/_.:-])",
    re.IGNORECASE,
)
CANNED_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(value) for value in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
CLIENT_CREDENTIAL = re.compile(r"\Abfbox\.client\.v1\.[A-Za-z0-9_-]{43}\Z", re.ASCII)
UPSTREAM_CREDENTIAL = re.compile(r"\Abfbox\.upstream\.v1\.[A-Za-z0-9_-]{43}\Z", re.ASCII)
UNTRUSTED_RECORD_FIELDS = {
    "endpoint",
    "client_request",
    "upstream_request",
    "client_reply",
    "message",
    "closed_after_reply",
    "closed_after_refusal",
    "closed_after_error",
}
SAFE_REQUEST_FIELDS = {
    "model",
    "messages",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "n",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "seed",
    "response_format",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "stream",
}


class GatewayRefusal(Exception):
    """A request that must not reach the configured upstream."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class UpstreamReplyFailure(Exception):
    """A bounded upstream reply that must be retained but not released."""

    def __init__(
        self,
        status: int,
        content_type: str,
        raw: bytes,
        message: str,
        *,
        credentials: Mapping[str, str] | None = None,
        truncated: bool = False,
        incomplete: bool = False,
        limit_bytes: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.evidence = {
            "content_type": content_type,
            "raw_body": _raw_for_record(
                raw,
                credentials,
                redact_partial_suffix=truncated or incomplete,
            ),
            "body_bytes": len(raw),
            "truncated": truncated,
            "incomplete": incomplete,
            "complete": not truncated and not incomplete,
            "limit_bytes": limit_bytes,
        }


@dataclass(frozen=True)
class ModelLimit:
    """The immutable limits for one model in a run."""

    max_request_cost_microusd: int
    max_output_tokens: int
    network_capable: bool
    hosted_tools: bool

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_request_cost_microusd, bool)
            or not isinstance(self.max_request_cost_microusd, int)
            or self.max_request_cost_microusd <= 0
        ):
            raise ValueError("model max_request_cost_microusd must be a positive integer")
        if (
            isinstance(self.max_output_tokens, bool)
            or not isinstance(self.max_output_tokens, int)
            or self.max_output_tokens <= 0
        ):
            raise ValueError("model max_output_tokens must be a positive integer")
        if self.network_capable is not False:
            raise ValueError("model network_capable must be explicitly false")
        if self.hosted_tools is not False:
            raise ValueError("model hosted_tools must be explicitly false")


@dataclass(frozen=True)
class ProviderEnforcement:
    """Externally enforced limits required before any paid-provider configuration."""

    max_spend_microusd: int
    expires_unix: float
    per_run_key: bool

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_spend_microusd, bool)
            or not isinstance(self.max_spend_microusd, int)
            or self.max_spend_microusd <= 0
        ):
            raise ValueError("provider max spend must be a positive integer")
        if (
            isinstance(self.expires_unix, bool)
            or not isinstance(self.expires_unix, (int, float))
            or not math.isfinite(self.expires_unix)
            or self.expires_unix <= 0
        ):
            raise ValueError("provider key expiry must be positive and finite")
        if self.per_run_key is not True:
            raise ValueError("provider key must be explicitly dedicated to this run")


@dataclass(frozen=True)
class GatewayConfig:
    """Configuration held by the gateway, never by the boxed client."""

    client_token: str
    upstream_url: str
    upstream_key: str
    upstream_mode: str
    models: Mapping[str, ModelLimit]
    max_spend_microusd: int
    deadline_unix: float
    record_path: Path
    provider_enforcement: ProviderEnforcement | None = None
    max_body_bytes: int = 1_048_576
    upstream_timeout_seconds: float = 30.0
    max_record_bytes: int = 67_108_864
    max_record_events: int = 100_000

    def __post_init__(self) -> None:
        if not isinstance(self.client_token, str) or CLIENT_CREDENTIAL.fullmatch(self.client_token) is None:
            raise ValueError("client credential must be a namespaced 32-byte URL-safe token")
        if not isinstance(self.upstream_key, str) or UPSTREAM_CREDENTIAL.fullmatch(self.upstream_key) is None:
            raise ValueError("upstream credential must be a namespaced 32-byte URL-safe token")
        if hmac.compare_digest(self.client_token, self.upstream_key):
            raise ValueError("client and upstream credentials must differ")
        if any(
            secret in self.upstream_url
            or any(isinstance(name, str) and secret in name for name in self.models)
            for secret in (self.client_token, self.upstream_key)
        ):
            raise ValueError("credentials must not appear in upstream URL or model identities")
        if not self.models or any(
            not isinstance(name, str) or not name or not isinstance(limit, ModelLimit)
            for name, limit in self.models.items()
        ):
            raise ValueError("at least one named model with limits is required")
        unsafe_model = next(
            (
                name
                for name in self.models
                if UNSAFE_MODEL_ID.search(re.sub(r"[^a-z0-9]+", "-", name.lower()))
            ),
            None,
        )
        if unsafe_model is not None:
            raise ValueError(f"network or hosted-capability model {unsafe_model!r} is not allowed")
        if (
            isinstance(self.max_spend_microusd, bool)
            or not isinstance(self.max_spend_microusd, int)
            or self.max_spend_microusd <= 0
        ):
            raise ValueError("max_spend_microusd must be a positive integer")
        if (
            isinstance(self.deadline_unix, bool)
            or not isinstance(self.deadline_unix, (int, float))
            or not math.isfinite(self.deadline_unix)
            or self.deadline_unix <= 0
        ):
            raise ValueError("deadline_unix must be positive and finite")
        if (
            isinstance(self.max_body_bytes, bool)
            or not isinstance(self.max_body_bytes, int)
            or self.max_body_bytes <= 0
            or isinstance(self.upstream_timeout_seconds, bool)
            or not isinstance(self.upstream_timeout_seconds, (int, float))
            or not math.isfinite(self.upstream_timeout_seconds)
            or self.upstream_timeout_seconds <= 0
        ):
            raise ValueError("body and upstream timeout limits must be positive")
        if (
            isinstance(self.max_record_bytes, bool)
            or not isinstance(self.max_record_bytes, int)
            or self.max_record_bytes <= RECORD_LIMIT_MARKER_RESERVE
            or isinstance(self.max_record_events, bool)
            or not isinstance(self.max_record_events, int)
            or self.max_record_events < 2
        ):
            raise ValueError("record byte and event limits are invalid")
        for name, limit in self.models.items():
            if limit.max_request_cost_microusd > self.max_spend_microusd:
                raise ValueError(f"model {name!r} can cost more than the whole run budget")
        parts = _validate_upstream_url(self.upstream_url)
        if self.upstream_mode == "canned-local":
            if self.provider_enforcement is not None:
                raise ValueError("canned-local upstream must not declare a provider contract")
            try:
                address = ipaddress.ip_address(parts.hostname)
            except ValueError as error:
                raise ValueError("canned-local upstream must use a literal local IPv4 address") from error
            if (
                parts.scheme != "http"
                or address.version != 4
                or not any(address in network for network in CANNED_LOCAL_NETWORKS)
            ):
                raise ValueError("canned-local upstream must use loopback or an RFC1918 HTTP IPv4 endpoint")
        elif self.upstream_mode == "provider":
            contract = self.provider_enforcement
            if contract is None:
                raise ValueError("paid provider requires an enforced per-run cap and expiry contract")
            if parts.scheme != "https":
                raise ValueError("paid provider upstream must use HTTPS")
            if contract.max_spend_microusd > self.max_spend_microusd:
                raise ValueError("provider-enforced cap exceeds the gateway run cap")
            if contract.expires_unix != self.deadline_unix:
                raise ValueError("provider key expiry must equal the gateway run deadline")
            if any(
                limit.max_request_cost_microusd > contract.max_spend_microusd
                for limit in self.models.values()
            ):
                raise ValueError("model reservation exceeds the provider-enforced cap")
            raise ValueError(
                "provider upstream is disabled until provider-side cap and key provisioning "
                "can be independently verified"
            )
        else:
            raise ValueError("upstream_mode must be explicitly canned-local or provider")


@dataclass(frozen=True)
class Reservation:
    request_id: str
    sequence: int
    model: str
    microusd: int


@dataclass(frozen=True)
class UpstreamExchange:
    """A decoded upstream result plus its exact bounded wire representation."""

    status: int
    body: Any
    evidence: dict[str, Any]


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GatewayRefusal("invalid_json", f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise GatewayRefusal("invalid_json", f"non-finite JSON number {value!r} is not allowed")


def loads_strict(raw: bytes, *, max_bytes: int) -> Any:
    """Decode bounded UTF-8 JSON without duplicate fields or non-finite numbers."""

    if len(raw) > max_bytes:
        raise GatewayRefusal("request_too_large", "request body exceeds the gateway limit", 413)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise GatewayRefusal("invalid_json", "request body is not UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_pairs_without_duplicates,
            parse_constant=_reject_constant,
        )
    except GatewayRefusal:
        raise
    except (TypeError, ValueError, json.JSONDecodeError) as error:
        raise GatewayRefusal("invalid_json", "request body is not valid JSON") from error
    _check_json_shape(value)
    return value


def _check_json_shape(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise GatewayRefusal("invalid_json", "JSON nesting is too deep")
    if isinstance(value, dict):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise GatewayRefusal("invalid_json", "JSON object has too many fields")
        for item in value.values():
            _check_json_shape(item, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise GatewayRefusal("invalid_json", "JSON array has too many items")
        for item in value:
            _check_json_shape(item, depth=depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise GatewayRefusal("invalid_json", "non-finite JSON numbers are not allowed")


def _redact_bytes(
    raw: bytes,
    credentials: Mapping[str, str] | None,
    *,
    redact_partial_suffix: bool = False,
) -> tuple[bytes, list[dict[str, Any]]]:
    patterns = sorted(
        ((name, value.encode("utf-8")) for name, value in (credentials or {}).items() if value),
        key=lambda item: len(item[1]),
        reverse=True,
    )
    if not patterns:
        return raw, []
    output = bytearray()
    redactions: list[dict[str, Any]] = []
    cursor = 0

    def replacement_for(name: str) -> bytes:
        for candidate in (f"<redacted:{name}>".encode(), b"<redacted>", b""):
            if not any(secret in candidate for _label, secret in patterns):
                return candidate
        raise AssertionError("the empty redaction replacement must be safe")

    while cursor < len(raw):
        candidates = [
            (position, -len(secret), name, secret)
            for name, secret in patterns
            if (position := raw.find(secret, cursor)) >= 0
        ]
        if not candidates:
            partial_candidates: list[tuple[int, int, str, bytes]] = []
            if redact_partial_suffix:
                for name, secret in patterns:
                    for prefix_length in range(1, len(secret)):
                        if raw.endswith(secret[:prefix_length]):
                            start = len(raw) - prefix_length
                            if start >= cursor:
                                partial_candidates.append((start, -prefix_length, name, secret))
            if partial_candidates:
                position, negative_length, name, secret = min(partial_candidates)
                prefix_length = -negative_length
                output.extend(raw[cursor:position])
                replacement = replacement_for(name)
                output.extend(replacement)
                redactions.append(
                    {
                        "credential": name,
                        "original_start": position,
                        "original_end": len(raw),
                        "replacement": replacement.decode(),
                        "partial": True,
                        "retained_prefix_bytes": prefix_length,
                        "credential_bytes": len(secret),
                    }
                )
            else:
                output.extend(raw[cursor:])
            break
        position, _negative_length, name, secret = min(candidates)
        output.extend(raw[cursor:position])
        replacement = replacement_for(name)
        output.extend(replacement)
        redactions.append(
            {
                "credential": name,
                "original_start": position,
                "original_end": position + len(secret),
                "replacement": replacement.decode(),
            }
        )
        cursor = position + len(secret)
    return bytes(output), redactions


def _raw_for_record(
    raw: bytes,
    credentials: Mapping[str, str] | None = None,
    *,
    redact_partial_suffix: bool = False,
) -> dict[str, Any]:
    redacted, redactions = _redact_bytes(
        raw,
        credentials,
        redact_partial_suffix=redact_partial_suffix,
    )
    try:
        result: dict[str, Any] = {"utf8": redacted.decode("utf-8")}
    except UnicodeDecodeError:
        result = {"base64": base64.b64encode(redacted).decode("ascii")}
    if redactions:
        result.update(
            {
                "credential_redactions": redactions,
                "original_body_bytes": len(raw),
                "recorded_body_bytes": len(redacted),
            }
        )
    return result


def _redact_structure(
    value: Any,
    credentials: Mapping[str, str],
) -> tuple[Any, dict[str, int]]:
    counts: dict[str, int] = {}

    def redact(item: Any) -> Any:
        if isinstance(item, str):
            redacted, entries = _redact_bytes(item.encode("utf-8"), credentials)
            for entry in entries:
                name = entry["credential"]
                counts[name] = counts.get(name, 0) + 1
            return redacted.decode("utf-8")
        if isinstance(item, dict):
            return {redact(key): redact(child) for key, child in item.items()}
        if isinstance(item, list):
            return [redact(child) for child in item]
        if isinstance(item, tuple):
            return [redact(child) for child in item]
        return item

    return redact(value), counts


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _decoded_upstream_evidence(
    content_type: str,
    raw: bytes,
    value: Any,
    credentials: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "content_type": content_type,
        "raw_body": _raw_for_record(raw, credentials),
        "body_bytes": len(raw),
        "truncated": False,
        "incomplete": False,
        "complete": True,
        "limit_bytes": None,
        "json": value,
    }


def _error_body(message: str, code: str) -> dict[str, Any]:
    return {"error": {"message": message, "type": "invalid_request_error", "code": code}}


class JsonlRecorder:
    """A serialized, durable JSONL writer controlled by the gateway."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: Mapping[str, Any]) -> None:
        line = _record_line(event)
        with self._lock:
            with self.path.open("ab") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())


def _record_line(event: Mapping[str, Any]) -> bytes:
    return (json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode(
        "utf-8"
    )


class GatewayState:
    """Thread-safe budget, deadline, closure latch, and record sequencing."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        recorder: JsonlRecorder | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        wall_time: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._credentials = {
            "client_token": config.client_token,
            "upstream_key": config.upstream_key,
        }
        self.recorder = recorder or JsonlRecorder(config.record_path)
        self.monotonic = monotonic
        self.wall_time = wall_time
        self.started = monotonic()
        self.deadline = self.started + max(0.0, config.deadline_unix - wall_time())
        (
            self.spent_microusd,
            self._sequence,
            recovery_error,
            self._record_events,
            self._record_bytes,
        ) = self._recover()
        self.reserved_microusd = 0
        self._reservations: dict[str, Reservation] = {}
        self.closed_reason: str | None = recovery_error
        if self.closed_reason is None and self.spent_microusd >= config.max_spend_microusd:
            self.closed_reason = "the run spend cap was reached"
        self._lock = threading.Lock()

    def remaining_seconds(self) -> float:
        return max(
            0.0,
            min(self.deadline - self.monotonic(), self.config.deadline_unix - self.wall_time()),
        )

    def _recover(self) -> tuple[int, int, str | None, int, int]:
        """Recover the durable ledger, closing on a partial or malformed exchange."""

        if not self.config.record_path.exists():
            return 0, 0, None, 0, 0
        spent = 0
        sequence = 0
        pending: dict[str, tuple[int, int]] = {}
        pending_total = 0
        persisted_closed: str | None = None
        try:
            record_bytes = self.config.record_path.stat().st_size
            if record_bytes > self.config.max_record_bytes:
                raise ValueError("record byte limit was exceeded")
            raw_record = self.config.record_path.read_bytes()
            if len(raw_record) != record_bytes:
                raise ValueError("record changed while it was being recovered")
            lines = raw_record.decode("utf-8").splitlines()
            event_count = len(lines)
            if event_count > self.config.max_record_events:
                raise ValueError("record event limit was exceeded")
            for line in lines:
                event = json.loads(
                    line,
                    object_pairs_hook=_pairs_without_duplicates,
                    parse_constant=_reject_constant,
                )
                if not isinstance(event, dict):
                    raise ValueError("record line is not an object")
                item_sequence = event.get("sequence", 0)
                if isinstance(item_sequence, bool) or not isinstance(item_sequence, int) or item_sequence < 0:
                    raise ValueError("record sequence is invalid")
                sequence = max(sequence, item_sequence)
                if event.get("event") == "gateway.request":
                    if persisted_closed is not None:
                        raise ValueError("request followed a closed reply")
                    request_id = event.get("request_id")
                    if not isinstance(request_id, str) or not request_id:
                        raise ValueError("request id is invalid")
                    if request_id in pending:
                        raise ValueError("request id was reused")
                    model = event.get("model")
                    if not isinstance(model, str) or model not in self.config.models:
                        raise ValueError("request model is invalid")
                    if event.get("deadline_unix") != self.config.deadline_unix:
                        raise ValueError("deadline changed across restart")
                    if event.get("upstream_mode") != self.config.upstream_mode:
                        raise ValueError("upstream mode changed across restart")
                    if event.get("upstream_url") != self.config.upstream_url:
                        raise ValueError("upstream endpoint changed across restart")
                    expected_provider = (
                        {
                            "max_spend_microusd": self.config.provider_enforcement.max_spend_microusd,
                            "expires_unix": self.config.provider_enforcement.expires_unix,
                            "per_run_key": self.config.provider_enforcement.per_run_key,
                        }
                        if self.config.provider_enforcement is not None
                        else None
                    )
                    if event.get("provider_enforcement") != expected_provider:
                        raise ValueError("provider enforcement changed across restart")
                    reservation = event.get("reserved_microusd")
                    if (
                        isinstance(reservation, bool)
                        or not isinstance(reservation, int)
                        or reservation != self.config.models[model].max_request_cost_microusd
                    ):
                        raise ValueError("request reservation is invalid")
                    if event.get("spend_cap_microusd") != self.config.max_spend_microusd:
                        raise ValueError("request spend cap changed")
                    if event.get("spent_microusd") != spent:
                        raise ValueError("request spend does not match the durable ledger")
                    if spent + pending_total + reservation > self.config.max_spend_microusd:
                        raise ValueError("request reservations exceeded the run spend cap")
                    pending[request_id] = (reservation, item_sequence)
                    pending_total += reservation
                elif event.get("event") == "gateway.reply":
                    request_id = event.get("request_id")
                    if request_id not in pending:
                        raise ValueError("reply has no recorded request")
                    reservation, request_sequence = pending.pop(request_id)
                    pending_total -= reservation
                    if item_sequence != request_sequence:
                        raise ValueError("reply sequence changed")
                    if event.get("reserved_microusd") != reservation:
                        raise ValueError("reply reservation changed")
                    if event.get("spend_cap_microusd") != self.config.max_spend_microusd:
                        raise ValueError("reply spend cap changed")
                    charged = event.get("charged_cost_microusd")
                    if isinstance(charged, bool) or charged != reservation:
                        raise ValueError("reply did not consume its full reservation")
                    if event.get("accounting_basis") != "full_reservation":
                        raise ValueError("reply accounting basis is invalid")
                    actual = event.get("actual_cost_microusd")
                    if actual is not None and (
                        isinstance(actual, bool) or not isinstance(actual, int) or actual < 0
                    ):
                        raise ValueError("reply actual cost is invalid")
                    recorded_spend = event.get("spent_microusd")
                    if (
                        isinstance(recorded_spend, bool)
                        or not isinstance(recorded_spend, int)
                        or recorded_spend != spent + charged
                        or recorded_spend > self.config.max_spend_microusd
                    ):
                        raise ValueError("spend ledger increment is invalid")
                    spent = recorded_spend
                    closed_after_reply = event.get("closed_after_reply")
                    if closed_after_reply is not None:
                        if not isinstance(closed_after_reply, str) or not closed_after_reply:
                            raise ValueError("closed reply reason is invalid")
                        if persisted_closed is not None and persisted_closed != closed_after_reply:
                            raise ValueError("closed reason changed")
                        persisted_closed = closed_after_reply
                    elif persisted_closed is not None:
                        raise ValueError("reply lost the durable closure latch")
                    if actual is None or actual > reservation:
                        if persisted_closed is None:
                            raise ValueError(
                                "uncertain accounting did not consume and close on the reservation"
                            )
                elif event.get("event") == "gateway.refused":
                    closed_after_refusal = event.get("closed_after_refusal")
                    if closed_after_refusal is not None:
                        if not isinstance(closed_after_refusal, str) or not closed_after_refusal:
                            raise ValueError("closed refusal reason is invalid")
                        if persisted_closed is not None and persisted_closed != closed_after_refusal:
                            raise ValueError("closed reason changed")
                        persisted_closed = closed_after_refusal
                elif event.get("event") == "gateway.settlement_error":
                    request_id = event.get("request_id")
                    if not isinstance(request_id, str) or not request_id:
                        raise ValueError("settlement error request id is invalid")
                    closed_after_error = event.get("closed_after_error")
                    if not isinstance(closed_after_error, str) or not closed_after_error:
                        raise ValueError("settlement error closure is invalid")
                    if persisted_closed is not None and persisted_closed != closed_after_error:
                        raise ValueError("closed reason changed")
                    persisted_closed = closed_after_error
                elif event.get("event") == "gateway.record_limit":
                    if event.get("closed_after_limit") != RECORD_LIMIT_REASON:
                        raise ValueError("record limit closure is invalid")
                    if persisted_closed is not None and persisted_closed != RECORD_LIMIT_REASON:
                        raise ValueError("closed reason changed")
                    persisted_closed = RECORD_LIMIT_REASON
                elif event.get("event") == "gateway.exchange":
                    continue
                else:
                    raise ValueError("record event is unknown")
        except (GatewayRefusal, OSError, TypeError, UnicodeError, ValueError, json.JSONDecodeError):
            try:
                record_bytes = self.config.record_path.stat().st_size
            except OSError:
                record_bytes = 0
            return (
                self.config.max_spend_microusd,
                sequence,
                "the gateway ledger could not be recovered",
                min(
                    self.config.max_record_events,
                    len(raw_record.splitlines()) if "raw_record" in locals() else 0,
                ),
                min(self.config.max_record_bytes, record_bytes),
            )
        if pending:
            return (
                self.config.max_spend_microusd,
                sequence,
                "an upstream call was incomplete before restart",
                event_count,
                record_bytes,
            )
        return spent, sequence, persisted_closed, event_count, record_bytes

    def _stamp(self) -> dict[str, Any]:
        return {
            "utc_unix": self.wall_time(),
            "monotonic_since_start": self.monotonic() - self.started,
        }

    def _next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def redact_reply(self, reply: dict[str, Any]) -> dict[str, Any]:
        redacted, _counts = _redact_structure(reply, self._credentials)
        return redacted

    def _write_locked(self, event: dict[str, Any]) -> None:
        if self.closed_reason == RECORD_LIMIT_REASON:
            raise GatewayRefusal("gateway_closed", RECORD_LIMIT_REASON, 503)
        event.update(self._stamp())
        sanitized = dict(event)
        redaction_counts: dict[str, int] = {}
        for field in UNTRUSTED_RECORD_FIELDS:
            if field not in sanitized:
                continue
            sanitized[field], field_counts = _redact_structure(
                sanitized[field],
                self._credentials,
            )
            for name, count in field_counts.items():
                redaction_counts[name] = redaction_counts.get(name, 0) + count
        upstream_reply = sanitized.get("upstream_reply")
        if isinstance(upstream_reply, dict):
            sanitized_upstream = dict(upstream_reply)
            for field in set(sanitized_upstream) - {"raw_body"}:
                sanitized_upstream[field], field_counts = _redact_structure(
                    sanitized_upstream[field],
                    self._credentials,
                )
                for name, count in field_counts.items():
                    redaction_counts[name] = redaction_counts.get(name, 0) + count
            sanitized["upstream_reply"] = sanitized_upstream
        if redaction_counts:
            sanitized["structured_credential_redactions"] = [
                {"credential": name, "occurrences": count} for name, count in sorted(redaction_counts.items())
            ]
        encoded_size = len(_record_line(sanitized))
        if (
            self._record_events + 2 > self.config.max_record_events
            or self._record_bytes + encoded_size + RECORD_LIMIT_MARKER_RESERVE > self.config.max_record_bytes
        ):
            self.closed_reason = RECORD_LIMIT_REASON
            marker = {
                "event": "gateway.record_limit",
                "sequence": self._next_sequence(),
                "decision": "refused",
                "client_status": 503,
                "client_reply": _error_body(RECORD_LIMIT_REASON, "gateway_closed"),
                "client_reply_body": _raw_for_record(
                    _json_bytes(_error_body(RECORD_LIMIT_REASON, "gateway_closed")),
                    self._credentials,
                ),
                "closed_after_limit": RECORD_LIMIT_REASON,
                **self._stamp(),
            }
            marker_size = len(_record_line(marker))
            try:
                if (
                    self._record_events + 1 <= self.config.max_record_events
                    and self._record_bytes + marker_size <= self.config.max_record_bytes
                ):
                    self.recorder.append(marker)
                    self._record_events += 1
                    self._record_bytes += marker_size
            except Exception as error:
                self.closed_reason = "the gateway record could not be written"
                raise GatewayRefusal("gateway_closed", self.closed_reason, 503) from error
            raise GatewayRefusal("gateway_closed", RECORD_LIMIT_REASON, 503)
        try:
            self.recorder.append(sanitized)
        except Exception as error:
            self.closed_reason = "the gateway record could not be written"
            raise GatewayRefusal("gateway_closed", self.closed_reason, 503) from error
        self._record_events += 1
        self._record_bytes += encoded_size

    def record_protocol_exchange(
        self,
        *,
        method: str,
        endpoint: str,
        status: int,
        reply: dict[str, Any],
        request: Any = None,
        raw: bytes | None = None,
        raw_declared_bytes: int | None = None,
        raw_truncated: bool = False,
        raw_complete: bool | None = None,
        code: str | None = None,
    ) -> None:
        with self._lock:
            self._write_locked(
                {
                    "event": "gateway.exchange",
                    "sequence": self._next_sequence(),
                    "method": method,
                    "endpoint": endpoint,
                    "decision": "reply" if status < 400 else "refused",
                    "code": code,
                    "client_request": request,
                    "client_request_body": (
                        _raw_for_record(
                            raw,
                            self._credentials,
                            redact_partial_suffix=(raw_truncated or raw_complete is False),
                        )
                        if raw is not None
                        else None
                    ),
                    "client_request_body_bytes": len(raw) if raw is not None else 0,
                    "client_request_declared_body_bytes": raw_declared_bytes,
                    "client_request_body_truncated": raw_truncated,
                    "client_request_body_complete": (
                        raw_complete if raw_complete is not None else raw is not None and not raw_truncated
                    ),
                    "client_status": status,
                    "client_reply": reply,
                    "client_reply_body": _raw_for_record(_json_bytes(reply), self._credentials),
                }
            )

    def record_request_refusal(
        self,
        request: Any,
        raw: bytes,
        refusal: GatewayRefusal,
    ) -> None:
        reply = _error_body(refusal.message, refusal.code)
        with self._lock:
            self._write_locked(
                {
                    "event": "gateway.refused",
                    "sequence": self._next_sequence(),
                    "endpoint": "/v1/chat/completions",
                    "decision": "refused",
                    "code": refusal.code,
                    "message": refusal.message,
                    "client_request": (
                        request if request is not None else _raw_for_record(raw, self._credentials)
                    ),
                    "client_request_body": _raw_for_record(raw, self._credentials),
                    "client_request_body_bytes": len(raw),
                    "client_request_declared_body_bytes": len(raw),
                    "client_request_body_truncated": False,
                    "client_request_body_complete": True,
                    "client_status": refusal.status,
                    "client_reply": reply,
                    "client_reply_body": _raw_for_record(_json_bytes(reply), self._credentials),
                    "closed_after_refusal": self.closed_reason,
                }
            )

    def reserve(
        self,
        model: str,
        request: dict[str, Any],
        outbound: dict[str, Any],
        raw: bytes | None = None,
    ) -> Reservation:
        limit = self.config.models[model]
        with self._lock:
            if self.closed_reason is not None:
                raise GatewayRefusal("gateway_closed", self.closed_reason, 429)
            if self.remaining_seconds() <= 0:
                self.closed_reason = "the run time limit was reached"
                raise GatewayRefusal("time_limit_reached", self.closed_reason, 429)
            available = self.config.max_spend_microusd - self.spent_microusd - self.reserved_microusd
            if limit.max_request_cost_microusd > available:
                self.closed_reason = "this request would exceed the run spend cap"
                raise GatewayRefusal("spend_cap_reached", self.closed_reason, 429)
            reservation = Reservation(
                request_id=str(uuid.uuid4()),
                sequence=self._next_sequence(),
                model=model,
                microusd=limit.max_request_cost_microusd,
            )
            self.reserved_microusd += reservation.microusd
            try:
                self._write_locked(
                    {
                        "event": "gateway.request",
                        "sequence": reservation.sequence,
                        "request_id": reservation.request_id,
                        "model": reservation.model,
                        "endpoint": "/v1/chat/completions",
                        "decision": "forward",
                        "upstream_mode": self.config.upstream_mode,
                        "upstream_url": self.config.upstream_url,
                        "provider_enforcement": (
                            {
                                "max_spend_microusd": (self.config.provider_enforcement.max_spend_microusd),
                                "expires_unix": self.config.provider_enforcement.expires_unix,
                                "per_run_key": self.config.provider_enforcement.per_run_key,
                            }
                            if self.config.provider_enforcement is not None
                            else None
                        ),
                        "client_request": request,
                        "client_request_body": _raw_for_record(
                            raw if raw is not None else _json_bytes(request),
                            self._credentials,
                        ),
                        "client_request_body_bytes": len(raw if raw is not None else _json_bytes(request)),
                        "client_request_declared_body_bytes": len(
                            raw if raw is not None else _json_bytes(request)
                        ),
                        "client_request_body_truncated": False,
                        "client_request_body_complete": True,
                        "upstream_request": outbound,
                        "upstream_request_body": _raw_for_record(_json_bytes(outbound), self._credentials),
                        "reserved_microusd": reservation.microusd,
                        "spent_microusd": self.spent_microusd,
                        "spend_cap_microusd": self.config.max_spend_microusd,
                        "deadline_unix": self.config.deadline_unix,
                    }
                )
            except GatewayRefusal:
                self.reserved_microusd -= reservation.microusd
                raise
            self._reservations[reservation.request_id] = reservation
            return reservation

    def finish(
        self,
        reservation: Reservation,
        *,
        actual_cost: int | None,
        upstream_status: int | None,
        upstream_reply: Any,
        client_status: int,
        client_reply: dict[str, Any],
        close_reason: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            prior_closed_reason = self.closed_reason
            active = self._reservations.pop(reservation.request_id, None)
            if active != reservation:
                message = "the gateway settlement did not match an active reservation"
                if self.closed_reason is None:
                    self.closed_reason = message
                self._write_locked(
                    {
                        "event": "gateway.settlement_error",
                        "sequence": self._next_sequence(),
                        "request_id": reservation.request_id,
                        "message": message,
                        "closed_after_error": self.closed_reason,
                    }
                )
                raise GatewayRefusal("gateway_closed", self.closed_reason, 503)
            accounting_error: str | None = None
            if actual_cost is not None and (
                isinstance(actual_cost, bool) or not isinstance(actual_cost, int) or actual_cost < 0
            ):
                actual_cost = None
                accounting_error = "the upstream actual cost was invalid"
            elif actual_cost is not None and actual_cost > reservation.microusd:
                accounting_error = "the upstream cost exceeded its reservation"
            elif actual_cost is None and close_reason is None:
                accounting_error = "the upstream actual cost was uncertain"
            charged_cost = reservation.microusd
            remaining_cap = max(0, self.config.max_spend_microusd - self.spent_microusd)
            if charged_cost > remaining_cap:
                charged_cost = remaining_cap
                accounting_error = "the gateway settlement would exceed the run spend cap"
            self.reserved_microusd -= reservation.microusd
            self.spent_microusd += charged_cost
            settlement_close_reason = accounting_error or close_reason
            if self.closed_reason is None:
                if settlement_close_reason is not None:
                    self.closed_reason = settlement_close_reason
                elif self.spent_microusd >= self.config.max_spend_microusd:
                    self.closed_reason = "the run spend cap was reached"
            if prior_closed_reason is not None and client_status < 400:
                client_status = 429
                client_reply = _error_body(prior_closed_reason, "gateway_closed")
            client_reply, reply_redactions = _redact_structure(
                client_reply,
                self._credentials,
            )
            self._write_locked(
                {
                    "event": "gateway.reply",
                    "sequence": reservation.sequence,
                    "request_id": reservation.request_id,
                    "decision": "reply" if client_status < 400 else "refused",
                    "upstream_status": upstream_status,
                    "upstream_reply": upstream_reply,
                    "client_status": client_status,
                    "client_reply": client_reply,
                    "client_reply_credential_redactions": [
                        {"credential": name, "occurrences": count}
                        for name, count in sorted(reply_redactions.items())
                    ],
                    "protocol_failure": (
                        client_reply.get("error", {}).get("code") if client_status >= 400 else None
                    ),
                    "client_reply_body": _raw_for_record(_json_bytes(client_reply), self._credentials),
                    "reserved_microusd": reservation.microusd,
                    "actual_cost_microusd": actual_cost,
                    "charged_cost_microusd": charged_cost,
                    "accounting_basis": "full_reservation",
                    "spent_microusd": self.spent_microusd,
                    "spend_cap_microusd": self.config.max_spend_microusd,
                    "closed_after_reply": self.closed_reason,
                }
            )
            return client_status, client_reply


class FixedUpstream:
    """One exact upstream endpoint, with redirects intentionally unsupported."""

    def __init__(
        self,
        url: str,
        key: str,
        *,
        max_reply_bytes: int,
        credentials: Mapping[str, str],
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.parts = _validate_upstream_url(url)
        self.key = key
        self.max_reply_bytes = max_reply_bytes
        self.credentials = dict(credentials)
        self.monotonic = monotonic

    def __call__(self, payload: dict[str, Any], timeout: float) -> UpstreamExchange:
        deadline = self.monotonic() + timeout
        header_lines: list[bytes] = []

        class RecordingReader:
            def __init__(self, wrapped: Any) -> None:
                self.wrapped = wrapped

            def readline(self, *args: Any, **kwargs: Any) -> bytes:
                line = self.wrapped.readline(*args, **kwargs)
                header_lines.append(line)
                return line

            def __getattr__(self, name: str) -> Any:
                return getattr(self.wrapped, name)

        class RecordingResponse(http.client.HTTPResponse):
            def begin(self) -> None:
                if self.fp is not None:
                    self.fp = RecordingReader(self.fp)
                super().begin()

        def known_header_evidence() -> tuple[int | None, str]:
            status: int | None = None
            content_type = ""
            if header_lines:
                parts = header_lines[0].decode("iso-8859-1", errors="replace").split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            for line in header_lines[1:]:
                name, separator, value = line.partition(b":")
                if separator and name.strip().lower() == b"content-type":
                    content_type = value.decode("iso-8859-1", errors="replace").strip()
            return status, content_type

        def apply_remaining_timeout(connection: http.client.HTTPConnection) -> None:
            remaining_seconds = deadline - self.monotonic()
            if remaining_seconds <= 0:
                raise TimeoutError("the total upstream deadline was reached")
            connection.timeout = remaining_seconds
            if connection.sock is not None:
                connection.sock.settimeout(remaining_seconds)

        connection_type = (
            http.client.HTTPSConnection if self.parts.scheme == "https" else http.client.HTTPConnection
        )
        kwargs: dict[str, Any] = {"timeout": timeout}
        if self.parts.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        connection = connection_type(self.parts.hostname, self.parts.port, **kwargs)
        connection.response_class = RecordingResponse

        def expire_connection() -> None:
            try:
                if connection.sock is not None:
                    connection.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()

        deadline_timer = threading.Timer(timeout, expire_connection)
        deadline_timer.daemon = True
        deadline_timer.start()
        body = _json_bytes(payload)
        try:
            connection.request(
                "POST",
                self.parts.path,
                body=body,
                headers={
                    "Authorization": f"Bearer {self.key}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                },
            )
            apply_remaining_timeout(connection)
            try:
                response = connection.getresponse()
            except (OSError, ValueError, http.client.HTTPException) as error:
                status, content_type = known_header_evidence()
                if status is not None:
                    raise UpstreamReplyFailure(
                        status,
                        content_type,
                        b"",
                        "upstream response headers did not complete before the deadline",
                        credentials=self.credentials,
                        incomplete=True,
                    ) from error
                raise
            content_type = response.getheader("Content-Type", "")
            declared_length = response.length
            retained = bytearray()
            read_limit = self.max_reply_bytes + 1
            try:
                while len(retained) < read_limit:
                    apply_remaining_timeout(connection)
                    remaining = read_limit - len(retained)
                    if declared_length is not None:
                        remaining = min(remaining, declared_length - len(retained))
                        if remaining <= 0:
                            break
                    chunk = response.read1(min(65_536, remaining))
                    if not chunk:
                        break
                    retained.extend(chunk)
            except http.client.IncompleteRead as error:
                retained.extend(bytes(error.partial)[: read_limit - len(retained)])
                raw = bytes(retained)
                truncated = len(raw) > self.max_reply_bytes
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply ended before its declared length",
                    credentials=self.credentials,
                    truncated=truncated,
                    incomplete=True,
                    limit_bytes=self.max_reply_bytes if truncated else None,
                ) from error
            except (OSError, ValueError, http.client.HTTPException) as error:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    bytes(retained),
                    "upstream reply read failed before completion",
                    credentials=self.credentials,
                    incomplete=True,
                ) from error
            raw = bytes(retained)
            expected_bytes = (
                min(declared_length, self.max_reply_bytes + 1) if declared_length is not None else None
            )
            if expected_bytes is not None and len(raw) < expected_bytes:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply ended before its declared length",
                    credentials=self.credentials,
                    incomplete=True,
                )
            if len(raw) > self.max_reply_bytes:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply exceeded the gateway limit",
                    credentials=self.credentials,
                    truncated=True,
                    limit_bytes=self.max_reply_bytes,
                )
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply was not JSON",
                    credentials=self.credentials,
                )
            try:
                parsed = loads_strict(raw, max_bytes=self.max_reply_bytes)
            except GatewayRefusal as error:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply was not valid JSON",
                    credentials=self.credentials,
                ) from error
            return UpstreamExchange(
                status=response.status,
                body=parsed,
                evidence=_decoded_upstream_evidence(
                    content_type,
                    raw,
                    parsed,
                    self.credentials,
                ),
            )
        finally:
            deadline_timer.cancel()
            connection.close()


def _validate_upstream_url(url: str):
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or not parts.path.startswith("/")
    ):
        raise ValueError("upstream_url must be one exact HTTP(S) endpoint")
    return parts


def _only_fields(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise GatewayRefusal("unsupported_field", f"{where} contains unsupported field {unknown[0]!r}")


def _function_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not FUNCTION_NAME.fullmatch(value):
        raise GatewayRefusal("invalid_request", f"{where} is not a valid local function name")
    return value


def _reject_external_schema_references(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"$ref", "$dynamicRef", "$id"}:
                raise GatewayRefusal("hosted_capability", "external schema references are not allowed")
            _reject_external_schema_references(item)
    elif isinstance(value, list):
        for item in value:
            _reject_external_schema_references(item)


def _validate_function_call(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GatewayRefusal("invalid_request", f"{where} must be an object")
    _only_fields(value, {"name", "arguments"}, where)
    name = _function_name(value.get("name"), f"{where}.name")
    arguments = value.get("arguments")
    if not isinstance(arguments, str):
        raise GatewayRefusal("invalid_request", f"{where}.arguments must be a string")
    return {"name": name, "arguments": arguments}


def _validate_tool_calls(value: Any, where: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise GatewayRefusal("invalid_request", f"{where} must be a non-empty array")
    calls = []
    for index, item in enumerate(value):
        item_where = f"{where}[{index}]"
        if not isinstance(item, dict):
            raise GatewayRefusal("invalid_request", f"{item_where} must be an object")
        _only_fields(item, {"id", "type", "function"}, item_where)
        if item.get("type") != "function":
            raise GatewayRefusal("hosted_capability", f"{item_where} is not a local function call")
        if not isinstance(item.get("id"), str) or not item["id"]:
            raise GatewayRefusal("invalid_request", f"{item_where}.id must be a string")
        calls.append(
            {
                "id": item["id"],
                "type": "function",
                "function": _validate_function_call(item.get("function"), f"{item_where}.function"),
            }
        )
    return calls


def _validate_messages(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise GatewayRefusal("invalid_request", "messages must be a non-empty array")
    messages: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        where = f"messages[{index}]"
        if not isinstance(item, dict):
            raise GatewayRefusal("invalid_request", f"{where} must be an object")
        _only_fields(item, {"role", "content", "name", "tool_call_id", "tool_calls"}, where)
        role = item.get("role")
        if role not in {"system", "developer", "user", "assistant", "tool"}:
            raise GatewayRefusal("invalid_request", f"{where}.role is not supported")
        content = item.get("content")
        if not isinstance(content, str) and not (role == "assistant" and content is None):
            raise GatewayRefusal(
                "hosted_capability",
                f"{where}.content must be text; remote files, images, and audio are refused",
            )
        result: dict[str, Any] = {"role": role, "content": content}
        if "name" in item:
            result["name"] = _function_name(item["name"], f"{where}.name")
        if "tool_call_id" in item:
            if role != "tool" or not isinstance(item["tool_call_id"], str) or not item["tool_call_id"]:
                raise GatewayRefusal("invalid_request", f"{where}.tool_call_id is invalid")
            result["tool_call_id"] = item["tool_call_id"]
        if "tool_calls" in item:
            if role != "assistant":
                raise GatewayRefusal("invalid_request", f"{where}.tool_calls requires the assistant role")
            result["tool_calls"] = _validate_tool_calls(item["tool_calls"], f"{where}.tool_calls")
        messages.append(result)
    return messages


def _validate_tools(value: Any) -> tuple[list[dict[str, Any]], set[str]]:
    if not isinstance(value, list) or not value:
        raise GatewayRefusal("invalid_request", "tools must be a non-empty array")
    tools: list[dict[str, Any]] = []
    names: set[str] = set()
    for index, item in enumerate(value):
        where = f"tools[{index}]"
        if not isinstance(item, dict):
            raise GatewayRefusal("invalid_request", f"{where} must be an object")
        _only_fields(item, {"type", "function"}, where)
        if item.get("type") != "function":
            kind = item.get("type", "missing")
            raise GatewayRefusal(
                "hosted_capability",
                f"hosted capability {kind!r} would act outside the box",
            )
        function = item.get("function")
        if not isinstance(function, dict):
            raise GatewayRefusal("invalid_request", f"{where}.function must be an object")
        _only_fields(function, {"name", "description", "parameters", "strict"}, f"{where}.function")
        name = _function_name(function.get("name"), f"{where}.function.name")
        if name in names:
            raise GatewayRefusal("invalid_request", f"local function {name!r} is declared twice")
        names.add(name)
        built: dict[str, Any] = {"name": name}
        if "description" in function:
            if not isinstance(function["description"], str):
                raise GatewayRefusal("invalid_request", f"{where}.function.description must be text")
            built["description"] = function["description"]
        if "parameters" in function:
            if not isinstance(function["parameters"], dict):
                raise GatewayRefusal("invalid_request", f"{where}.function.parameters must be an object")
            _reject_external_schema_references(function["parameters"])
            built["parameters"] = function["parameters"]
        if "strict" in function:
            if not isinstance(function["strict"], bool):
                raise GatewayRefusal("invalid_request", f"{where}.function.strict must be boolean")
            built["strict"] = function["strict"]
        tools.append({"type": "function", "function": built})
    return tools, names


def _validate_request(value: Any, models: Mapping[str, ModelLimit]) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, dict):
        raise GatewayRefusal("invalid_request", "request body must be an object")
    _only_fields(value, SAFE_REQUEST_FIELDS, "request")
    model = value.get("model")
    if not isinstance(model, str) or model not in models:
        raise GatewayRefusal("model_not_allowed", f"model {model!r} is not allowed for this run")
    if value.get("stream", False) is not False:
        raise GatewayRefusal(
            "streaming_refused", "streaming is refused so the complete reply can be recorded"
        )
    outbound: dict[str, Any] = {"model": model, "messages": _validate_messages(value.get("messages"))}
    token_fields = [name for name in ("max_tokens", "max_completion_tokens") if name in value]
    if len(token_fields) != 1:
        raise GatewayRefusal("output_limit_required", "give exactly one output-token limit")
    token_field = token_fields[0]
    token_limit = value[token_field]
    if (
        isinstance(token_limit, bool)
        or not isinstance(token_limit, int)
        or token_limit <= 0
        or token_limit > models[model].max_output_tokens
    ):
        raise GatewayRefusal(
            "output_limit_exceeded",
            f"output-token limit must be between 1 and {models[model].max_output_tokens}",
        )
    outbound[token_field] = token_limit

    for field in ("temperature", "top_p", "presence_penalty", "frequency_penalty"):
        if field in value:
            number = value[field]
            if isinstance(number, bool) or not isinstance(number, (int, float)) or not math.isfinite(number):
                raise GatewayRefusal("invalid_request", f"{field} must be a finite number")
            outbound[field] = number
    if "n" in value:
        if value["n"] != 1 or isinstance(value["n"], bool):
            raise GatewayRefusal("invalid_request", "n must be 1")
        outbound["n"] = 1
    if "seed" in value:
        if isinstance(value["seed"], bool) or not isinstance(value["seed"], int):
            raise GatewayRefusal("invalid_request", "seed must be an integer")
        outbound["seed"] = value["seed"]
    if "stop" in value:
        stop = value["stop"]
        if not isinstance(stop, str) and not (
            isinstance(stop, list) and len(stop) <= 4 and all(isinstance(item, str) for item in stop)
        ):
            raise GatewayRefusal("invalid_request", "stop must be text or at most four text values")
        outbound["stop"] = stop
    if "response_format" in value:
        response_format = value["response_format"]
        if not isinstance(response_format, dict):
            raise GatewayRefusal("invalid_request", "response_format must be an object")
        _only_fields(response_format, {"type"}, "response_format")
        if response_format.get("type") not in {"text", "json_object"}:
            raise GatewayRefusal("hosted_capability", "only local text or JSON output is allowed")
        outbound["response_format"] = {"type": response_format["type"]}

    tool_names: set[str] = set()
    if "tools" in value:
        outbound["tools"], tool_names = _validate_tools(value["tools"])
    if "tool_choice" in value:
        choice = value["tool_choice"]
        if isinstance(choice, str):
            if choice not in {"none", "auto", "required"}:
                raise GatewayRefusal("hosted_capability", "tool_choice is not a local function choice")
            if choice in {"auto", "required"} and not tool_names:
                raise GatewayRefusal("invalid_request", "tool_choice requires local function tools")
            outbound["tool_choice"] = choice
        elif isinstance(choice, dict):
            _only_fields(choice, {"type", "function"}, "tool_choice")
            if choice.get("type") != "function" or not isinstance(choice.get("function"), dict):
                raise GatewayRefusal("hosted_capability", "tool_choice is not a local function choice")
            _only_fields(choice["function"], {"name"}, "tool_choice.function")
            name = _function_name(choice["function"].get("name"), "tool_choice.function.name")
            if name not in tool_names:
                raise GatewayRefusal("invalid_request", "tool_choice names an undeclared local function")
            outbound["tool_choice"] = {"type": "function", "function": {"name": name}}
        else:
            raise GatewayRefusal("invalid_request", "tool_choice is invalid")
    if "parallel_tool_calls" in value:
        if not isinstance(value["parallel_tool_calls"], bool) or not tool_names:
            raise GatewayRefusal("invalid_request", "parallel_tool_calls requires local function tools")
        outbound["parallel_tool_calls"] = value["parallel_tool_calls"]
    if "stream" in value:
        outbound["stream"] = False
    return model, outbound


def _allowed_reply_tool_names(outbound: Mapping[str, Any]) -> set[str]:
    names = {
        item["function"]["name"]
        for item in outbound.get("tools", [])
        if isinstance(item, dict)
        and isinstance(item.get("function"), dict)
        and isinstance(item["function"].get("name"), str)
    }
    choice = outbound.get("tool_choice")
    if choice == "none":
        return set()
    if isinstance(choice, dict):
        return {choice["function"]["name"]}
    return names


def _validate_upstream_reply(
    value: Any,
    *,
    model: str,
    allowed_tool_names: set[str],
    parallel_tool_calls: bool,
) -> int:
    if not isinstance(value, dict):
        raise GatewayRefusal("upstream_invalid", "upstream reply was not an object", 502)
    _only_fields(value, {"id", "object", "created", "model", "choices", "usage"}, "upstream reply")
    if not isinstance(value.get("id"), str) or value.get("object") != "chat.completion":
        raise GatewayRefusal("upstream_invalid", "upstream reply identity was invalid", 502)
    if isinstance(value.get("created"), bool) or not isinstance(value.get("created"), int):
        raise GatewayRefusal("upstream_invalid", "upstream reply time was invalid", 502)
    if value.get("model") != model:
        raise GatewayRefusal("upstream_invalid", "upstream replied with a different model", 502)
    choices = value.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise GatewayRefusal("upstream_invalid", "upstream reply must contain one choice", 502)
    choice = choices[0]
    _only_fields(choice, {"index", "message", "finish_reason"}, "upstream choice")
    if choice.get("index") != 0 or isinstance(choice.get("index"), bool):
        raise GatewayRefusal("upstream_invalid", "upstream choice index was invalid", 502)
    message = choice.get("message")
    if not isinstance(message, dict):
        raise GatewayRefusal("upstream_invalid", "upstream choice message was invalid", 502)
    _only_fields(message, {"role", "content", "tool_calls"}, "upstream message")
    if message.get("role") != "assistant" or not isinstance(message.get("content"), (str, type(None))):
        raise GatewayRefusal("upstream_invalid", "upstream message was not assistant text", 502)
    finish_reason = choice.get("finish_reason")
    if finish_reason not in {"stop", "length", "tool_calls", "content_filter"}:
        raise GatewayRefusal("upstream_invalid", "upstream finish reason was invalid", 502)
    if "tool_calls" in message:
        tool_calls = _validate_tool_calls(message["tool_calls"], "upstream message.tool_calls")
        if finish_reason != "tool_calls":
            raise GatewayRefusal("upstream_invalid", "upstream tool calls had the wrong finish reason", 502)
        if not parallel_tool_calls and len(tool_calls) != 1:
            raise GatewayRefusal("upstream_invalid", "parallel upstream tool calls were not allowed", 502)
        for call in tool_calls:
            name = call["function"]["name"]
            if name not in allowed_tool_names:
                raise GatewayRefusal(
                    "hosted_capability",
                    f"upstream introduced undeclared function call {name!r}",
                    502,
                )
    elif finish_reason == "tool_calls":
        raise GatewayRefusal("upstream_invalid", "upstream omitted its declared tool calls", 502)
    usage = value.get("usage")
    if not isinstance(usage, dict):
        raise GatewayRefusal("usage_missing", "upstream usage was missing", 502)
    _only_fields(usage, {"prompt_tokens", "completion_tokens", "total_tokens", "cost_microusd"}, "usage")
    for field in ("prompt_tokens", "completion_tokens", "total_tokens", "cost_microusd"):
        item = usage.get(field)
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise GatewayRefusal("usage_invalid", f"upstream usage field {field!r} was invalid", 502)
    if usage["prompt_tokens"] + usage["completion_tokens"] != usage["total_tokens"]:
        raise GatewayRefusal("usage_invalid", "upstream token accounting did not add up", 502)
    return usage["cost_microusd"]


def _coerce_upstream_exchange(
    value: UpstreamExchange | tuple[int, Any],
    credentials: Mapping[str, str],
) -> UpstreamExchange:
    """Keep focused test adapters small while production retains exact wire bytes."""

    if isinstance(value, UpstreamExchange):
        return value
    if not isinstance(value, tuple) or len(value) != 2:
        raise TypeError("upstream adapter returned an invalid exchange")
    status, body = value
    raw = _json_bytes(body)
    return UpstreamExchange(
        status=status,
        body=body,
        evidence=_decoded_upstream_evidence(
            "application/json",
            raw,
            body,
            credentials,
        ),
    )


class GatewayService:
    """Protocol-independent gateway request handling, suitable for focused tests."""

    def __init__(
        self,
        state: GatewayState,
        upstream: Callable[[dict[str, Any], float], UpstreamExchange | tuple[int, Any]] | None = None,
    ) -> None:
        self.state = state
        self.upstream = upstream or FixedUpstream(
            state.config.upstream_url,
            state.config.upstream_key,
            max_reply_bytes=state.config.max_body_bytes,
            credentials=state._credentials,
            monotonic=state.monotonic,
        )

    def models(self) -> tuple[int, dict[str, Any]]:
        now = int(time.time())
        return 200, self.state.redact_reply(
            {
                "object": "list",
                "data": [
                    {
                        "id": name,
                        "object": "model",
                        "created": now,
                        "owned_by": "configured-upstream",
                        "network_capable": False,
                        "hosted_tools": False,
                    }
                    for name in sorted(self.state.config.models)
                ],
            }
        )

    def handle_chat(self, raw: bytes) -> tuple[int, dict[str, Any]]:
        request: Any = None
        try:
            request = loads_strict(raw, max_bytes=self.state.config.max_body_bytes)
            model, outbound = _validate_request(request, self.state.config.models)
        except GatewayRefusal as refusal:
            try:
                self.state.record_request_refusal(request, raw, refusal)
            except GatewayRefusal as record_refusal:
                return record_refusal.status, self.state.redact_reply(
                    _error_body(record_refusal.message, record_refusal.code)
                )
            return refusal.status, self.state.redact_reply(_error_body(refusal.message, refusal.code))

        try:
            reservation = self.state.reserve(model, request, outbound, raw)
        except GatewayRefusal as refusal:
            try:
                self.state.record_request_refusal(request, raw, refusal)
            except GatewayRefusal as record_refusal:
                return record_refusal.status, self.state.redact_reply(
                    _error_body(record_refusal.message, record_refusal.code)
                )
            return refusal.status, self.state.redact_reply(_error_body(refusal.message, refusal.code))

        remaining = min(self.state.config.upstream_timeout_seconds, self.state.remaining_seconds())
        if remaining <= 0:
            return self._uncertain(
                reservation,
                None,
                None,
                GatewayRefusal("time_limit_reached", "the run time limit was reached", 429),
            )
        try:
            exchange = _coerce_upstream_exchange(
                self.upstream(outbound, remaining),
                self.state._credentials,
            )
            upstream_status = exchange.status
            upstream_reply = exchange.body
            upstream_evidence = exchange.evidence
        except UpstreamReplyFailure as error:
            return self._uncertain(
                reservation,
                error.status,
                error.evidence,
                GatewayRefusal("upstream_invalid", error.message, 502),
            )
        except Exception:
            return self._uncertain(
                reservation,
                None,
                None,
                GatewayRefusal("upstream_uncertain", "upstream accounting was uncertain", 502),
            )

        if upstream_status != 200:
            return self._uncertain(
                reservation,
                upstream_status,
                upstream_evidence,
                GatewayRefusal("upstream_invalid", "upstream did not return a completion", 502),
            )
        try:
            actual_cost = _validate_upstream_reply(
                upstream_reply,
                model=model,
                allowed_tool_names=_allowed_reply_tool_names(outbound),
                parallel_tool_calls=outbound.get("parallel_tool_calls", True),
            )
            if actual_cost > reservation.microusd:
                error = GatewayRefusal(
                    "usage_over_reservation",
                    "upstream cost exceeded its reservation",
                    502,
                )
                client_reply = _error_body(error.message, error.code)
                return self.state.finish(
                    reservation,
                    actual_cost=actual_cost,
                    upstream_status=upstream_status,
                    upstream_reply=upstream_evidence,
                    client_status=error.status,
                    client_reply=client_reply,
                    close_reason=error.message,
                )
            if self.state.remaining_seconds() <= 0:
                error = GatewayRefusal("time_limit_reached", "the run time limit was reached", 429)
                client_reply = _error_body(error.message, error.code)
                return self.state.finish(
                    reservation,
                    actual_cost=actual_cost,
                    upstream_status=upstream_status,
                    upstream_reply=upstream_evidence,
                    client_status=error.status,
                    client_reply=client_reply,
                    close_reason=error.message,
                )
            return self.state.finish(
                reservation,
                actual_cost=actual_cost,
                upstream_status=upstream_status,
                upstream_reply=upstream_evidence,
                client_status=200,
                client_reply=upstream_reply,
            )
        except GatewayRefusal as refusal:
            if refusal.code == "gateway_closed":
                return refusal.status, self.state.redact_reply(_error_body(refusal.message, refusal.code))
            if refusal.status < 500:
                refusal = GatewayRefusal(refusal.code, refusal.message, 502)
            return self._uncertain(reservation, upstream_status, upstream_evidence, refusal)

    def _uncertain(
        self,
        reservation: Reservation,
        upstream_status: int | None,
        upstream_reply: Any,
        refusal: GatewayRefusal,
    ) -> tuple[int, dict[str, Any]]:
        body = _error_body(refusal.message, refusal.code)
        try:
            return self.state.finish(
                reservation,
                actual_cost=None,
                upstream_status=upstream_status,
                upstream_reply=upstream_reply,
                client_status=refusal.status,
                client_reply=body,
                close_reason=refusal.message,
            )
        except GatewayRefusal as record_refusal:
            return record_refusal.status, self.state.redact_reply(
                _error_body(record_refusal.message, record_refusal.code)
            )


def _authorized(handler: BaseHTTPRequestHandler, token: str) -> bool:
    values = handler.headers.get_all("Authorization", failobj=[])
    expected = f"Bearer {token}"
    return len(values) == 1 and hmac.compare_digest(values[0], expected)


def make_server(
    address: tuple[str, int],
    config: GatewayConfig,
    *,
    state: GatewayState | None = None,
    upstream: Callable[[dict[str, Any], float], UpstreamExchange | tuple[int, Any]] | None = None,
) -> ThreadingHTTPServer:
    """Create the HTTP server without starting a thread."""

    gateway_state = state or GatewayState(config)
    service = GatewayService(gateway_state, upstream)

    class Handler(BaseHTTPRequestHandler):
        server_version = "BlueFireModelGateway/1"

        def _expire_header_read(self) -> None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def _cancel_header_timer(self) -> None:
            timer = getattr(self, "_header_timer", None)
            if timer is not None:
                timer.cancel()
                self._header_timer = None

        def handle_one_request(self) -> None:
            timeout = min(
                config.upstream_timeout_seconds,
                gateway_state.remaining_seconds(),
            )
            self._request_deadline = gateway_state.monotonic() + max(0.0, timeout)
            self._header_timer = threading.Timer(
                max(0.0, timeout),
                self._expire_header_read,
            )
            self._header_timer.daemon = True
            self._header_timer.start()
            try:
                super().handle_one_request()
            finally:
                self._cancel_header_timer()

        def parse_request(self) -> bool:
            try:
                return super().parse_request()
            finally:
                self._cancel_header_timer()

        def _reply(self, status: int, body: dict[str, Any]) -> None:
            raw = _json_bytes(body)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _recorded_reply(
            self,
            status: int,
            body: dict[str, Any],
            *,
            request: Any = None,
            raw: bytes | None = None,
            raw_declared_bytes: int | None = None,
            raw_truncated: bool = False,
            raw_complete: bool | None = None,
            code: str | None = None,
        ) -> None:
            body = gateway_state.redact_reply(body)
            path = urlsplit(self.path)
            if path.query:
                request = {"query_present": True, "request": request}
            try:
                gateway_state.record_protocol_exchange(
                    method=self.command,
                    endpoint=path.path,
                    status=status,
                    reply=body,
                    request=request,
                    raw=raw,
                    raw_declared_bytes=raw_declared_bytes,
                    raw_truncated=raw_truncated,
                    raw_complete=raw_complete,
                    code=code,
                )
            except GatewayRefusal as refusal:
                status = refusal.status
                body = gateway_state.redact_reply(_error_body(refusal.message, refusal.code))
            self._reply(status, body)

        def _auth(
            self,
            raw: bytes | None = None,
            *,
            declared_bytes: int | None = None,
        ) -> bool:
            if _authorized(self, config.client_token):
                return True
            message = "missing or invalid throwaway bearer token"
            self._recorded_reply(
                401,
                _error_body(message, "unauthorized"),
                raw=raw,
                raw_declared_bytes=declared_bytes,
                code="unauthorized",
            )
            return False

        def _read_body(self, length: int) -> tuple[bytes, str | None]:
            retained = bytearray()
            deadline = min(
                getattr(self, "_request_deadline", math.inf),
                gateway_state.monotonic()
                + min(
                    config.upstream_timeout_seconds,
                    gateway_state.remaining_seconds(),
                ),
            )
            previous_timeout = self.connection.gettimeout()
            try:
                while len(retained) < length:
                    remaining_seconds = deadline - gateway_state.monotonic()
                    if remaining_seconds <= 0:
                        return bytes(retained), "timeout"
                    self.connection.settimeout(remaining_seconds)
                    try:
                        chunk = self.rfile.read1(min(65_536, length - len(retained)))
                    except OSError:
                        return bytes(retained), "timeout"
                    if not chunk:
                        return bytes(retained), "incomplete"
                    retained.extend(chunk)
            finally:
                self.connection.settimeout(previous_timeout)
            return bytes(retained), None

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/v1/models":
                self._recorded_reply(
                    404,
                    _error_body("endpoint is not available", "not_found"),
                    code="not_found",
                )
                return
            if not self._auth():
                return
            status, body = service.models()
            self._recorded_reply(status, body)

        def do_POST(self) -> None:  # noqa: N802
            length_text = self.headers.get("Content-Length", "")
            if not length_text.isdecimal():
                self._recorded_reply(
                    411,
                    _error_body("content length is required", "length_required"),
                    code="length_required",
                )
                return
            length = int(length_text)
            if length > config.max_body_bytes:
                raw, read_error = self._read_body(config.max_body_bytes)
                self.close_connection = True
                self._recorded_reply(
                    413,
                    _error_body("request body exceeds the gateway limit", "request_too_large"),
                    request={
                        "declared_body_bytes": length,
                        "retained_body_bytes": len(raw),
                        "prefix_read_error": read_error,
                    },
                    raw=raw,
                    raw_declared_bytes=length,
                    raw_truncated=True,
                    raw_complete=False,
                    code="request_too_large",
                )
                return
            raw, read_error = self._read_body(length)
            if read_error is not None:
                timeout = read_error == "timeout"
                self._recorded_reply(
                    408 if timeout else 400,
                    _error_body(
                        (
                            "request body read did not complete before the run deadline"
                            if timeout
                            else "request body ended before its declared length"
                        ),
                        "request_read_timeout" if timeout else "incomplete_body",
                    ),
                    request={"declared_body_bytes": length, "received_body_bytes": len(raw)},
                    raw=raw,
                    raw_declared_bytes=length,
                    raw_complete=False,
                    code="request_read_timeout" if timeout else "incomplete_body",
                )
                return
            if self.path != "/v1/chat/completions":
                self._recorded_reply(
                    404,
                    _error_body("endpoint is not available", "not_found"),
                    raw=raw,
                    raw_declared_bytes=length,
                    code="not_found",
                )
                return
            if not self._auth(raw, declared_bytes=length):
                return
            if self.headers.get("Content-Encoding", "identity").lower() != "identity":
                self._recorded_reply(
                    415,
                    _error_body("content encoding is not supported", "unsupported_encoding"),
                    raw=raw,
                    raw_declared_bytes=length,
                    code="unsupported_encoding",
                )
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._recorded_reply(
                    415,
                    _error_body("content type must be application/json", "unsupported_media_type"),
                    raw=raw,
                    raw_declared_bytes=length,
                    code="unsupported_media_type",
                )
                return
            self._reply(*service.handle_chat(raw))

        def do_CONNECT(self) -> None:  # noqa: N802
            self._unsupported_method()

        def _unsupported_method(self) -> None:
            self._recorded_reply(
                405,
                _error_body("method is not available", "method_not_allowed"),
                code="method_not_allowed",
            )

        do_DELETE = _unsupported_method
        do_HEAD = _unsupported_method
        do_OPTIONS = _unsupported_method
        do_PATCH = _unsupported_method
        do_PUT = _unsupported_method

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    return ThreadingHTTPServer(address, Handler)


def _arguments(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="serve the boxed run's OpenAI-compatible model gateway")
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream-url", required=True)
    parser.add_argument(
        "--upstream-mode",
        choices=("canned-local", "provider"),
        required=True,
    )
    parser.add_argument("--provider-cap-microusd", type=int)
    parser.add_argument("--provider-key-expires-unix", type=float)
    parser.add_argument("--provider-key-per-run", action="store_true")
    parser.add_argument("--models-json", required=True)
    parser.add_argument("--max-spend-microusd", type=int, required=True)
    parser.add_argument("--deadline-unix", type=float, required=True)
    parser.add_argument("--record", type=Path, required=True)
    return parser.parse_args(arguments)


def config_from_environment(options: argparse.Namespace) -> GatewayConfig:
    """Read container configuration without giving credentials to the box."""

    models_value = loads_strict(options.models_json.encode(), max_bytes=65_536)
    if not isinstance(models_value, dict):
        raise ValueError("GATEWAY_MODELS_JSON must be an object")
    models: dict[str, ModelLimit] = {}
    for name, value in models_value.items():
        if not isinstance(value, dict) or set(value) != {
            "max_request_cost_microusd",
            "max_output_tokens",
            "network_capable",
            "hosted_tools",
        }:
            raise ValueError(f"model limits for {name!r} are invalid")
        models[name] = ModelLimit(
            max_request_cost_microusd=value["max_request_cost_microusd"],
            max_output_tokens=value["max_output_tokens"],
            network_capable=value["network_capable"],
            hosted_tools=value["hosted_tools"],
        )
    provider_enforcement: ProviderEnforcement | None = None
    provider_values_present = (
        options.provider_cap_microusd is not None
        or options.provider_key_expires_unix is not None
        or options.provider_key_per_run
    )
    if provider_values_present:
        if (
            options.provider_cap_microusd is None
            or options.provider_key_expires_unix is None
            or not options.provider_key_per_run
        ):
            raise ValueError("provider contract requires a cap, expiry, and per-run key assertion")
        provider_enforcement = ProviderEnforcement(
            max_spend_microusd=options.provider_cap_microusd,
            expires_unix=options.provider_key_expires_unix,
            per_run_key=options.provider_key_per_run,
        )
    return GatewayConfig(
        client_token=os.environ["GATEWAY_CLIENT_TOKEN"],
        upstream_url=options.upstream_url,
        upstream_key=os.environ["GATEWAY_UPSTREAM_KEY"],
        upstream_mode=options.upstream_mode,
        models=models,
        max_spend_microusd=options.max_spend_microusd,
        deadline_unix=options.deadline_unix,
        record_path=options.record,
        provider_enforcement=provider_enforcement,
    )


def main(arguments: list[str] | None = None) -> int:
    options = _arguments(arguments)
    config = config_from_environment(options)
    server = make_server((options.listen, options.port), config)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
