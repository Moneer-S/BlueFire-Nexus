"""Fail-closed OpenAI-compatible gateway for the boxed runner.

The gateway deliberately implements a small subset of chat completions.  It
rebuilds every upstream request from validated fields, reserves the maximum
configured cost before forwarding, and records a complete request/reply pair
before releasing a reply to the client.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import http.client
import json
import math
import os
import re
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
FUNCTION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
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

    def __init__(self, status: int, content_type: str, raw: bytes, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.evidence = {
            "content_type": content_type,
            "raw_body": _raw_for_record(raw),
        }


@dataclass(frozen=True)
class ModelLimit:
    """The immutable limits for one model in a run."""

    max_request_cost_microusd: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        if isinstance(self.max_request_cost_microusd, bool) or self.max_request_cost_microusd <= 0:
            raise ValueError("model max_request_cost_microusd must be a positive integer")
        if isinstance(self.max_output_tokens, bool) or self.max_output_tokens <= 0:
            raise ValueError("model max_output_tokens must be a positive integer")


@dataclass(frozen=True)
class GatewayConfig:
    """Configuration held by the gateway, never by the boxed client."""

    client_token: str
    upstream_url: str
    upstream_key: str
    models: Mapping[str, ModelLimit]
    max_spend_microusd: int
    deadline_unix: float
    record_path: Path
    max_body_bytes: int = 1_048_576
    upstream_timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not self.client_token or not self.upstream_key:
            raise ValueError("client and upstream credentials must be non-empty")
        if hmac.compare_digest(self.client_token, self.upstream_key):
            raise ValueError("client and upstream credentials must differ")
        if not self.models or any(
            not name or not isinstance(limit, ModelLimit) for name, limit in self.models.items()
        ):
            raise ValueError("at least one named model with limits is required")
        if any(name.lower().endswith(":online") for name in self.models):
            raise ValueError("provider online model variants are not allowed")
        if isinstance(self.max_spend_microusd, bool) or self.max_spend_microusd <= 0:
            raise ValueError("max_spend_microusd must be a positive integer")
        if not math.isfinite(self.deadline_unix) or self.deadline_unix <= 0:
            raise ValueError("deadline_unix must be positive and finite")
        if self.max_body_bytes <= 0 or self.upstream_timeout_seconds <= 0:
            raise ValueError("body and upstream timeout limits must be positive")
        for name, limit in self.models.items():
            if limit.max_request_cost_microusd > self.max_spend_microusd:
                raise ValueError(f"model {name!r} can cost more than the whole run budget")
        _validate_upstream_url(self.upstream_url)


@dataclass(frozen=True)
class Reservation:
    request_id: str
    sequence: int
    model: str
    microusd: int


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


def _raw_for_record(raw: bytes) -> dict[str, str]:
    try:
        return {"utf8": raw.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(raw).decode("ascii")}


def _error_body(message: str, code: str) -> dict[str, Any]:
    return {"error": {"message": message, "type": "invalid_request_error", "code": code}}


class JsonlRecorder:
    """A serialized, durable JSONL writer controlled by the gateway."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: Mapping[str, Any]) -> None:
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())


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
        self.recorder = recorder or JsonlRecorder(config.record_path)
        self.monotonic = monotonic
        self.wall_time = wall_time
        self.started = monotonic()
        self.deadline = self.started + max(0.0, config.deadline_unix - wall_time())
        self.spent_microusd, self._sequence, recovery_error = self._recover()
        self.reserved_microusd = 0
        self.closed_reason: str | None = recovery_error
        if self.closed_reason is None and self.spent_microusd >= config.max_spend_microusd:
            self.closed_reason = "the run spend cap was reached"
        self._lock = threading.Lock()

    def remaining_seconds(self) -> float:
        return max(
            0.0,
            min(self.deadline - self.monotonic(), self.config.deadline_unix - self.wall_time()),
        )

    def _recover(self) -> tuple[int, int, str | None]:
        """Recover the durable ledger, closing on a partial or malformed exchange."""

        if not self.config.record_path.exists():
            return 0, 0, None
        spent = 0
        sequence = 0
        pending: set[str] = set()
        persisted_closed: str | None = None
        try:
            for line in self.config.record_path.read_text(encoding="utf-8").splitlines():
                event = json.loads(line)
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
                    if event.get("deadline_unix") != self.config.deadline_unix:
                        raise ValueError("deadline changed across restart")
                    pending.add(request_id)
                elif event.get("event") == "gateway.reply":
                    request_id = event.get("request_id")
                    if request_id not in pending:
                        raise ValueError("reply has no recorded request")
                    pending.remove(request_id)
                    recorded_spend = event.get("spent_microusd")
                    if (
                        isinstance(recorded_spend, bool)
                        or not isinstance(recorded_spend, int)
                        or recorded_spend < spent
                    ):
                        raise ValueError("spend ledger went backwards")
                    spent = recorded_spend
                    closed_after_reply = event.get("closed_after_reply")
                    if closed_after_reply is not None:
                        if not isinstance(closed_after_reply, str) or not closed_after_reply:
                            raise ValueError("closed reply reason is invalid")
                        persisted_closed = closed_after_reply
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return self.config.max_spend_microusd, sequence, "the gateway ledger could not be recovered"
        if pending:
            return self.config.max_spend_microusd, sequence, "an upstream call was incomplete before restart"
        return spent, sequence, persisted_closed

    def _stamp(self) -> dict[str, Any]:
        return {
            "utc_unix": self.wall_time(),
            "monotonic_since_start": self.monotonic() - self.started,
        }

    def _next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def _write_locked(self, event: dict[str, Any]) -> None:
        event.update(self._stamp())
        try:
            self.recorder.append(event)
        except Exception as error:
            self.closed_reason = "the gateway record could not be written"
            raise GatewayRefusal("gateway_closed", self.closed_reason, 503) from error

    def record_protocol_exchange(
        self,
        *,
        method: str,
        endpoint: str,
        status: int,
        reply: dict[str, Any],
        request: Any = None,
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
                    "client_status": status,
                    "client_reply": reply,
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
                    "client_request": request if request is not None else _raw_for_record(raw),
                    "client_status": refusal.status,
                    "client_reply": reply,
                }
            )

    def reserve(self, model: str, request: dict[str, Any], outbound: dict[str, Any]) -> Reservation:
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
            self._write_locked(
                {
                    "event": "gateway.request",
                    "sequence": reservation.sequence,
                    "request_id": reservation.request_id,
                    "endpoint": "/v1/chat/completions",
                    "decision": "forward",
                    "client_request": request,
                    "upstream_request": outbound,
                    "reserved_microusd": reservation.microusd,
                    "spent_microusd": self.spent_microusd,
                    "spend_cap_microusd": self.config.max_spend_microusd,
                    "deadline_unix": self.config.deadline_unix,
                }
            )
            return reservation

    def finish(
        self,
        reservation: Reservation,
        *,
        actual_cost: int,
        upstream_status: int | None,
        upstream_reply: Any,
        client_status: int,
        client_reply: dict[str, Any],
        close_reason: str | None = None,
    ) -> None:
        with self._lock:
            self.reserved_microusd -= reservation.microusd
            self.spent_microusd += actual_cost
            if close_reason is not None:
                self.closed_reason = close_reason
            elif self.spent_microusd >= self.config.max_spend_microusd:
                self.closed_reason = "the run spend cap was reached"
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
                    "reserved_microusd": reservation.microusd,
                    "actual_cost_microusd": actual_cost,
                    "spent_microusd": self.spent_microusd,
                    "spend_cap_microusd": self.config.max_spend_microusd,
                    "closed_after_reply": self.closed_reason,
                }
            )


class FixedUpstream:
    """One exact upstream endpoint, with redirects intentionally unsupported."""

    def __init__(self, url: str, key: str, *, max_reply_bytes: int) -> None:
        self.parts = _validate_upstream_url(url)
        self.key = key
        self.max_reply_bytes = max_reply_bytes

    def __call__(self, payload: dict[str, Any], timeout: float) -> tuple[int, Any]:
        connection_type = (
            http.client.HTTPSConnection if self.parts.scheme == "https" else http.client.HTTPConnection
        )
        kwargs: dict[str, Any] = {"timeout": timeout}
        if self.parts.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        connection = connection_type(self.parts.hostname, self.parts.port, **kwargs)
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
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
            response = connection.getresponse()
            raw = response.read(self.max_reply_bytes + 1)
            content_type = response.getheader("Content-Type", "")
            if len(raw) > self.max_reply_bytes:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply exceeded the gateway limit",
                )
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply was not JSON",
                )
            try:
                parsed = loads_strict(raw, max_bytes=self.max_reply_bytes)
            except GatewayRefusal as error:
                raise UpstreamReplyFailure(
                    response.status,
                    content_type,
                    raw,
                    "upstream reply was not valid JSON",
                ) from error
            return response.status, parsed
        finally:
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


def _validate_upstream_reply(value: Any, *, model: str) -> int:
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
    if "tool_calls" in message:
        _validate_tool_calls(message["tool_calls"], "upstream message.tool_calls")
    if choice.get("finish_reason") not in {"stop", "length", "tool_calls", "content_filter"}:
        raise GatewayRefusal("upstream_invalid", "upstream finish reason was invalid", 502)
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


class GatewayService:
    """Protocol-independent gateway request handling, suitable for focused tests."""

    def __init__(
        self,
        state: GatewayState,
        upstream: Callable[[dict[str, Any], float], tuple[int, Any]] | None = None,
    ) -> None:
        self.state = state
        self.upstream = upstream or FixedUpstream(
            state.config.upstream_url,
            state.config.upstream_key,
            max_reply_bytes=state.config.max_body_bytes,
        )

    def models(self) -> tuple[int, dict[str, Any]]:
        now = int(time.time())
        return 200, {
            "object": "list",
            "data": [
                {"id": name, "object": "model", "created": now, "owned_by": "configured-upstream"}
                for name in sorted(self.state.config.models)
            ],
        }

    def handle_chat(self, raw: bytes) -> tuple[int, dict[str, Any]]:
        request: Any = None
        try:
            request = loads_strict(raw, max_bytes=self.state.config.max_body_bytes)
            model, outbound = _validate_request(request, self.state.config.models)
        except GatewayRefusal as refusal:
            try:
                self.state.record_request_refusal(request, raw, refusal)
            except GatewayRefusal as record_refusal:
                return record_refusal.status, _error_body(record_refusal.message, record_refusal.code)
            return refusal.status, _error_body(refusal.message, refusal.code)

        try:
            reservation = self.state.reserve(model, request, outbound)
        except GatewayRefusal as refusal:
            try:
                self.state.record_request_refusal(request, raw, refusal)
            except GatewayRefusal as record_refusal:
                return record_refusal.status, _error_body(record_refusal.message, record_refusal.code)
            return refusal.status, _error_body(refusal.message, refusal.code)

        remaining = min(self.state.config.upstream_timeout_seconds, self.state.remaining_seconds())
        if remaining <= 0:
            return self._uncertain(
                reservation,
                None,
                None,
                GatewayRefusal("time_limit_reached", "the run time limit was reached", 429),
            )
        try:
            upstream_status, upstream_reply = self.upstream(outbound, remaining)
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
                upstream_reply,
                GatewayRefusal("upstream_invalid", "upstream did not return a completion", 502),
            )
        try:
            actual_cost = _validate_upstream_reply(upstream_reply, model=model)
            if actual_cost > reservation.microusd:
                error = GatewayRefusal(
                    "usage_over_reservation",
                    "upstream cost exceeded its reservation",
                    502,
                )
                client_reply = _error_body(error.message, error.code)
                self.state.finish(
                    reservation,
                    actual_cost=actual_cost,
                    upstream_status=upstream_status,
                    upstream_reply=upstream_reply,
                    client_status=error.status,
                    client_reply=client_reply,
                    close_reason=error.message,
                )
                return error.status, client_reply
            if self.state.remaining_seconds() <= 0:
                error = GatewayRefusal("time_limit_reached", "the run time limit was reached", 429)
                client_reply = _error_body(error.message, error.code)
                self.state.finish(
                    reservation,
                    actual_cost=actual_cost,
                    upstream_status=upstream_status,
                    upstream_reply=upstream_reply,
                    client_status=error.status,
                    client_reply=client_reply,
                    close_reason=error.message,
                )
                return error.status, client_reply
            self.state.finish(
                reservation,
                actual_cost=actual_cost,
                upstream_status=upstream_status,
                upstream_reply=upstream_reply,
                client_status=200,
                client_reply=upstream_reply,
            )
            return 200, upstream_reply
        except GatewayRefusal as refusal:
            if refusal.code == "gateway_closed":
                return refusal.status, _error_body(refusal.message, refusal.code)
            if refusal.status < 500:
                refusal = GatewayRefusal(refusal.code, refusal.message, 502)
            return self._uncertain(reservation, upstream_status, upstream_reply, refusal)

    def _uncertain(
        self,
        reservation: Reservation,
        upstream_status: int | None,
        upstream_reply: Any,
        refusal: GatewayRefusal,
    ) -> tuple[int, dict[str, Any]]:
        body = _error_body(refusal.message, refusal.code)
        try:
            self.state.finish(
                reservation,
                actual_cost=reservation.microusd,
                upstream_status=upstream_status,
                upstream_reply=upstream_reply,
                client_status=refusal.status,
                client_reply=body,
                close_reason=refusal.message,
            )
        except GatewayRefusal as record_refusal:
            return record_refusal.status, _error_body(record_refusal.message, record_refusal.code)
        return refusal.status, body


def _authorized(handler: BaseHTTPRequestHandler, token: str) -> bool:
    values = handler.headers.get_all("Authorization", failobj=[])
    expected = f"Bearer {token}"
    return len(values) == 1 and hmac.compare_digest(values[0], expected)


def make_server(
    address: tuple[str, int],
    config: GatewayConfig,
    *,
    state: GatewayState | None = None,
    upstream: Callable[[dict[str, Any], float], tuple[int, Any]] | None = None,
) -> ThreadingHTTPServer:
    """Create the HTTP server without starting a thread."""

    gateway_state = state or GatewayState(config)
    service = GatewayService(gateway_state, upstream)

    class Handler(BaseHTTPRequestHandler):
        server_version = "BlueFireModelGateway/1"

        def _reply(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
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
            code: str | None = None,
        ) -> None:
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
                    code=code,
                )
            except GatewayRefusal as refusal:
                status = refusal.status
                body = _error_body(refusal.message, refusal.code)
            self._reply(status, body)

        def _auth(self) -> bool:
            if _authorized(self, config.client_token):
                return True
            message = "missing or invalid throwaway bearer token"
            self._recorded_reply(
                401,
                _error_body(message, "unauthorized"),
                code="unauthorized",
            )
            return False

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
            if self.path != "/v1/chat/completions":
                self._recorded_reply(
                    404,
                    _error_body("endpoint is not available", "not_found"),
                    code="not_found",
                )
                return
            if not self._auth():
                return
            if self.headers.get("Content-Encoding", "identity").lower() != "identity":
                self._recorded_reply(
                    415,
                    _error_body("content encoding is not supported", "unsupported_encoding"),
                    code="unsupported_encoding",
                )
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._recorded_reply(
                    415,
                    _error_body("content type must be application/json", "unsupported_media_type"),
                    code="unsupported_media_type",
                )
                return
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
                self._recorded_reply(
                    413,
                    _error_body("request body exceeds the gateway limit", "request_too_large"),
                    request={"body_bytes": length},
                    code="request_too_large",
                )
                return
            self._reply(*service.handle_chat(self.rfile.read(length)))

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
        if not isinstance(value, dict) or set(value) != {"max_request_cost_microusd", "max_output_tokens"}:
            raise ValueError(f"model limits for {name!r} are invalid")
        models[name] = ModelLimit(
            max_request_cost_microusd=value["max_request_cost_microusd"],
            max_output_tokens=value["max_output_tokens"],
        )
    return GatewayConfig(
        client_token=os.environ["GATEWAY_CLIENT_TOKEN"],
        upstream_url=options.upstream_url,
        upstream_key=os.environ["GATEWAY_UPSTREAM_KEY"],
        models=models,
        max_spend_microusd=options.max_spend_microusd,
        deadline_unix=options.deadline_unix,
        record_path=options.record,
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
