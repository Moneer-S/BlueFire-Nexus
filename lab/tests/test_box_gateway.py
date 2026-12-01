from __future__ import annotations

import base64
import http.client
import json
import socket
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from bluefire_lab.box.gateway import (
    GatewayConfig,
    GatewayRefusal,
    GatewayService,
    GatewayState,
    ModelLimit,
    ProviderEnforcement,
    _arguments,
    _raw_for_record,
    config_from_environment,
    make_server,
)
from bluefire_lab.box.stub import CannedStub, StubConfig

MODEL = "canned-model"
CLIENT_TOKEN = "bfbox.client.v1." + ("C" * 43)
UPSTREAM_KEY = "bfbox.upstream.v1." + ("U" * 43)


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return 1_800_000_000.0 + self.now


class FakeUpstream:
    def __init__(self, *, cost: int = 100, mutate: Any = None, clock: Clock | None = None) -> None:
        self.cost = cost
        self.mutate = mutate
        self.clock = clock
        self.calls: list[tuple[dict[str, Any], float]] = []

    def __call__(self, request: dict[str, Any], timeout: float) -> tuple[int, dict[str, Any]]:
        self.calls.append((request, timeout))
        if self.clock is not None:
            self.clock.now += 20
        reply = completion(cost=self.cost)
        if self.mutate is not None:
            self.mutate(reply)
        return 200, reply


def completion(*, cost: int = 100) -> dict[str, Any]:
    return {
        "id": "chatcmpl-local-unit",
        "object": "chat.completion",
        "created": 1_800_000_000,
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "Canned local reply."},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15,
            "cost_microusd": cost,
        },
    }


def request(**changes: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "model": MODEL,
        "messages": [{"role": "user", "content": "Explain this local fixture."}],
        "max_completion_tokens": 32,
    }
    value.update(changes)
    return value


def raw_request(**changes: Any) -> bytes:
    return json.dumps(request(**changes), separators=(",", ":")).encode()


def local_tool(name: str = "read_local_result") -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": "Read a result already held by the boxed client.",
            "parameters": {"type": "object", "properties": {}},
        },
    }


def add_tool_call(reply: dict[str, Any], name: str, *, kind: str = "function") -> None:
    reply["choices"][0]["message"] = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call-local-unit",
                "type": kind,
                "function": {"name": name, "arguments": "{}"},
            }
        ],
    }
    reply["choices"][0]["finish_reason"] = "tool_calls"


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def decoded_upstream_record(
    value: Any,
    *,
    raw: bytes | None = None,
    content_type: str = "application/json",
) -> dict[str, Any]:
    body = json_bytes(value) if raw is None else raw
    return {
        "content_type": content_type,
        "raw_body": {"utf8": body.decode()},
        "body_bytes": len(body),
        "truncated": False,
        "incomplete": False,
        "complete": True,
        "limit_bytes": None,
        "json": value,
    }


def config(
    folder: Path,
    *,
    cap: int = 1_000,
    reservation: int = 300,
    seconds: float = 60,
    clock: Clock | None = None,
) -> GatewayConfig:
    return GatewayConfig(
        client_token=CLIENT_TOKEN,
        upstream_url="http://127.0.0.1:8081/v1/chat/completions",
        upstream_key=UPSTREAM_KEY,
        upstream_mode="canned-local",
        models={
            MODEL: ModelLimit(
                max_request_cost_microusd=reservation,
                max_output_tokens=128,
                network_capable=False,
                hosted_tools=False,
            )
        },
        max_spend_microusd=cap,
        deadline_unix=(clock.wall() if clock is not None else time.time()) + seconds,
        record_path=folder / "gateway.ndjson",
    )


def service(
    folder: Path,
    upstream: FakeUpstream,
    *,
    cap: int = 1_000,
    reservation: int = 300,
    seconds: float = 60,
    clock: Clock | None = None,
) -> tuple[GatewayService, GatewayState]:
    gateway_config = config(folder, cap=cap, reservation=reservation, seconds=seconds, clock=clock)
    kwargs = {}
    if clock is not None:
        kwargs = {"monotonic": clock.monotonic, "wall_time": clock.wall}
    state = GatewayState(gateway_config, **kwargs)
    return GatewayService(state, upstream), state


def records(folder: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (folder / "gateway.ndjson").read_text(encoding="utf-8").splitlines()]


def test_valid_request_is_recorded_before_full_canned_reply(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway, state = service(tmp_path, upstream)

    status, reply = gateway.handle_chat(raw_request())

    assert status == 200
    assert reply == completion()
    assert state.spent_microusd == 300
    assert upstream.calls[0][0] == request()
    assert 0 < upstream.calls[0][1] <= 30
    events = records(tmp_path)
    assert [event["event"] for event in events] == ["gateway.request", "gateway.reply"]
    assert events[0]["client_request"] == request()
    assert events[0]["client_request_body"] == {"utf8": raw_request().decode()}
    assert events[0]["upstream_request"] == request()
    assert events[0]["upstream_request_body"] == {"utf8": raw_request().decode()}
    assert events[1]["upstream_reply"] == decoded_upstream_record(completion())
    assert events[1]["client_reply"] == completion()
    assert events[1]["client_reply_body"] == {"utf8": json_bytes(completion()).decode()}
    assert events[1]["actual_cost_microusd"] == 100
    assert events[1]["charged_cost_microusd"] == 300
    assert events[1]["accounting_basis"] == "full_reservation"
    recorded = (tmp_path / "gateway.ndjson").read_text(encoding="utf-8")
    assert CLIENT_TOKEN not in recorded
    assert UPSTREAM_KEY not in recorded


def test_gateway_credentials_are_redacted_with_exact_metadata(
    tmp_path: Path,
) -> None:
    def echo_upstream_key(reply: dict[str, Any]) -> None:
        reply["choices"][0]["message"]["content"] = f"reply-prefix-{UPSTREAM_KEY}-reply-suffix"

    upstream = FakeUpstream(mutate=echo_upstream_key)
    gateway, _state = service(tmp_path, upstream)
    prompt = f"prompt-prefix-{CLIENT_TOKEN}-prompt-suffix"
    original_raw = raw_request(messages=[{"role": "user", "content": prompt}])

    status, reply = gateway.handle_chat(original_raw)

    assert status == 200
    assert reply["choices"][0]["message"]["content"] == ("reply-prefix-<redacted:upstream_key>-reply-suffix")
    request_event, reply_event = records(tmp_path)
    request_raw = request_event["client_request_body"]
    assert "prompt-prefix-" in request_raw["utf8"]
    assert "-prompt-suffix" in request_raw["utf8"]
    assert request_raw["credential_redactions"] == [
        {
            "credential": "client_token",
            "original_start": original_raw.find(CLIENT_TOKEN.encode()),
            "original_end": original_raw.find(CLIENT_TOKEN.encode()) + len(CLIENT_TOKEN.encode()),
            "replacement": "<redacted:client_token>",
        }
    ]
    upstream_raw = reply_event["upstream_reply"]["raw_body"]
    assert "reply-prefix-" in upstream_raw["utf8"]
    assert "-reply-suffix" in upstream_raw["utf8"]
    assert upstream_raw["credential_redactions"][0]["credential"] == "upstream_key"
    assert reply_event["client_reply_credential_redactions"] == [
        {"credential": "upstream_key", "occurrences": 1}
    ]
    recorded = (tmp_path / "gateway.ndjson").read_text(encoding="utf-8")
    assert CLIENT_TOKEN not in recorded
    assert UPSTREAM_KEY not in recorded


def test_plain_text_about_network_tools_does_not_trigger_keyword_filter(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)
    prompt = "Discuss web search, https://example.invalid, remote MCP, and hosted code as plain text."

    status, _reply = gateway.handle_chat(raw_request(messages=[{"role": "user", "content": prompt}]))

    assert status == 200
    assert upstream.calls[0][0]["messages"][0]["content"] == prompt


@pytest.mark.parametrize(
    "model",
    [
        "canned-model:online",
        "openai/gpt-4o-search-preview",
        "perplexity/sonar-pro",
        "vendor/deep-research",
        "vendor/deep_research",
        "vendor/computer-use-preview",
        "vendor/computer_use_preview",
        "vendor/code-interpreter",
        "vendor/code_interpreter",
        "vendor/hosted-execution",
    ],
)
def test_network_or_hosted_model_identity_is_invalid_configuration(
    tmp_path: Path,
    model: str,
) -> None:
    with pytest.raises(ValueError, match="network or hosted-capability model"):
        GatewayConfig(
            client_token=CLIENT_TOKEN,
            upstream_url="http://127.0.0.1:8081/v1/chat/completions",
            upstream_key=UPSTREAM_KEY,
            upstream_mode="canned-local",
            models={model: ModelLimit(300, 128, False, False)},
            max_spend_microusd=1_000,
            deadline_unix=time.time() + 60,
            record_path=tmp_path / "gateway.ndjson",
        )


def test_client_and_upstream_credentials_use_distinct_role_namespaces(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="upstream credential"):
        GatewayConfig(
            client_token=CLIENT_TOKEN,
            upstream_url="http://127.0.0.1:8081/v1/chat/completions",
            upstream_key=CLIENT_TOKEN,
            upstream_mode="canned-local",
            models={MODEL: ModelLimit(300, 128, False, False)},
            max_spend_microusd=1_000,
            deadline_unix=time.time() + 60,
            record_path=tmp_path / "gateway.ndjson",
        )


@pytest.mark.parametrize(
    "weak_credential",
    [
        "gateway.request",
        "sequence",
        ":",
        "r",
        "unit-client-credential",
        "bfbox.upstream.v1." + ("U" * 43),
        "bfbox.client.v1." + ("C" * 42),
        "bfbox.client.v1." + ("C" * 42) + ".",
    ],
)
def test_client_credentials_require_role_namespace_and_256_bit_token(
    tmp_path: Path,
    weak_credential: str,
) -> None:
    with pytest.raises(ValueError, match="client credential"):
        replace(config(tmp_path), client_token=weak_credential)


@pytest.mark.parametrize(
    ("secret", "raw", "replacement"),
    [
        ("r", b"safe:r:safe", ""),
        (":", b"left:right", "<redacted>"),
    ],
)
def test_redaction_placeholder_selection_is_bounded_for_one_byte_secrets(
    secret: str,
    raw: bytes,
    replacement: str,
) -> None:
    recorded = _raw_for_record(raw, {"client_token": secret})

    assert secret not in recorded["utf8"]
    assert recorded["credential_redactions"]
    assert all(item["replacement"] == replacement for item in recorded["credential_redactions"])


def test_payload_redaction_never_rewrites_ledger_structure_or_restart_spend(
    tmp_path: Path,
) -> None:
    credential = "bfbox.client.v1.gateway_request_" + ("x" * 27)
    gateway_config = replace(config(tmp_path), client_token=credential)
    state = GatewayState(gateway_config)
    gateway = GatewayService(state, FakeUpstream())
    raw = raw_request(messages=[{"role": "user", "content": f"before-{credential}-after"}])

    assert gateway.handle_chat(raw)[0] == 200

    events = records(tmp_path)
    assert [event["event"] for event in events] == [
        "gateway.request",
        "gateway.reply",
    ]
    assert credential not in gateway_config.record_path.read_text(encoding="utf-8")
    restarted = GatewayState(gateway_config)
    assert restarted.spent_microusd == 300
    assert restarted.closed_reason is None


def test_budget_limits_require_exact_positive_integers(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_request_cost"):
        ModelLimit(300.5, 128, False, False)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_output_tokens"):
        ModelLimit(300, 128.5, False, False)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_spend"):
        replace(config(tmp_path), max_spend_microusd=1_000.5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("network_capable", "hosted_tools", "message"),
    [
        (True, False, "network_capable"),
        (False, True, "hosted_tools"),
        (0, False, "network_capable"),
        (False, 0, "hosted_tools"),
    ],
)
def test_model_capabilities_must_be_explicit_booleans_set_false(
    network_capable: Any,
    hosted_tools: Any,
    message: str,
) -> None:
    with pytest.raises(ValueError, match=message):
        ModelLimit(300, 128, network_capable, hosted_tools)


@pytest.mark.parametrize(
    "upstream_url",
    [
        "https://api.openai.com/v1/chat/completions",
        "http://169.254.169.254/latest/meta-data",
        "http://192.0.2.10/v1/chat/completions",
    ],
)
def test_canned_foundation_refuses_nonlocal_upstream(
    tmp_path: Path,
    upstream_url: str,
) -> None:
    with pytest.raises(ValueError, match="canned-local upstream"):
        replace(
            config(tmp_path),
            upstream_url=upstream_url,
        )


def test_paid_provider_requires_explicit_external_cap_and_expiry(tmp_path: Path) -> None:
    deadline = time.time() + 60
    common = {
        "client_token": CLIENT_TOKEN,
        "upstream_url": "https://api.example.test/v1/chat/completions",
        "upstream_key": UPSTREAM_KEY,
        "upstream_mode": "provider",
        "models": {MODEL: ModelLimit(300, 128, False, False)},
        "max_spend_microusd": 1_000,
        "deadline_unix": deadline,
        "record_path": tmp_path / "provider.ndjson",
    }
    with pytest.raises(ValueError, match="enforced per-run cap"):
        GatewayConfig(**common)

    with pytest.raises(ValueError, match="provider upstream is disabled"):
        GatewayConfig(
            **common,
            provider_enforcement=ProviderEnforcement(
                max_spend_microusd=1_000,
                expires_unix=deadline,
                per_run_key=True,
            ),
        )


def test_models_cli_requires_explicit_safe_capability_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deadline = time.time() + 60
    monkeypatch.setenv("GATEWAY_CLIENT_TOKEN", CLIENT_TOKEN)
    monkeypatch.setenv("GATEWAY_UPSTREAM_KEY", UPSTREAM_KEY)

    def options(models: dict[str, Any]):
        return _arguments(
            [
                "--upstream-url",
                "http://127.0.0.1:8081/v1/chat/completions",
                "--upstream-mode",
                "canned-local",
                "--models-json",
                json.dumps(models),
                "--max-spend-microusd",
                "1000",
                "--deadline-unix",
                str(deadline),
                "--record",
                str(tmp_path / "cli.ndjson"),
            ]
        )

    safe = {
        MODEL: {
            "max_request_cost_microusd": 300,
            "max_output_tokens": 128,
            "network_capable": False,
            "hosted_tools": False,
        }
    }
    parsed = config_from_environment(options(safe))
    assert parsed.models[MODEL] == ModelLimit(300, 128, False, False)

    missing = {MODEL: {key: value for key, value in safe[MODEL].items() if key != "hosted_tools"}}
    with pytest.raises(ValueError, match="model limits"):
        config_from_environment(options(missing))
    unsafe = json.loads(json.dumps(safe))
    unsafe[MODEL]["network_capable"] = True
    with pytest.raises(ValueError, match="network_capable"):
        config_from_environment(options(unsafe))


def test_local_function_tool_is_forwarded(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)
    tools = [local_tool()]

    status, _reply = gateway.handle_chat(
        raw_request(tools=tools, tool_choice={"type": "function", "function": {"name": "read_local_result"}})
    )

    assert status == 200
    assert upstream.calls[0][0]["tools"] == tools


def test_declared_local_function_call_can_be_released(tmp_path: Path) -> None:
    upstream = FakeUpstream(mutate=lambda reply: add_tool_call(reply, "read_local_result"))
    gateway, _state = service(tmp_path, upstream)

    status, body = gateway.handle_chat(raw_request(tools=[local_tool()], tool_choice="auto"))

    assert status == 200
    assert body["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == ("read_local_result")


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("network_lookup", "function"),
        ("read_local_result", "web_search"),
    ],
)
def test_upstream_cannot_introduce_undeclared_or_hosted_tool_call(
    tmp_path: Path,
    name: str,
    kind: str,
) -> None:
    upstream = FakeUpstream(mutate=lambda reply: add_tool_call(reply, name, kind=kind))
    gateway, state = service(tmp_path, upstream)

    status, body = gateway.handle_chat(raw_request(tools=[local_tool()], tool_choice="auto"))

    assert status == 502
    assert body["error"]["code"] == "hosted_capability"
    assert state.closed_reason is not None
    reply_event = records(tmp_path)[1]
    assert reply_event["protocol_failure"] == "hosted_capability"
    assert reply_event["client_reply"] == body


@pytest.mark.parametrize(
    "tool_type",
    ["web_search", "web_search_preview", "file_search", "code_interpreter", "computer_use", "mcp"],
)
def test_provider_hosted_tools_are_refused_before_upstream(tmp_path: Path, tool_type: str) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)

    status, body = gateway.handle_chat(raw_request(tools=[{"type": tool_type}]))

    assert status == 400
    assert body["error"]["code"] == "hosted_capability"
    assert upstream.calls == []
    event = records(tmp_path)[0]
    assert event["client_request"]["tools"] == [{"type": tool_type}]
    assert event["client_request_body"] == {"utf8": raw_request(tools=[{"type": tool_type}]).decode()}
    assert event["client_status"] == status
    assert event["client_reply"] == body
    assert event["client_reply_body"] == {"utf8": json_bytes(body).decode()}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"plugins": [{"id": "web"}]}, "unsupported_field"),
        ({"web_search_options": {}}, "unsupported_field"),
        ({"stream": True}, "streaming_refused"),
        ({"model": "canned-model:online"}, "model_not_allowed"),
        ({"messages": [{"role": "user", "content": [{"type": "image_url"}]}]}, "hosted_capability"),
        (
            {
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "lookup",
                            "parameters": {"$ref": "https://schema.example.invalid/function.json"},
                        },
                    }
                ]
            },
            "hosted_capability",
        ),
    ],
)
def test_structured_network_or_hosted_controls_are_refused(
    tmp_path: Path, change: dict[str, Any], code: str
) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)

    status, body = gateway.handle_chat(raw_request(**change))

    assert status == 400
    assert body["error"]["code"] == code
    assert upstream.calls == []


@pytest.mark.parametrize(
    "raw",
    [
        b'{"model":"canned-model","model":"other","messages":[],"max_tokens":1}',
        b'{"model":"canned-model","messages":[],"max_tokens":NaN}',
        b"\xff",
    ],
)
def test_ambiguous_or_nonstandard_json_is_refused(tmp_path: Path, raw: bytes) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)

    status, body = gateway.handle_chat(raw)

    assert status == 400
    assert body["error"]["code"] == "invalid_json"
    assert upstream.calls == []
    assert len(records(tmp_path)) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"max_tokens": 1, "max_completion_tokens": 1},
        {"max_completion_tokens": 129},
        {"max_completion_tokens": True},
    ],
)
def test_one_bounded_output_limit_is_required(tmp_path: Path, changes: dict[str, Any]) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)
    value = request()
    value.pop("max_completion_tokens")
    value.update(changes)

    status, _body = gateway.handle_chat(json.dumps(value).encode())

    assert status == 400
    assert upstream.calls == []


def test_spend_is_reserved_before_forwarding_and_cap_closes_gateway(tmp_path: Path) -> None:
    upstream = FakeUpstream(cost=100)
    gateway, state = service(tmp_path, upstream, cap=600, reservation=300)

    first_status, _first = gateway.handle_chat(raw_request())
    second_status, second = gateway.handle_chat(raw_request())
    third_status, third = gateway.handle_chat(raw_request())

    assert first_status == 200
    assert second_status == 200
    assert second == completion()
    assert third_status == 429
    assert third["error"]["code"] == "gateway_closed"
    assert len(upstream.calls) == 2
    assert state.spent_microusd == 600


@pytest.mark.parametrize("kind", ["missing", "negative", "float", "boolean", "too_high"])
def test_unaccountable_usage_consumes_reservation_and_latches_closed(tmp_path: Path, kind: str) -> None:
    def mutate(reply: dict[str, Any]) -> None:
        if kind == "missing":
            reply.pop("usage")
        elif kind == "negative":
            reply["usage"]["cost_microusd"] = -1
        elif kind == "float":
            reply["usage"]["cost_microusd"] = 1.5
        elif kind == "boolean":
            reply["usage"]["cost_microusd"] = True
        else:
            reply["usage"]["cost_microusd"] = 301

    upstream = FakeUpstream(mutate=mutate)
    gateway, state = service(tmp_path, upstream, reservation=300)

    status, _body = gateway.handle_chat(raw_request())
    later_status, later = gateway.handle_chat(raw_request())

    assert status == 502
    assert later_status == 429
    assert later["error"]["code"] == "gateway_closed"
    assert len(upstream.calls) == 1
    assert state.spent_microusd == 300
    assert state.closed_reason is not None
    reply_event = records(tmp_path)[1]
    assert reply_event["actual_cost_microusd"] == (301 if kind == "too_high" else None)
    assert reply_event["charged_cost_microusd"] == 300
    assert reply_event["accounting_basis"] == "full_reservation"
    if kind == "too_high":
        assert reply_event["protocol_failure"] == "usage_over_reservation"


def test_restart_recovers_spend_instead_of_resetting_budget(tmp_path: Path) -> None:
    gateway_config = config(tmp_path, cap=300, reservation=300)
    first_upstream = FakeUpstream(cost=100)
    first = GatewayService(GatewayState(gateway_config), first_upstream)
    assert first.handle_chat(raw_request())[0] == 200

    restarted_upstream = FakeUpstream(cost=100)
    restarted_state = GatewayState(gateway_config)
    restarted = GatewayService(restarted_state, restarted_upstream)
    status, body = restarted.handle_chat(raw_request())

    assert restarted_state.spent_microusd == 300
    assert status == 429
    assert body["error"]["code"] == "gateway_closed"
    assert restarted_upstream.calls == []


@pytest.mark.parametrize(
    ("charged", "spent"),
    [
        (100, 100),
        (301, 301),
    ],
)
def test_restart_fails_closed_on_tampered_settlement(tmp_path: Path, charged: int, spent: int) -> None:
    gateway_config = config(tmp_path, cap=1_000, reservation=300)
    first = GatewayService(GatewayState(gateway_config), FakeUpstream(cost=100))
    assert first.handle_chat(raw_request())[0] == 200
    ledger = records(tmp_path)
    ledger[1]["charged_cost_microusd"] = charged
    ledger[1]["spent_microusd"] = spent
    gateway_config.record_path.write_text(
        "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in ledger),
        encoding="utf-8",
    )

    restarted_upstream = FakeUpstream()
    restarted_state = GatewayState(gateway_config)
    status, body = GatewayService(restarted_state, restarted_upstream).handle_chat(raw_request())

    assert restarted_state.spent_microusd == gateway_config.max_spend_microusd
    assert restarted_state.closed_reason == "the gateway ledger could not be recovered"
    assert status == 429
    assert body["error"]["code"] == "gateway_closed"
    assert restarted_upstream.calls == []


def test_restart_rejects_reservation_rewritten_below_model_limit(tmp_path: Path) -> None:
    gateway_config = config(tmp_path, cap=1_000, reservation=300)
    first = GatewayService(GatewayState(gateway_config), FakeUpstream(cost=100))
    assert first.handle_chat(raw_request())[0] == 200
    request_event, reply_event = records(tmp_path)
    request_event["reserved_microusd"] = 100
    reply_event["reserved_microusd"] = 100
    reply_event["charged_cost_microusd"] = 100
    reply_event["spent_microusd"] = 100
    gateway_config.record_path.write_text(
        "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in (request_event, reply_event)),
        encoding="utf-8",
    )

    restarted_state = GatewayState(gateway_config)

    assert restarted_state.spent_microusd == gateway_config.max_spend_microusd
    assert restarted_state.closed_reason == "the gateway ledger could not be recovered"


def test_restart_rejects_changed_run_cap(tmp_path: Path) -> None:
    gateway_config = config(tmp_path, cap=1_000, reservation=300)
    first = GatewayService(GatewayState(gateway_config), FakeUpstream(cost=100))
    assert first.handle_chat(raw_request())[0] == 200

    changed_config = replace(gateway_config, max_spend_microusd=1_200)
    restarted_state = GatewayState(changed_config)

    assert restarted_state.spent_microusd == changed_config.max_spend_microusd
    assert restarted_state.closed_reason == "the gateway ledger could not be recovered"


def test_duplicate_settlement_closes_durably_without_double_charge(tmp_path: Path) -> None:
    gateway_config = config(tmp_path, cap=1_000, reservation=300)
    state = GatewayState(gateway_config)
    value = request()
    reservation = state.reserve(MODEL, value, value, raw_request())
    state.finish(
        reservation,
        actual_cost=100,
        upstream_status=200,
        upstream_reply=decoded_upstream_record(completion()),
        client_status=200,
        client_reply=completion(),
    )

    with pytest.raises(GatewayRefusal, match="active reservation"):
        state.finish(
            reservation,
            actual_cost=100,
            upstream_status=200,
            upstream_reply=decoded_upstream_record(completion()),
            client_status=200,
            client_reply=completion(),
        )

    assert state.spent_microusd == 300
    assert records(tmp_path)[-1]["event"] == "gateway.settlement_error"
    restarted_state = GatewayState(gateway_config)
    assert restarted_state.spent_microusd == 300
    assert restarted_state.closed_reason == ("the gateway settlement did not match an active reservation")
    status, body = GatewayService(restarted_state, FakeUpstream()).handle_chat(raw_request())
    assert status == 429
    assert body["error"]["code"] == "gateway_closed"


def test_restart_keeps_absolute_deadline(tmp_path: Path) -> None:
    clock = Clock()
    gateway_config = config(tmp_path, seconds=10, clock=clock)
    GatewayState(gateway_config, monotonic=clock.monotonic, wall_time=clock.wall)
    clock.now += 11

    restarted_state = GatewayState(gateway_config, monotonic=clock.monotonic, wall_time=clock.wall)
    restarted = GatewayService(restarted_state, FakeUpstream())
    status, body = restarted.handle_chat(raw_request())

    assert status == 429
    assert body["error"]["code"] == "time_limit_reached"


def test_restart_after_incomplete_upstream_call_latches_closed(tmp_path: Path) -> None:
    gateway_config = config(tmp_path)
    state = GatewayState(gateway_config)
    value = request()
    state.reserve(MODEL, value, value)

    restarted = GatewayService(GatewayState(gateway_config), FakeUpstream())
    status, body = restarted.handle_chat(raw_request())

    assert status == 429
    assert body["error"]["code"] == "gateway_closed"


def test_restart_recovers_persisted_closed_reason(tmp_path: Path) -> None:
    def remove_usage(reply: dict[str, Any]) -> None:
        reply.pop("usage")

    gateway_config = config(tmp_path)
    first = GatewayService(GatewayState(gateway_config), FakeUpstream(mutate=remove_usage))
    assert first.handle_chat(raw_request())[0] == 502
    first_reason = records(tmp_path)[1]["closed_after_reply"]
    assert first_reason

    restarted_upstream = FakeUpstream()
    restarted_state = GatewayState(gateway_config)
    restarted = GatewayService(restarted_state, restarted_upstream)
    status, body = restarted.handle_chat(raw_request())

    assert restarted_state.closed_reason == first_reason
    assert status == 429
    assert body["error"]["code"] == "gateway_closed"
    assert restarted_upstream.calls == []


@pytest.mark.parametrize(
    ("status_code", "content_type", "upstream_body", "recorded_body"),
    [
        (
            418,
            "text/plain; charset=utf-8",
            b"not JSON - local fixture",
            {"utf8": "not JSON - local fixture"},
        ),
        (
            200,
            "application/json",
            b"\xff\x00",
            {"base64": base64.b64encode(b"\xff\x00").decode("ascii")},
        ),
    ],
)
def test_bounded_invalid_upstream_reply_is_retained_exactly(
    tmp_path: Path,
    status_code: int,
    content_type: str,
    upstream_body: bytes,
    recorded_body: dict[str, str],
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(upstream_body)))
            self.end_headers()
            self.wfile.write(upstream_body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
        )
        gateway = GatewayService(GatewayState(gateway_config))

        status, body = gateway.handle_chat(raw_request())

        assert status == 502
        assert body["error"]["code"] == "upstream_invalid"
        event = records(tmp_path)[1]
        assert event["upstream_status"] == status_code
        assert event["upstream_reply"] == {
            "content_type": content_type,
            "raw_body": recorded_body,
            "body_bytes": len(upstream_body),
            "truncated": False,
            "incomplete": False,
            "complete": True,
            "limit_bytes": None,
        }
        assert event["closed_after_reply"] == "upstream reply was not JSON" or (
            content_type == "application/json"
            and event["closed_after_reply"] == "upstream reply was not valid JSON"
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_partial_upstream_reply_retains_known_wire_evidence(tmp_path: Path) -> None:
    upstream_body = b'{"partial":"local"'
    content_type = "application/json; charset=utf-8"

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(upstream_body) + 20))
            self.end_headers()
            self.wfile.write(upstream_body)
            self.close_connection = True

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
        )
        gateway = GatewayService(GatewayState(gateway_config))

        status, body = gateway.handle_chat(raw_request())

        assert status == 502
        assert body["error"]["code"] == "upstream_invalid"
        event = records(tmp_path)[1]
        assert event["upstream_status"] == 200
        assert event["upstream_reply"] == {
            "content_type": content_type,
            "raw_body": {"utf8": upstream_body.decode()},
            "body_bytes": len(upstream_body),
            "truncated": False,
            "incomplete": True,
            "complete": False,
            "limit_bytes": None,
        }
        assert event["client_reply_body"] == {"utf8": json_bytes(body).decode()}
        assert event["charged_cost_microusd"] == 300
        assert event["closed_after_reply"] == "upstream reply ended before its declared length"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_partial_upstream_secret_prefix_is_redacted_at_evidence_boundary(
    tmp_path: Path,
) -> None:
    retained_secret_bytes = len(UPSTREAM_KEY.encode()) // 2
    upstream_body = b"safe-prefix-" + UPSTREAM_KEY.encode()[:retained_secret_bytes]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(upstream_body) + 20))
            self.end_headers()
            self.wfile.write(upstream_body)
            self.close_connection = True

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
        )
        status, _body = GatewayService(GatewayState(gateway_config)).handle_chat(raw_request())

        assert status == 502
        raw_evidence = records(tmp_path)[1]["upstream_reply"]["raw_body"]
        assert raw_evidence["utf8"] == "safe-prefix-<redacted:upstream_key>"
        assert raw_evidence["credential_redactions"] == [
            {
                "credential": "upstream_key",
                "original_start": len(b"safe-prefix-"),
                "original_end": len(upstream_body),
                "replacement": "<redacted:upstream_key>",
                "partial": True,
                "retained_prefix_bytes": retained_secret_bytes,
                "credential_bytes": len(UPSTREAM_KEY.encode()),
            }
        ]
        assert UPSTREAM_KEY[:retained_secret_bytes] not in (
            gateway_config.record_path.read_text(encoding="utf-8")
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_stalled_upstream_reply_retains_partial_wire_evidence(tmp_path: Path) -> None:
    upstream_prefix = b'{"partial":"local"'
    content_type = "application/json; charset=utf-8"

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(upstream_prefix) + 20))
            self.end_headers()
            self.wfile.write(upstream_prefix)
            self.wfile.flush()
            time.sleep(0.2)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
            upstream_timeout_seconds=0.05,
        )
        gateway = GatewayService(GatewayState(gateway_config))

        status, body = gateway.handle_chat(raw_request())

        assert status == 502
        assert body["error"]["code"] == "upstream_invalid"
        event = records(tmp_path)[1]
        assert event["upstream_status"] == 200
        assert event["upstream_reply"] == {
            "content_type": content_type,
            "raw_body": {"utf8": upstream_prefix.decode()},
            "body_bytes": len(upstream_prefix),
            "truncated": False,
            "incomplete": True,
            "complete": False,
            "limit_bytes": None,
        }
        assert event["closed_after_reply"] == "upstream reply read failed before completion"
        assert event["charged_cost_microusd"] == 300
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_upstream_trickle_uses_one_total_deadline_not_per_read_timeout(
    tmp_path: Path,
) -> None:
    upstream_body = b'{"slow":"local-response"}'

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(upstream_body)))
            self.end_headers()
            try:
                for byte in upstream_body:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.03)
            except (BrokenPipeError, ConnectionResetError):
                return

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
            upstream_timeout_seconds=0.08,
        )
        gateway = GatewayService(GatewayState(gateway_config))
        started = time.monotonic()

        status, body = gateway.handle_chat(raw_request())
        elapsed = time.monotonic() - started

        assert status == 502
        assert body["error"]["code"] == "upstream_invalid"
        event = records(tmp_path)[1]
        retained = event["upstream_reply"]["raw_body"]["utf8"].encode()
        assert upstream_body.startswith(retained)
        assert 0 < len(retained) < len(upstream_body)
        assert event["upstream_reply"]["incomplete"] is True
        assert elapsed < 0.2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_upstream_header_trickle_uses_total_deadline_and_retains_known_headers(
    tmp_path: Path,
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            try:
                for byte in b"X-Slow-Header: local-value\r\n\r\n":
                    self.connection.sendall(bytes([byte]))
                    time.sleep(0.03)
            except (BrokenPipeError, ConnectionResetError):
                return

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
            upstream_timeout_seconds=0.08,
        )
        started = time.monotonic()
        status, body = GatewayService(GatewayState(gateway_config)).handle_chat(raw_request())
        elapsed = time.monotonic() - started

        assert status == 502
        assert body["error"]["code"] == "upstream_invalid"
        event = records(tmp_path)[1]
        assert event["upstream_status"] == 200
        assert event["upstream_reply"]["content_type"] == "application/json"
        assert event["upstream_reply"]["raw_body"] == {"utf8": ""}
        assert event["upstream_reply"]["incomplete"] is True
        assert elapsed < 0.25
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_valid_upstream_wire_exchange_is_retained_exactly(tmp_path: Path) -> None:
    upstream_body = json.dumps(completion(), ensure_ascii=False, indent=2).encode()
    content_type = "application/json; charset=utf-8"
    observed: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            observed["body"] = self.rfile.read(int(self.headers["Content-Length"]))
            observed["authorization"] = self.headers["Authorization"]
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(upstream_body)))
            self.end_headers()
            self.wfile.write(upstream_body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        gateway_config = replace(
            config(tmp_path),
            upstream_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
        )
        original_request = json.dumps(request(), ensure_ascii=False, indent=2).encode()
        gateway = GatewayService(GatewayState(gateway_config))

        status, body = gateway.handle_chat(original_request)

        assert status == 200
        assert body == completion()
        assert observed == {
            "body": json_bytes(request()),
            "authorization": f"Bearer {UPSTREAM_KEY}",
        }
        request_event, reply_event = records(tmp_path)
        assert request_event["client_request_body"] == {"utf8": original_request.decode()}
        assert request_event["upstream_request_body"] == {"utf8": observed["body"].decode()}
        assert reply_event["upstream_status"] == 200
        assert reply_event["upstream_reply"] == decoded_upstream_record(
            completion(),
            raw=upstream_body,
            content_type=content_type,
        )
        assert reply_event["client_status"] == 200
        assert reply_event["client_reply_body"] == {"utf8": json_bytes(completion()).decode()}
        recorded = gateway_config.record_path.read_text(encoding="utf-8")
        assert CLIENT_TOKEN not in recorded
        assert UPSTREAM_KEY not in recorded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_deadline_before_request_never_reaches_upstream(tmp_path: Path) -> None:
    clock = Clock()
    upstream = FakeUpstream()
    gateway, state = service(tmp_path, upstream, seconds=10, clock=clock)
    clock.now += 11

    status, body = gateway.handle_chat(raw_request())

    assert status == 429
    assert body["error"]["code"] == "time_limit_reached"
    assert upstream.calls == []
    assert state.closed_reason == "the run time limit was reached"


def test_deadline_during_upstream_records_reply_but_releases_no_model_text(tmp_path: Path) -> None:
    clock = Clock()
    upstream = FakeUpstream(clock=clock)
    gateway, state = service(tmp_path, upstream, seconds=10, clock=clock)

    status, body = gateway.handle_chat(raw_request())

    assert status == 429
    assert body["error"]["code"] == "time_limit_reached"
    event = records(tmp_path)[1]
    assert event["upstream_reply"] == decoded_upstream_record(completion())
    assert event["client_reply"] == body
    assert state.spent_microusd == 300


def test_concurrent_reservations_cannot_exceed_cap(tmp_path: Path) -> None:
    entered = threading.Event()
    release = threading.Event()
    calls: list[dict[str, Any]] = []

    def blocking_upstream(payload: dict[str, Any], _timeout: float) -> tuple[int, dict[str, Any]]:
        calls.append(payload)
        entered.set()
        assert release.wait(timeout=5)
        return 200, completion()

    gateway_config = config(tmp_path, cap=300, reservation=300)
    gateway = GatewayService(GatewayState(gateway_config), blocking_upstream)
    first_result: list[tuple[int, dict[str, Any]]] = []
    thread = threading.Thread(target=lambda: first_result.append(gateway.handle_chat(raw_request())))
    thread.start()
    assert entered.wait(timeout=5)

    second_status, second = gateway.handle_chat(raw_request())
    release.set()
    thread.join(timeout=5)

    assert second_status == 429
    assert second["error"]["code"] == "spend_cap_reached"
    assert first_result[0][0] == 429
    assert first_result[0][1]["error"]["code"] == "gateway_closed"
    assert len(calls) == 1


def test_concurrent_success_is_suppressed_after_another_reply_closes_gateway(
    tmp_path: Path,
) -> None:
    bad_entered = threading.Event()
    good_entered = threading.Event()
    release_bad = threading.Event()
    release_good = threading.Event()
    call_lock = threading.Lock()
    call_count = 0

    def ordered_upstream(_payload: dict[str, Any], _timeout: float) -> tuple[int, dict[str, Any]]:
        nonlocal call_count
        with call_lock:
            call_index = call_count
            call_count += 1
        if call_index == 0:
            bad_entered.set()
            assert release_bad.wait(timeout=5)
            return 200, completion(cost=301)
        good_entered.set()
        assert release_good.wait(timeout=5)
        return 200, completion(cost=100)

    gateway_config = config(tmp_path, cap=600, reservation=300)
    state = GatewayState(gateway_config)
    gateway = GatewayService(state, ordered_upstream)
    first_result: list[tuple[int, dict[str, Any]]] = []
    second_result: list[tuple[int, dict[str, Any]]] = []
    first_thread = threading.Thread(target=lambda: first_result.append(gateway.handle_chat(raw_request())))
    second_thread = threading.Thread(target=lambda: second_result.append(gateway.handle_chat(raw_request())))
    first_thread.start()
    assert bad_entered.wait(timeout=5)
    second_thread.start()
    assert good_entered.wait(timeout=5)

    release_bad.set()
    first_thread.join(timeout=5)
    assert first_result[0][0] == 502
    release_good.set()
    second_thread.join(timeout=5)

    assert second_result[0][0] == 429
    assert second_result[0][1]["error"]["code"] == "gateway_closed"
    assert "Canned local reply." not in json.dumps(second_result[0][1])
    assert state.spent_microusd == 600
    reply_events = [event for event in records(tmp_path) if event["event"] == "gateway.reply"]
    assert [event["client_status"] for event in reply_events] == [502, 429]
    assert reply_events[0]["closed_after_reply"] == reply_events[1]["closed_after_reply"]
    assert reply_events[1]["upstream_reply"] == decoded_upstream_record(completion())
    assert reply_events[1]["client_reply_body"] == {"utf8": json_bytes(second_result[0][1]).decode()}
    restarted_state = GatewayState(gateway_config)
    assert restarted_state.spent_microusd == 600
    assert restarted_state.closed_reason == reply_events[0]["closed_after_reply"]


class BrokenRecorder:
    def append(self, _event: dict[str, Any]) -> None:
        raise OSError("fixture cannot write")


def test_record_failure_prevents_upstream_call(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    state = GatewayState(config(tmp_path), recorder=BrokenRecorder())  # type: ignore[arg-type]
    gateway = GatewayService(state, upstream)

    status, body = gateway.handle_chat(raw_request())

    assert status == 503
    assert body["error"]["code"] == "gateway_closed"
    assert upstream.calls == []
    assert state.closed_reason == "the gateway record could not be written"


def test_record_event_cap_closes_durably_before_unrecorded_upstream_call(
    tmp_path: Path,
) -> None:
    upstream = FakeUpstream()
    gateway_config = replace(config(tmp_path), max_record_events=3)
    gateway = GatewayService(GatewayState(gateway_config), upstream)
    assert gateway.handle_chat(raw_request())[0] == 200

    status, body = gateway.handle_chat(raw_request())

    assert status == 503
    assert body["error"]["code"] == "gateway_closed"
    assert len(upstream.calls) == 1
    events = records(tmp_path)
    assert len(events) == 3
    assert events[-1]["event"] == "gateway.record_limit"
    assert gateway_config.record_path.stat().st_size <= gateway_config.max_record_bytes
    restarted = GatewayState(gateway_config)
    assert restarted.spent_microusd == 300
    assert restarted.closed_reason == "the gateway record limit was reached"


def test_record_byte_cap_refuses_unrecorded_reply_and_persists_marker(
    tmp_path: Path,
) -> None:
    upstream = FakeUpstream()
    gateway_config = replace(
        config(tmp_path),
        max_body_bytes=4_096,
        max_record_bytes=2_048,
    )
    gateway = GatewayService(GatewayState(gateway_config), upstream)

    status, body = gateway.handle_chat(b"{" + b"x" * 2_000)

    assert status == 503
    assert body["error"]["code"] == "gateway_closed"
    assert upstream.calls == []
    events = records(tmp_path)
    assert [event["event"] for event in events] == ["gateway.record_limit"]
    assert gateway_config.record_path.stat().st_size <= gateway_config.max_record_bytes
    assert GatewayState(gateway_config).closed_reason == ("the gateway record limit was reached")


@pytest.mark.parametrize("kind", ["bytes", "events"])
def test_recovery_rejects_oversized_or_too_many_record_entries(
    tmp_path: Path,
    kind: str,
) -> None:
    gateway_config = replace(
        config(tmp_path),
        max_record_bytes=2_048,
        max_record_events=3,
    )
    if kind == "bytes":
        gateway_config.record_path.write_bytes(b"x" * 2_049)
    else:
        gateway_config.record_path.write_text("{}\n" * 4, encoding="utf-8")

    recovered = GatewayState(gateway_config)

    assert recovered.spent_microusd == gateway_config.max_spend_microusd
    assert recovered.closed_reason == "the gateway ledger could not be recovered"


def test_recovery_rejects_unknown_record_events(tmp_path: Path) -> None:
    gateway_config = config(tmp_path)
    gateway_config.record_path.write_text(
        json.dumps({"event": "gateway.future", "sequence": 1}) + "\n",
        encoding="utf-8",
    )

    recovered = GatewayState(gateway_config)

    assert recovered.spent_microusd == gateway_config.max_spend_microusd
    assert recovered.closed_reason == "the gateway ledger could not be recovered"


def test_http_auth_is_exact_and_models_are_allowlisted(tmp_path: Path) -> None:
    gateway_config = config(tmp_path)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=FakeUpstream())
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("GET", "/v1/models", headers={"Authorization": f"Bearer {CLIENT_TOKEN}"})
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 200
        assert [item["id"] for item in body["data"]] == [MODEL]
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("GET", "/v1/models", headers={"Authorization": f"Bearer {CLIENT_TOKEN} "})
        response = connection.getresponse()
        assert response.status == 401
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request(
            "GET",
            f"/v1/models?credential={CLIENT_TOKEN}",
            headers={"Authorization": f"Bearer {CLIENT_TOKEN}"},
        )
        response = connection.getresponse()
        assert response.status == 404
        connection.close()

        events = records(tmp_path)
        assert events[-2]["client_status"] == 401
        assert events[-2]["client_reply"]["error"]["code"] == "unauthorized"
        assert events[-2]["client_reply_body"] == {"utf8": json_bytes(events[-2]["client_reply"]).decode()}
        assert events[-1]["endpoint"] == "/v1/models"
        assert events[-1]["client_request"] == {"query_present": True, "request": None}
        assert CLIENT_TOKEN not in json.dumps(events)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    ("extra_headers", "raw", "code"),
    [
        ({"Content-Type": "text/plain"}, b"bounded local text", "unsupported_media_type"),
        (
            {"Content-Type": "application/json", "Content-Encoding": "gzip"},
            b"\xff\x00bounded compressed bytes",
            "unsupported_encoding",
        ),
    ],
)
def test_bounded_http_protocol_refusal_records_exact_request_body(
    tmp_path: Path,
    extra_headers: dict[str, str],
    raw: bytes,
    code: str,
) -> None:
    upstream = FakeUpstream()
    gateway_config = config(tmp_path)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        headers = {"Authorization": f"Bearer {CLIENT_TOKEN}", **extra_headers}
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("POST", "/v1/chat/completions", body=raw, headers=headers)
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()

        assert response.status == 415
        assert body["error"]["code"] == code
        assert upstream.calls == []
        event = records(tmp_path)[0]
        expected_raw = (
            {"utf8": raw.decode()}
            if code == "unsupported_media_type"
            else {"base64": base64.b64encode(raw).decode("ascii")}
        )
        assert event["client_request_body"] == expected_raw
        assert event["client_reply_body"] == {"utf8": json_bytes(body).decode()}
        recorded = gateway_config.record_path.read_text(encoding="utf-8")
        assert CLIENT_TOKEN not in recorded
        assert UPSTREAM_KEY not in recorded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_unknown_post_endpoint_records_bounded_body_before_refusal(
    tmp_path: Path,
) -> None:
    upstream = FakeUpstream()
    gateway_config = config(tmp_path)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        raw = b"bounded unknown endpoint body"
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("POST", "/unknown", body=raw)
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()

        assert response.status == 404
        assert body["error"]["code"] == "not_found"
        assert upstream.calls == []
        event = records(tmp_path)[0]
        assert event["endpoint"] == "/unknown"
        assert event["client_request_body"] == {"utf8": raw.decode()}
        assert event["client_request_declared_body_bytes"] == len(raw)
        assert event["client_request_body_truncated"] is False
        assert event["client_request_body_complete"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_oversized_post_records_only_bounded_prefix_with_truncation(
    tmp_path: Path,
) -> None:
    upstream = FakeUpstream()
    gateway_config = replace(config(tmp_path), max_body_bytes=16)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        raw = b"0123456789abcdef-oversized-tail"  # pragma: allowlist secret
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("POST", "/v1/chat/completions", body=raw)
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()

        assert response.status == 413
        assert body["error"]["code"] == "request_too_large"
        assert upstream.calls == []
        event = records(tmp_path)[0]
        assert event["client_request_body"] == {"utf8": raw[:16].decode()}
        assert event["client_request_body_bytes"] == 16
        assert event["client_request_declared_body_bytes"] == len(raw)
        assert event["client_request_body_truncated"] is True
        assert event["client_request_body_complete"] is False
        assert event["client_request"] == {
            "declared_body_bytes": len(raw),
            "retained_body_bytes": 16,
            "prefix_read_error": None,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_oversized_client_secret_prefix_is_redacted_at_record_boundary(
    tmp_path: Path,
) -> None:
    retained_secret_bytes = len(CLIENT_TOKEN.encode()) // 2
    retained = b"safe-prefix-" + CLIENT_TOKEN.encode()[:retained_secret_bytes]
    raw = retained + CLIENT_TOKEN.encode()[retained_secret_bytes:] + b"-tail"
    upstream = FakeUpstream()
    gateway_config = replace(config(tmp_path), max_body_bytes=len(retained))
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_port,
            timeout=5,
        )
        connection.request("POST", "/v1/chat/completions", body=raw)
        response = connection.getresponse()
        response.read()
        connection.close()

        assert response.status == 413
        raw_evidence = records(tmp_path)[0]["client_request_body"]
        assert raw_evidence["utf8"] == "safe-prefix-<redacted:client_token>"
        assert raw_evidence["credential_redactions"][0] == {
            "credential": "client_token",
            "original_start": len(b"safe-prefix-"),
            "original_end": len(retained),
            "replacement": "<redacted:client_token>",
            "partial": True,
            "retained_prefix_bytes": retained_secret_bytes,
            "credential_bytes": len(CLIENT_TOKEN.encode()),
        }
        assert CLIENT_TOKEN[:retained_secret_bytes] not in (
            gateway_config.record_path.read_text(encoding="utf-8")
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_bounded_unauthorized_post_records_exact_request_body(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway_config = config(tmp_path)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        raw = raw_request()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=raw,
            headers={
                "Authorization": "Bearer wrong-throwaway-token",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()

        assert response.status == 401
        assert body["error"]["code"] == "unauthorized"
        assert upstream.calls == []
        event = records(tmp_path)[0]
        assert event["client_request_body"] == {"utf8": raw.decode()}
        assert event["client_reply_body"] == {"utf8": json_bytes(body).decode()}
        recorded = gateway_config.record_path.read_text(encoding="utf-8")
        assert "wrong-throwaway-token" not in recorded
        assert CLIENT_TOKEN not in recorded
        assert UPSTREAM_KEY not in recorded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_stalled_bounded_client_body_is_timed_out_and_retained(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway_config = replace(config(tmp_path), upstream_timeout_seconds=0.05)
    server = make_server(("127.0.0.1", 0), gateway_config, upstream=upstream)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    client = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
    try:
        partial = b'{"model":'
        declared_length = len(partial) + 20
        headers = (
            "POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{server.server_port}\r\n"
            f"Authorization: Bearer {CLIENT_TOKEN}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {declared_length}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        client.sendall(headers + partial)
        response = bytearray()
        while True:
            chunk = client.recv(65_536)
            if not chunk:
                break
            response.extend(chunk)

        assert b" 408 " in response
        assert b"request_read_timeout" in response
        assert upstream.calls == []
        event = records(tmp_path)[0]
        assert event["client_request_body"] == {"utf8": partial.decode()}
        assert event["client_request"] == {
            "declared_body_bytes": declared_length,
            "received_body_bytes": len(partial),
        }
        assert event["client_status"] == 408
        assert event["code"] == "request_read_timeout"
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_slow_client_headers_cannot_outlive_total_request_deadline(
    tmp_path: Path,
) -> None:
    gateway_config = replace(config(tmp_path), upstream_timeout_seconds=0.08)
    server = make_server(
        ("127.0.0.1", 0),
        gateway_config,
        upstream=FakeUpstream(),
    )
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    client = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
    started = time.monotonic()
    try:
        for byte in b"POST /v1/chat/completions HTTP/1.1\r\n":
            try:
                client.sendall(bytes([byte]))
            except (BrokenPipeError, ConnectionResetError):
                break
            time.sleep(0.03)
        try:
            response = client.recv(1)
        except ConnectionResetError:
            response = b""
        elapsed = time.monotonic() - started

        assert response == b""
        assert elapsed < 0.3
        assert not gateway_config.record_path.exists()
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_canned_stub_reports_local_cost_and_records_no_credential(tmp_path: Path) -> None:
    stub = CannedStub(StubConfig(UPSTREAM_KEY, 17, tmp_path / "stub.ndjson"))

    reply = stub.complete(request())

    assert reply["usage"]["cost_microusd"] == 17
    assert reply["model"] == MODEL
    recorded = (tmp_path / "stub.ndjson").read_text(encoding="utf-8")
    assert UPSTREAM_KEY not in recorded
    assert "Canned local reply." in recorded
