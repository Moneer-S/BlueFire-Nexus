from __future__ import annotations

import base64
import http.client
import json
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from bluefire_lab.box.gateway import (
    GatewayConfig,
    GatewayService,
    GatewayState,
    ModelLimit,
    make_server,
)
from bluefire_lab.box.stub import CannedStub, StubConfig

MODEL = "canned-model"
CLIENT_TOKEN = "unit-client-credential"
UPSTREAM_KEY = "unit-upstream-credential"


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
        upstream_url="http://canned-upstream.invalid:8081/v1/chat/completions",
        upstream_key=UPSTREAM_KEY,
        models={MODEL: ModelLimit(max_request_cost_microusd=reservation, max_output_tokens=128)},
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
    assert state.spent_microusd == 100
    assert upstream.calls[0][0] == request()
    assert 0 < upstream.calls[0][1] <= 30
    events = records(tmp_path)
    assert [event["event"] for event in events] == ["gateway.request", "gateway.reply"]
    assert events[0]["client_request"] == request()
    assert events[0]["upstream_request"] == request()
    assert events[1]["upstream_reply"] == completion()
    assert events[1]["client_reply"] == completion()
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


def test_provider_online_model_variant_is_invalid_configuration(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="online model"):
        GatewayConfig(
            client_token=CLIENT_TOKEN,
            upstream_url="http://canned-upstream.invalid:8081/v1/chat/completions",
            upstream_key=UPSTREAM_KEY,
            models={"canned-model:online": ModelLimit(300, 128)},
            max_spend_microusd=1_000,
            deadline_unix=time.time() + 60,
            record_path=tmp_path / "gateway.ndjson",
        )


def test_client_and_upstream_credentials_must_differ(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must differ"):
        GatewayConfig(
            client_token=CLIENT_TOKEN,
            upstream_url="http://canned-upstream.invalid:8081/v1/chat/completions",
            upstream_key=CLIENT_TOKEN,
            models={MODEL: ModelLimit(300, 128)},
            max_spend_microusd=1_000,
            deadline_unix=time.time() + 60,
            record_path=tmp_path / "gateway.ndjson",
        )


def test_local_function_tool_is_forwarded(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    gateway, _state = service(tmp_path, upstream)
    tools = [
        {
            "type": "function",
            "function": {
                "name": "read_local_result",
                "description": "Read a result already held by the boxed client.",
                "parameters": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"],
                },
            },
        }
    ]

    status, _reply = gateway.handle_chat(
        raw_request(tools=tools, tool_choice={"type": "function", "function": {"name": "read_local_result"}})
    )

    assert status == 200
    assert upstream.calls[0][0]["tools"] == tools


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
    assert event["client_status"] == status
    assert event["client_reply"] == body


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
    gateway, state = service(tmp_path, upstream, cap=300, reservation=300)

    first_status, _first = gateway.handle_chat(raw_request())
    second_status, second = gateway.handle_chat(raw_request())
    third_status, third = gateway.handle_chat(raw_request())

    assert first_status == 200
    assert second_status == 429
    assert second["error"]["code"] == "spend_cap_reached"
    assert third_status == 429
    assert third["error"]["code"] == "gateway_closed"
    assert len(upstream.calls) == 1
    assert state.spent_microusd == 100


@pytest.mark.parametrize("kind", ["missing", "negative", "too_high"])
def test_unaccountable_usage_consumes_reservation_and_latches_closed(tmp_path: Path, kind: str) -> None:
    def mutate(reply: dict[str, Any]) -> None:
        if kind == "missing":
            reply.pop("usage")
        elif kind == "negative":
            reply["usage"]["cost_microusd"] = -1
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
    assert state.spent_microusd == (301 if kind == "too_high" else 300)
    assert state.closed_reason is not None


def test_restart_recovers_spend_instead_of_resetting_budget(tmp_path: Path) -> None:
    gateway_config = config(tmp_path, cap=300, reservation=300)
    first_upstream = FakeUpstream(cost=100)
    first = GatewayService(GatewayState(gateway_config), first_upstream)
    assert first.handle_chat(raw_request())[0] == 200

    restarted_upstream = FakeUpstream(cost=100)
    restarted_state = GatewayState(gateway_config)
    restarted = GatewayService(restarted_state, restarted_upstream)
    status, body = restarted.handle_chat(raw_request())

    assert restarted_state.spent_microusd == 100
    assert status == 429
    assert body["error"]["code"] == "spend_cap_reached"
    assert restarted_upstream.calls == []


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
            "not JSON — local fixture".encode(),
            {"utf8": "not JSON — local fixture"},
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
        }
        assert event["closed_after_reply"] == "upstream reply was not JSON" or (
            content_type == "application/json"
            and event["closed_after_reply"] == "upstream reply was not valid JSON"
        )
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
    assert event["upstream_reply"] == completion()
    assert event["client_reply"] == body
    assert state.spent_microusd == 100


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
    assert first_result[0][0] == 200
    assert len(calls) == 1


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
        assert events[-1]["endpoint"] == "/v1/models"
        assert events[-1]["client_request"] == {"query_present": True, "request": None}
        assert CLIENT_TOKEN not in json.dumps(events)
    finally:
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
