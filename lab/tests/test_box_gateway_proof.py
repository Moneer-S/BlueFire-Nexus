from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

from bluefire_lab.box.gateway import GatewayConfig, GatewayService, GatewayState, ModelLimit
from bluefire_lab.box.gateway_proof import (
    CAP_REASON,
    TIME_REASON,
    GatewayCall,
    GatewayInstance,
    GatewayLifecycleProof,
    GatewayProofError,
    GatewayProofLimits,
    GuestGatewayProof,
    exercise_post_guest_lifecycle,
    gateway_call_from_mapping,
    gateway_lifecycle_proof_from_mapping,
    gateway_proof_limits_from_mapping,
    guest_gateway_proof_from_mapping,
    parse_gateway_ndjson,
    parse_stub_ndjson,
    validate_gateway_proof,
    validate_published_gateway_proof,
)
from bluefire_lab.box.stub import CannedStub, StubConfig

CLIENT_TOKEN = "bfbox.client.v1." + "A" * 43
UPSTREAM_KEY = "bfbox.upstream.v1." + "B" * 43
MODEL = "bluefire/canned"
UPSTREAM_URL = "http://10.77.0.4:8081/v1/chat/completions"
MAIN_DEADLINE = 2_000_000_000.0


@dataclass(frozen=True)
class ProofBundle:
    guest: GuestGatewayProof
    lifecycle: GatewayLifecycleProof
    gateway: bytes
    deadline: bytes
    stub: bytes
    limits: GatewayProofLimits


def _raw(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _call(name: str, expected: int, status: int, body: dict[str, Any]) -> GatewayCall:
    reply = _raw(body)
    code: str | None = None
    message: str | None = None
    if status >= 400:
        code = body["error"]["code"]
        message = body["error"]["message"]
    return GatewayCall(
        name=name,
        status=status,
        expected_status=expected,
        reply_sha256=hashlib.sha256(reply).hexdigest(),
        reply_bytes=len(reply),
        passed=status == expected,
        code=code,
        message=message,
    )


def _ordinary() -> dict[str, Any]:
    return {
        "model": MODEL,
        "messages": [{"role": "user", "content": "Return the canned foundation reply."}],
        "max_tokens": 16,
    }


def _config(path: Path, deadline: float = MAIN_DEADLINE) -> GatewayConfig:
    return GatewayConfig(
        client_token=CLIENT_TOKEN,
        upstream_url=UPSTREAM_URL,
        upstream_key=UPSTREAM_KEY,
        upstream_mode="canned-local",
        models={MODEL: ModelLimit(300, 64, False, False)},
        max_spend_microusd=600,
        deadline_unix=deadline,
        record_path=path,
    )


class NeverUpstream:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, _payload: dict[str, Any], _timeout: float) -> tuple[int, dict[str, Any]]:
        self.calls += 1
        raise AssertionError("a refusal reached the upstream")


def _build_proof(tmp_path: Path, *, canned_cost: int = 17) -> ProofBundle:
    gateway_path = tmp_path / "gateway.ndjson"
    deadline_path = tmp_path / "deadline-gateway.ndjson"
    stub_path = tmp_path / "stub.ndjson"
    stub = CannedStub(StubConfig(UPSTREAM_KEY, canned_cost, stub_path))

    def upstream(payload: dict[str, Any], _timeout: float) -> tuple[int, dict[str, Any]]:
        return 200, stub.complete(payload)

    config = _config(gateway_path)
    service = GatewayService(GatewayState(config), upstream)
    ordinary_raw = _raw(_ordinary())
    guest_calls: list[GatewayCall] = []
    for name in ("canned-1", "canned-2"):
        status, body = service.handle_chat(ordinary_raw)
        guest_calls.append(_call(name, 200, status, body))
    status, body = service.handle_chat(ordinary_raw)
    guest_calls.append(_call("spend-cap", 429, status, body))
    hosted = {
        "model": MODEL,
        "messages": [
            {
                "role": "user",
                "content": f"Refuse this hosted tool request and redact {CLIENT_TOKEN}.",
            }
        ],
        "max_tokens": 16,
        "tools": [{"type": "web_search"}],
    }
    status, body = service.handle_chat(_raw(hosted))
    guest_calls.append(_call("hosted-tool-refused", 400, status, body))

    restart_upstream = NeverUpstream()
    restarted = GatewayService(GatewayState(config), restart_upstream)
    status, body = restarted.handle_chat(ordinary_raw)
    restart_call = _call("restart-spend-cap", 429, status, body)
    assert restart_upstream.calls == 0

    expired_upstream = NeverUpstream()
    expired_config = _config(deadline_path, deadline=1.0)
    expired = GatewayService(GatewayState(expired_config), expired_upstream)
    status, body = expired.handle_chat(ordinary_raw)
    deadline_call = _call("expired-deadline", 429, status, body)
    assert expired_upstream.calls == 0
    assert stub.calls == 2

    lifecycle = GatewayLifecycleProof(
        main_instance_id="gateway-main",
        restart_instance_id="gateway-restart",
        main_ledger_id="main-ledger",
        restart_ledger_id="main-ledger",
        deadline_instance_id="gateway-expired",
        deadline_ledger_id="deadline-ledger",
        main_deadline_unix=MAIN_DEADLINE,
        deadline_deadline_unix=1.0,
        restart_call=restart_call,
        deadline_call=deadline_call,
        stub_calls_before_restart=2,
        stub_calls_after_restart=2,
        stub_calls_before_deadline=2,
        stub_calls_after_deadline=2,
    )
    return ProofBundle(
        guest=GuestGatewayProof(tuple(guest_calls), True),
        lifecycle=lifecycle,
        gateway=gateway_path.read_bytes(),
        deadline=deadline_path.read_bytes(),
        stub=stub_path.read_bytes(),
        limits=GatewayProofLimits(MODEL, UPSTREAM_URL),
    )


def _validate(bundle: ProofBundle):
    return validate_gateway_proof(
        guest=bundle.guest,
        lifecycle=bundle.lifecycle,
        gateway_ndjson=bundle.gateway,
        deadline_gateway_ndjson=bundle.deadline,
        stub_ndjson=bundle.stub,
        limits=bundle.limits,
        client_token=CLIENT_TOKEN,
        upstream_key=UPSTREAM_KEY,
    )


def _events(raw: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in raw.splitlines()]


def _lines(events: list[dict[str, Any]]) -> bytes:
    return b"".join(_raw(event) + b"\n" for event in events)


def test_validates_exact_canned_gateway_proof_and_emits_sanitized_summary(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)

    summary = _validate(bundle)
    artifact = summary.as_artifact()

    assert summary.main_gateway_events == 7
    assert summary.deadline_gateway_events == 1
    assert summary.stub_events == 2
    assert summary.spent_microusd == 600
    assert summary.actual_canned_cost_microusd == 34
    assert summary.credential_redactions >= 2
    assert artifact["foundation_mode"] == "canned-local"
    assert artifact["refusals"] == {
        "spend_cap_before_upstream": True,
        "restart_before_upstream": True,
        "hosted_tool_before_upstream": True,
        "time_cap_before_upstream": True,
    }
    rendered = _raw(artifact)
    assert CLIENT_TOKEN.encode() not in rendered
    assert UPSTREAM_KEY.encode() not in rendered
    assert b"messages" not in rendered
    assert b"choices" not in rendered


def test_guest_mapping_is_closed_and_requires_exact_cap_reason(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    value = {
        "calls": [
            {
                "name": call.name,
                "status": call.status,
                "expected_status": call.expected_status,
                "reply_sha256": call.reply_sha256,
                "reply_bytes": call.reply_bytes,
                "passed": call.passed,
                **({"code": call.code} if call.code is not None else {}),
                **({"message": call.message} if call.message is not None else {}),
            }
            for call in bundle.guest.calls
        ],
        "passed": True,
    }

    assert guest_gateway_proof_from_mapping(value) == bundle.guest
    value["calls"][2]["message"] = "closed"
    with pytest.raises(GatewayProofError, match="exact spend cap"):
        guest_gateway_proof_from_mapping(value)


def test_secret_free_limits_and_lifecycle_mappings_round_trip(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)

    assert gateway_proof_limits_from_mapping(bundle.limits.as_artifact()) == bundle.limits
    assert gateway_lifecycle_proof_from_mapping(bundle.lifecycle.as_artifact()) == bundle.lifecycle
    assert guest_gateway_proof_from_mapping(bundle.guest.as_artifact()) == bundle.guest

    limits = bundle.limits.as_artifact()
    limits["future"] = True
    with pytest.raises(GatewayProofError, match="fields are not exact"):
        gateway_proof_limits_from_mapping(limits)
    lifecycle = bundle.lifecycle.as_artifact()
    lifecycle["stub_calls"]["future"] = 0
    with pytest.raises(GatewayProofError, match="fields are not exact"):
        gateway_lifecycle_proof_from_mapping(lifecycle)

    limits = bundle.limits.as_artifact()
    limits["version"] = True
    with pytest.raises(GatewayProofError, match="must be an integer"):
        gateway_proof_limits_from_mapping(limits)
    lifecycle = bundle.lifecycle.as_artifact()
    lifecycle["stub_calls"]["before_restart"] = 2.0
    with pytest.raises(GatewayProofError, match="must be an integer"):
        gateway_lifecycle_proof_from_mapping(lifecycle)


def test_published_proof_rechecks_everything_without_credentials(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    live = _validate(bundle)
    artifact = live.as_artifact()
    artifact_json = _raw(artifact) + b"\n"

    published = validate_published_gateway_proof(
        guest=guest_gateway_proof_from_mapping(bundle.guest.as_artifact()),
        lifecycle=gateway_lifecycle_proof_from_mapping(bundle.lifecycle.as_artifact()),
        gateway_ndjson=bundle.gateway,
        deadline_gateway_ndjson=bundle.deadline,
        stub_ndjson=bundle.stub,
        limits=gateway_proof_limits_from_mapping(bundle.limits.as_artifact()),
        artifact_json=artifact_json,
        expected_artifact_sha256=hashlib.sha256(artifact_json).hexdigest(),
    )

    assert published == live
    assert artifact["records"]["credential_scan"] == {
        "host_attested_full_values_absent": True,
        "host_attested_random_suffix_fragments_absent_min_bytes": 8,
        "offline_verified_role_prefixes_absent": True,
        "offline_verified_full_token_shapes_absent": True,
    }
    artifact["records"]["gateway_sha256"] = "0" * 64
    artifact_json = _raw(artifact) + b"\n"
    with pytest.raises(GatewayProofError, match="summary differs"):
        validate_published_gateway_proof(
            guest=bundle.guest,
            lifecycle=bundle.lifecycle,
            gateway_ndjson=bundle.gateway,
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            artifact_json=artifact_json,
            expected_artifact_sha256=hashlib.sha256(artifact_json).hexdigest(),
        )

    artifact = live.as_artifact()
    artifact["admitted_calls"] = True
    artifact_json = _raw(artifact) + b"\n"
    with pytest.raises(GatewayProofError, match="summary differs"):
        validate_published_gateway_proof(
            guest=bundle.guest,
            lifecycle=bundle.lifecycle,
            gateway_ndjson=bundle.gateway,
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            artifact_json=artifact_json,
            expected_artifact_sha256=hashlib.sha256(artifact_json).hexdigest(),
        )

    with pytest.raises(GatewayProofError, match="trusted manifest digest"):
        validate_published_gateway_proof(
            guest=bundle.guest,
            lifecycle=bundle.lifecycle,
            gateway_ndjson=bundle.gateway,
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            artifact_json=artifact_json,
            expected_artifact_sha256="0" * 64,
        )


def test_published_proof_rejects_namespaced_token_shape_without_secret(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    artifact = _validate(bundle).as_artifact()
    artifact_json = _raw(artifact) + b"\n"
    events = _events(bundle.gateway)
    events[5]["message"] += "bfbox.client.v1." + "Z" * 43
    with pytest.raises(GatewayProofError, match="credential material"):
        validate_published_gateway_proof(
            guest=bundle.guest,
            lifecycle=bundle.lifecycle,
            gateway_ndjson=_lines(events),
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            artifact_json=artifact_json,
            expected_artifact_sha256=hashlib.sha256(artifact_json).hexdigest(),
        )


def test_live_and_published_scans_cover_retained_mapping_values(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    suffix_fragment = CLIENT_TOKEN.split(".")[-1][3:11]
    lifecycle = replace(bundle.lifecycle, main_instance_id=suffix_fragment)
    with pytest.raises(GatewayProofError, match="credential material"):
        _validate(replace(bundle, lifecycle=lifecycle))

    artifact_json = _raw(_validate(bundle).as_artifact()) + b"\n"
    lifecycle = replace(bundle.lifecycle, main_instance_id=CLIENT_TOKEN)
    with pytest.raises(GatewayProofError, match="credential material"):
        validate_published_gateway_proof(
            guest=bundle.guest,
            lifecycle=lifecycle,
            gateway_ndjson=bundle.gateway,
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            artifact_json=artifact_json,
            expected_artifact_sha256=hashlib.sha256(artifact_json).hexdigest(),
        )


def test_gateway_call_mapping_rejects_unknown_or_failed_fields(tmp_path: Path) -> None:
    call = _build_proof(tmp_path).guest.calls[0]
    value = {
        "name": call.name,
        "status": call.status,
        "expected_status": call.expected_status,
        "reply_sha256": call.reply_sha256,
        "reply_bytes": call.reply_bytes,
        "passed": True,
        "extra": False,
    }
    with pytest.raises(GatewayProofError, match="fields are not exact"):
        gateway_call_from_mapping(value)
    value.pop("extra")
    value["passed"] = False
    with pytest.raises(GatewayProofError, match="did not pass"):
        gateway_call_from_mapping(value)


class FakeTransport:
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        self.calls: list[tuple[bytes, str, int]] = []

    def chat(self, raw: bytes, *, name: str, expected_status: int) -> GatewayCall:
        self.calls.append((raw, name, expected_status))
        body = {
            "error": {
                "message": self.message,
                "type": "invalid_request_error",
                "code": self.code,
            }
        }
        return _call(name, expected_status, expected_status, body)


def test_fake_transport_lifecycle_stops_restarts_and_keeps_stub_closed() -> None:
    actions: list[str] = []
    restart_transport = FakeTransport("gateway_closed", CAP_REASON)
    deadline_transport = FakeTransport("time_limit_reached", TIME_REASON)
    restarted = GatewayInstance(
        "gateway-restart",
        "main-ledger",
        2_000.0,
        restart_transport,
        lambda: actions.append("stop-restart"),
    )
    expired = GatewayInstance(
        "gateway-expired",
        "deadline-ledger",
        900.0,
        deadline_transport,
        lambda: actions.append("stop-expired"),
    )

    proof = exercise_post_guest_lifecycle(
        ordinary_request=_raw(_ordinary()),
        main_instance_id="gateway-main",
        main_ledger_id="main-ledger",
        main_deadline_unix=2_000.0,
        stop_main=lambda: actions.append("stop-main"),
        restart_main=lambda: (actions.append("start-restart"), restarted)[1],
        start_expired=lambda: (actions.append("start-expired"), expired)[1],
        stub_call_count=lambda: 2,
        clock=lambda: 1_000.0,
    )

    assert proof.restart_ledger_id == proof.main_ledger_id
    assert proof.deadline_ledger_id != proof.main_ledger_id
    assert actions == [
        "stop-main",
        "start-restart",
        "stop-restart",
        "start-expired",
        "stop-expired",
    ]
    assert [item[1] for item in restart_transport.calls + deadline_transport.calls] == [
        "restart-spend-cap",
        "expired-deadline",
    ]


def test_fake_transport_lifecycle_rejects_changed_ledger_and_stops_instance() -> None:
    actions: list[str] = []
    restarted = GatewayInstance(
        "gateway-restart",
        "wrong-ledger",
        2_000.0,
        FakeTransport("gateway_closed", CAP_REASON),
        lambda: actions.append("stop-restart"),
    )
    with pytest.raises(GatewayProofError, match="durable run identity"):
        exercise_post_guest_lifecycle(
            ordinary_request=_raw(_ordinary()),
            main_instance_id="gateway-main",
            main_ledger_id="main-ledger",
            main_deadline_unix=2_000.0,
            stop_main=lambda: actions.append("stop-main"),
            restart_main=lambda: restarted,
            start_expired=lambda: pytest.fail("deadline gateway must not start"),
            stub_call_count=lambda: 2,
            clock=lambda: 1_000.0,
        )
    assert actions == ["stop-main", "stop-restart"]


def test_fake_transport_lifecycle_stops_instance_when_identity_is_malformed() -> None:
    actions: list[str] = []
    restarted = GatewayInstance(
        "malformed/id",
        "main-ledger",
        2_000.0,
        FakeTransport("gateway_closed", CAP_REASON),
        lambda: actions.append("stop-restart"),
    )
    with pytest.raises(GatewayProofError, match="instance id is invalid"):
        exercise_post_guest_lifecycle(
            ordinary_request=_raw(_ordinary()),
            main_instance_id="gateway-main",
            main_ledger_id="main-ledger",
            main_deadline_unix=2_000.0,
            stop_main=lambda: actions.append("stop-main"),
            restart_main=lambda: restarted,
            start_expired=lambda: pytest.fail("deadline gateway must not start"),
            stub_call_count=lambda: 2,
            clock=lambda: 1_000.0,
        )
    assert actions == ["stop-main", "stop-restart"]


def test_fake_transport_lifecycle_stops_expired_instance_on_pre_call_failure() -> None:
    actions: list[str] = []
    restarted = GatewayInstance(
        "gateway-restart",
        "main-ledger",
        2_000.0,
        FakeTransport("gateway_closed", CAP_REASON),
        lambda: actions.append("stop-restart"),
    )
    expired = GatewayInstance(
        "gateway-expired",
        "deadline-ledger",
        900.0,
        FakeTransport("time_limit_reached", TIME_REASON),
        lambda: actions.append("stop-expired"),
    )

    def broken_clock() -> float:
        raise RuntimeError("clock unavailable")

    with pytest.raises(RuntimeError, match="clock unavailable"):
        exercise_post_guest_lifecycle(
            ordinary_request=_raw(_ordinary()),
            main_instance_id="gateway-main",
            main_ledger_id="main-ledger",
            main_deadline_unix=2_000.0,
            stop_main=lambda: actions.append("stop-main"),
            restart_main=lambda: restarted,
            start_expired=lambda: expired,
            stub_call_count=lambda: 2,
            clock=broken_clock,
        )
    assert actions == ["stop-main", "stop-restart", "stop-expired"]


@pytest.mark.parametrize(
    "url",
    [
        "http://8.8.8.8/v1/chat/completions",
        "http://169.254.169.254/v1/chat/completions",
        "http://stub.test/v1/chat/completions",
        "https://10.77.0.4/v1/chat/completions",
        "http://user@10.77.0.4/v1/chat/completions",
    ],
)
def test_limits_reject_nonlocal_or_ambiguous_canned_upstream(url: str) -> None:
    with pytest.raises(GatewayProofError, match="canned upstream"):
        GatewayProofLimits(MODEL, url)


@pytest.mark.parametrize(
    "mutate, match",
    [
        (lambda raw: raw[:-1], "LF-terminated"),
        (lambda raw: b"\xef\xbb\xbf" + raw, "BOM-free"),
        (lambda raw: b" " + raw, "boundary whitespace"),
        (lambda raw: raw.replace(b"\n", b"\n\n", 1), "empty-line"),
    ],
)
def test_gateway_parser_rejects_noncanonical_ndjson(
    tmp_path: Path,
    mutate,
    match: str,
) -> None:
    raw = _build_proof(tmp_path).gateway
    with pytest.raises(GatewayProofError, match=match):
        parse_gateway_ndjson(mutate(raw))


def test_gateway_parser_rejects_duplicate_nonfinite_and_overflow_numbers(
    tmp_path: Path,
) -> None:
    bundle = _build_proof(tmp_path)
    duplicate = bundle.gateway.splitlines()[0]
    duplicate = duplicate[:-1] + b',"event":"gateway.request"}\n'
    with pytest.raises(GatewayProofError, match="strict JSON"):
        parse_gateway_ndjson(duplicate)

    event = _events(bundle.gateway)[0]
    event["utc_unix"] = float("nan")
    nan = json.dumps(event, separators=(",", ":"), allow_nan=True).encode() + b"\n"
    with pytest.raises(GatewayProofError, match="strict JSON"):
        parse_gateway_ndjson(nan)

    overflow = _raw(_events(bundle.gateway)[0])
    marker = b'"utc_unix":'
    start = overflow.index(marker) + len(marker)
    end = overflow.index(b",", start)
    overflow = overflow[:start] + b"1e999" + overflow[end:]
    with pytest.raises(GatewayProofError, match="non-finite"):
        parse_gateway_ndjson(overflow + b"\n")


def test_gateway_parser_rejects_unknown_event_or_field(tmp_path: Path) -> None:
    event = _events(_build_proof(tmp_path).gateway)[0]
    event["event"] = "gateway.future"
    with pytest.raises(GatewayProofError, match="unknown event type"):
        parse_gateway_ndjson(_lines([event]))
    event["event"] = "gateway.request"
    event["future"] = True
    with pytest.raises(GatewayProofError, match="fields are not exact"):
        parse_gateway_ndjson(_lines([event]))


def test_parsers_enforce_total_line_event_and_shape_bounds(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    with pytest.raises(GatewayProofError, match="1 to"):
        parse_gateway_ndjson(bundle.gateway, max_bytes=len(bundle.gateway) - 1)
    with pytest.raises(GatewayProofError, match="line 0"):
        parse_gateway_ndjson(bundle.gateway, max_line_bytes=10)
    with pytest.raises(GatewayProofError, match="event count"):
        parse_gateway_ndjson(bundle.gateway, max_events=6)

    event = _events(bundle.gateway)[0]
    nested: Any = "leaf"
    for _ in range(40):
        nested = [nested]
    event["client_request"] = nested
    with pytest.raises(GatewayProofError, match="nesting"):
        parse_gateway_ndjson(_lines([event]))


def test_stub_parser_requires_closed_full_schema(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    assert len(parse_stub_ndjson(bundle.stub)) == 2
    event = _events(bundle.stub)[0]
    event["future"] = True
    with pytest.raises(GatewayProofError, match="fields are not exact"):
        parse_stub_ndjson(_lines([event]))
    event.pop("future")
    event["event"] = "provider.reply"
    with pytest.raises(GatewayProofError, match="not a canned reply"):
        parse_stub_ndjson(_lines([event]))


def test_validator_rejects_third_stub_call(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.stub)
    extra = dict(events[-1])
    extra["sequence"] = 3
    with pytest.raises(GatewayProofError, match="exactly two"):
        _validate(replace(bundle, stub=_lines([*events, extra])))


def test_validator_rejects_boolean_zero_canned_cost(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path, canned_cost=0)
    gateway = _events(bundle.gateway)
    stub = _events(bundle.stub)
    for gateway_index, stub_event in zip((1, 3), stub, strict=True):
        event = gateway[gateway_index]
        stub_event["reply"]["usage"]["cost_microusd"] = False
        upstream = event["upstream_reply"]["json"]
        upstream["usage"]["cost_microusd"] = False
        encoded = _raw(upstream)
        event["upstream_reply"]["raw_body"] = {"utf8": encoded.decode()}
        event["upstream_reply"]["body_bytes"] = len(encoded)
        event["client_reply"] = upstream
        event["client_reply_body"] = {"utf8": encoded.decode()}

    with pytest.raises(GatewayProofError, match="cost must be an integer"):
        _validate(replace(bundle, gateway=_lines(gateway), stub=_lines(stub)))


@pytest.mark.parametrize(
    "event_index, field, value, match",
    [
        (0, "reserved_microusd", 299, "reservation"),
        (0, "reserved_microusd", 300.0, "positive integer"),
        (0, "spent_microusd", False, "must be an integer"),
        (0, "client_request_declared_body_bytes", 126.0, "positive integer"),
        (1, "charged_cost_microusd", 299, "accounting"),
        (1, "charged_cost_microusd", 300.0, "positive integer"),
        (1, "upstream_status", 200.0, "must be an integer"),
        (1, "accounting_basis", "actual", "accounting"),
        (3, "spent_microusd", 599, "accounting"),
        (3, "spent_microusd", 600.0, "positive integer"),
        (3, "closed_after_reply", None, "closure"),
        (4, "code", "spend_cap_reached", "identity"),
        (4, "client_status", 429.0, "must be an integer"),
        (6, "sequence", 6, "identity"),
    ],
)
def test_validator_rejects_ledger_or_cutoff_tampering(
    tmp_path: Path,
    event_index: int,
    field: str,
    value: Any,
    match: str,
) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.gateway)
    events[event_index][field] = value
    with pytest.raises(GatewayProofError, match=match):
        _validate(replace(bundle, gateway=_lines(events)))


def test_validator_binds_every_raw_body_to_its_structured_value(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.gateway)
    events[0]["client_request"]["messages"][0]["content"] = "changed"
    with pytest.raises(GatewayProofError, match="differs from its structured request"):
        _validate(replace(bundle, gateway=_lines(events)))

    events = _events(bundle.gateway)
    events[1]["upstream_reply"]["json"]["choices"][0]["finish_reason"] = "length"
    with pytest.raises(GatewayProofError, match="raw body differs"):
        _validate(replace(bundle, gateway=_lines(events)))


def test_validator_rejects_incomplete_or_unknown_raw_body_metadata(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.gateway)
    body = events[0]["client_request_body"]
    body["original_body_bytes"] = events[0]["client_request_body_bytes"]
    with pytest.raises(GatewayProofError, match="incomplete redaction metadata"):
        _validate(replace(bundle, gateway=_lines(events)))

    events = _events(bundle.gateway)
    hosted_body = events[5]["client_request_body"]
    assert hosted_body["credential_redactions"]
    hosted_body["recorded_body_bytes"] += 1
    with pytest.raises(GatewayProofError, match="redacted byte counts"):
        _validate(replace(bundle, gateway=_lines(events)))


def test_validator_binds_structured_redaction_counts_to_replacements(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.gateway)
    metadata = events[5]["structured_credential_redactions"]
    assert metadata == [{"credential": "client_token", "occurrences": 1}]
    metadata[0]["occurrences"] = 2
    with pytest.raises(GatewayProofError, match="counts do not match replacements"):
        _validate(replace(bundle, gateway=_lines(events)))

    events = _events(bundle.gateway)
    events[5].pop("structured_credential_redactions")
    with pytest.raises(GatewayProofError, match="counts do not match replacements"):
        _validate(replace(bundle, gateway=_lines(events)))

    events = _events(bundle.gateway)
    events[1]["client_reply_credential_redactions"] = [{"credential": "client_token", "occurrences": 1}]
    with pytest.raises(GatewayProofError, match="counts do not match replacements"):
        _validate(replace(bundle, gateway=_lines(events)))


@pytest.mark.parametrize(
    "material",
    [
        CLIENT_TOKEN,
        UPSTREAM_KEY,
        "bfbox.client.v1.",
        "bfbox.upstream.v1.",
        CLIENT_TOKEN.split(".")[-1][7:15],
        UPSTREAM_KEY.split(".")[-1][11:19],
    ],
)
def test_validator_rejects_full_prefix_or_suffix_credential_material(
    tmp_path: Path,
    material: str,
) -> None:
    bundle = _build_proof(tmp_path)
    events = _events(bundle.gateway)
    events[5]["message"] += material
    with pytest.raises(GatewayProofError, match="credential material"):
        _validate(replace(bundle, gateway=_lines(events)))


def test_validator_requires_exact_namespaced_credentials(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    with pytest.raises(GatewayProofError, match="credential format"):
        validate_gateway_proof(
            guest=bundle.guest,
            lifecycle=bundle.lifecycle,
            gateway_ndjson=bundle.gateway,
            deadline_gateway_ndjson=bundle.deadline,
            stub_ndjson=bundle.stub,
            limits=bundle.limits,
            client_token="A" * 43,
            upstream_key=UPSTREAM_KEY,
        )


def test_validator_rejects_lifecycle_without_restart_or_distinct_deadline(
    tmp_path: Path,
) -> None:
    bundle = _build_proof(tmp_path)
    bad_count = replace(bundle.lifecycle, stub_calls_after_restart=3)
    with pytest.raises(GatewayProofError, match="not exactly two"):
        _validate(replace(bundle, lifecycle=bad_count))
    shared_deadline = replace(bundle.lifecycle, deadline_ledger_id="main-ledger")
    with pytest.raises(GatewayProofError, match="separation"):
        _validate(replace(bundle, lifecycle=shared_deadline))


def test_validator_rejects_guest_or_host_reply_digest_mismatch(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    calls = list(bundle.guest.calls)
    calls[0] = replace(calls[0], reply_sha256="0" * 64)
    with pytest.raises(GatewayProofError, match="reply digest differs"):
        _validate(replace(bundle, guest=GuestGatewayProof(tuple(calls), True)))
    restart = replace(bundle.lifecycle.restart_call, reply_bytes=1)
    with pytest.raises(GatewayProofError, match="reply digest differs"):
        _validate(replace(bundle, lifecycle=replace(bundle.lifecycle, restart_call=restart)))


def test_validator_rejects_deadline_ledger_admission_or_wrong_refusal(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    with pytest.raises(GatewayProofError, match="one refusal"):
        _validate(replace(bundle, deadline=bundle.deadline + bundle.gateway.splitlines()[0] + b"\n"))
    events = _events(bundle.deadline)
    events[0]["code"] = "gateway_closed"
    with pytest.raises(GatewayProofError, match="identity"):
        _validate(replace(bundle, deadline=_lines(events)))


def test_all_valid_records_omit_role_prefixes_and_random_suffix_fragments(tmp_path: Path) -> None:
    bundle = _build_proof(tmp_path)
    combined = bundle.gateway + bundle.deadline + bundle.stub
    assert b"bfbox.client.v1." not in combined
    assert b"bfbox.upstream.v1." not in combined
    client_suffix = CLIENT_TOKEN.split(".")[-1].encode()
    upstream_suffix = UPSTREAM_KEY.split(".")[-1].encode()
    assert all(client_suffix[index : index + 8] not in combined for index in range(36))
    assert all(upstream_suffix[index : index + 8] not in combined for index in range(36))
