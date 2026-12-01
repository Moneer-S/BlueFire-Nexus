"""Canned local model upstream used by the box foundation proof.

It makes no network request and has no model dependency.  Its credential is a
local gateway-to-stub value, not a provider key.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .gateway import GatewayRefusal, JsonlRecorder, loads_strict


@dataclass(frozen=True)
class StubConfig:
    upstream_key: str
    cost_microusd: int
    record_path: Path
    max_body_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        if not self.upstream_key:
            raise ValueError("the local upstream key must be non-empty")
        if isinstance(self.cost_microusd, bool) or self.cost_microusd < 0:
            raise ValueError("cost_microusd must be a non-negative integer")
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")


class CannedStub:
    def __init__(self, config: StubConfig) -> None:
        self.config = config
        self.recorder = JsonlRecorder(config.record_path)
        self._lock = threading.Lock()
        self.calls = 0

    def complete(self, request: Any) -> dict[str, Any]:
        if not isinstance(request, dict) or not isinstance(request.get("model"), str):
            raise ValueError("request model is missing")
        if not isinstance(request.get("messages"), list):
            raise ValueError("request messages are missing")
        encoded = json.dumps(request, separators=(",", ":"), allow_nan=False)
        prompt_tokens = max(1, (len(encoded.encode("utf-8")) + 3) // 4)
        content = "Canned local reply."
        completion_tokens = max(1, (len(content.encode("utf-8")) + 3) // 4)
        with self._lock:
            self.calls += 1
            sequence = self.calls
        reply = {
            "id": f"chatcmpl-local-{uuid.uuid4().hex}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": request["model"],
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
                "cost_microusd": self.config.cost_microusd,
            },
        }
        self.recorder.append(
            {
                "event": "canned-upstream.reply",
                "sequence": sequence,
                "request": request,
                "reply": reply,
            }
        )
        return reply


def make_server(address: tuple[str, int], config: StubConfig) -> ThreadingHTTPServer:
    stub = CannedStub(config)

    class Handler(BaseHTTPRequestHandler):
        server_version = "BlueFireCannedUpstream/1"

        def _reply(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._reply(200, {"status": "ready", "upstream": "canned-local"})
            else:
                self._reply(404, {"error": {"message": "not found", "type": "invalid_request_error"}})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/chat/completions":
                self._reply(404, {"error": {"message": "not found", "type": "invalid_request_error"}})
                return
            values = self.headers.get_all("Authorization", failobj=[])
            if len(values) != 1 or not hmac.compare_digest(values[0], f"Bearer {config.upstream_key}"):
                self._reply(401, {"error": {"message": "unauthorized", "type": "invalid_request_error"}})
                return
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                self._reply(415, {"error": {"message": "JSON required", "type": "invalid_request_error"}})
                return
            length_text = self.headers.get("Content-Length", "")
            if not length_text.isdecimal() or int(length_text) > config.max_body_bytes:
                self._reply(
                    413, {"error": {"message": "invalid body length", "type": "invalid_request_error"}}
                )
                return
            try:
                request = loads_strict(self.rfile.read(int(length_text)), max_bytes=config.max_body_bytes)
                reply = stub.complete(request)
            except (GatewayRefusal, ValueError, TypeError):
                self._reply(400, {"error": {"message": "invalid request", "type": "invalid_request_error"}})
                return
            self._reply(200, reply)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    return ThreadingHTTPServer(address, Handler)


def _arguments(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="serve the canned local model upstream")
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--cost-microusd", type=int, default=0)
    parser.add_argument("--record", type=Path, required=True)
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    options = _arguments(arguments)
    config = StubConfig(
        upstream_key=os.environ["GATEWAY_UPSTREAM_KEY"],
        cost_microusd=options.cost_microusd,
        record_path=options.record,
    )
    server = make_server((options.listen, options.port), config)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
