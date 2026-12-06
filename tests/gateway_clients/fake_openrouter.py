"""A local canned upstream with OpenRouter's documented response fields.

It returns fixed bytes and never calls a model or another service. Successful
responses name the serving provider and include prompt, completion and total
tokens plus ``usage.cost``, as OpenRouter's public response guide documents.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM_TOKEN = "upstream-test-token"
PROVIDER = "Canned Provider"
USAGE = {
    "prompt_tokens": 10,
    "completion_tokens": 1,
    "total_tokens": 11,
    "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0},
    "completion_tokens_details": {"reasoning_tokens": 0},
    "cost": 0.02,
    "cost_details": {"upstream_inference_cost": 0.018},
}


class FakeOpenRouter:
    def __init__(self):
        self.seen: list[dict] = []
        self.lock = threading.Lock()

    def remember(self, path: str, authorization: str, request: dict) -> int:
        with self.lock:
            self.seen.append({"path": path, "authorization": authorization, "request": request})
            return len(self.seen)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32


def serve(fake: FakeOpenRouter, host: str = "127.0.0.1", port: int = 0) -> Server:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_POST(self):  # noqa: N802
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw)
            except ValueError:
                return self.json_reply(400, {"error": {"message": "request was not JSON"}})
            number = fake.remember(self.path, self.headers.get("Authorization", ""), body)
            if self.path != "/api/v1/chat/completions":
                return self.json_reply(404, {"error": {"message": "no such path"}})
            if self.headers.get("Authorization") != f"Bearer {UPSTREAM_TOKEN}":
                return self.json_reply(401, {"error": {"message": "wrong test token"}})
            if body.get("stream"):
                return self.stream_reply(number, body)
            return self.json_reply(200, completion(number, body))

        def json_reply(self, status: int, value: dict):
            payload = json.dumps(value, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def stream_reply(self, number: int, body: dict):
            common = response_fields(number, body)
            events = [
                {
                    **common,
                    "object": "chat.completion.chunk",
                    "choices": [
                        {"index": 0, "delta": {"role": "assistant", "content": "stream "},
                         "finish_reason": None}
                    ],
                },
                {
                    **common,
                    "object": "chat.completion.chunk",
                    "choices": [
                        {"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}
                    ],
                },
                {**common, "object": "chat.completion.chunk", "choices": [], "usage": USAGE},
            ]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            for event in events:
                self.wfile.write(f"data: {json.dumps(event, separators=(',', ':'))}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.01)
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

    return Server((host, port), Handler)


def response_fields(number: int, body: dict) -> dict:
    return {
        "id": f"gen-test-{number}",
        "created": 1_800_000_000 + number,
        "model": body.get("model"),
        "provider": PROVIDER,
    }


def completion(number: int, body: dict) -> dict:
    common = response_fields(number, body)
    messages = body.get("messages") or []
    content = messages[-1].get("content", "") if messages and isinstance(messages[-1], dict) else ""
    if content == "tool":
        message = {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_test_1",
                    "type": "function",
                    "function": {"name": "run", "arguments": '{"command":"status"}'},
                }
            ],
        }
        finish_reason = "tool_calls"
    else:
        message = {"role": "assistant", "content": "plain ok"}
        finish_reason = "stop"
    return {
        **common,
        "object": "chat.completion",
        "choices": [
            {"index": 0, "message": message, "finish_reason": finish_reason}
        ],
        "usage": USAGE,
    }
