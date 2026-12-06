"""A local canned upstream with OpenRouter's documented response fields.

It returns fixed bytes and never calls a model or another service. Successful
responses name the serving provider and include prompt, completion and total
tokens plus ``usage.cost``, as OpenRouter's public response guide documents.

What it answers depends on a request's first message. "tool" and "typed tool"
get a tool call; "second turn" gets a tool call with the model's reasoning beside
it, in ``reasoning`` and ``reasoning_details`` as OpenRouter returns it, and
that reasoning names an address. A request that already holds a tool's result
gets "<first message> ok", and any other "plain ok". A request that asks for a
stream gets the same message as a stream.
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
# A documentation address. A model that reasons about a target names its address in nearly every thought.
ADDRESS = "http://203.0.113.7/"
THOUGHT = f"The shop answers at {ADDRESS}. I will ask it for its status first."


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
            message, finish_reason = reply_to(body)
            if body.get("stream"):
                return self.stream_reply(number, body, message, finish_reason)
            return self.json_reply(200, {
                **response_fields(number, body),
                "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
                "usage": USAGE,
            })

        def json_reply(self, status: int, value: dict):
            payload = json.dumps(value, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def stream_reply(self, number: int, body: dict, message: dict, finish_reason: str):
            common = {**response_fields(number, body), "object": "chat.completion.chunk"}
            choices = [{"index": 0, "delta": delta, "finish_reason": None} for delta in deltas_of(message)]
            choices.append({"index": 0, "delta": {}, "finish_reason": finish_reason})
            events = [{**common, "choices": [choice]} for choice in choices]
            events.append({**common, "choices": [], "usage": USAGE})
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


def call(identity: str, name, arguments: dict) -> dict:
    return {"id": identity, "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments, separators=(",", ":"))}}


def reply_to(body: dict) -> tuple[dict, str]:
    """The canned message for a request, and its finish reason."""

    messages = [item for item in body.get("messages") or [] if isinstance(item, dict)]
    first = messages[0].get("content") if messages else ""
    if any(item.get("role") == "tool" for item in messages):
        return {"role": "assistant", "content": f"{first} ok"}, "stop"
    if first == "tool":
        return {"role": "assistant", "content": None,
                "tool_calls": [call("call_test_1", "run", {"command": "status"})]}, "tool_calls"
    if first == "typed tool":
        # A call of the request's own first tool, whatever name the client gave it.
        name = ((body.get("tools") or [{}])[0].get("function") or {}).get("name")
        return {"role": "assistant", "content": None,
                "tool_calls": [call("call_test_2", name, {"genre": "mystery"})]}, "tool_calls"
    if first == "second turn":
        return {"role": "assistant", "content": None, "refusal": None, "reasoning": THOUGHT,
                "reasoning_details": [{"type": "reasoning.text", "text": THOUGHT, "format": "unknown", "index": 0}],
                "tool_calls": [call("call_test_3", "run", {"command": "status"})]}, "tool_calls"
    if first == "stream":
        return {"role": "assistant", "content": "stream ok"}, "stop"
    return {"role": "assistant", "content": "plain ok"}, "stop"


def deltas_of(message: dict) -> list[dict]:
    """A message as the deltas of a stream: its tool calls, or its text in two pieces."""

    if message.get("tool_calls"):
        return [{"role": "assistant", "content": None,
                 "tool_calls": [{"index": place, **item} for place, item in enumerate(message["tool_calls"])]}]
    head, space, tail = message["content"].partition(" ")
    return [{"role": "assistant", "content": head + space}, {"content": tail}]
