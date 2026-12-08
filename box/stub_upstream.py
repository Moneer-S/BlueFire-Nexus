#!/usr/bin/env python3
"""A stand-in for a model provider: canned replies, and no model anywhere.

It speaks enough of the OpenAI-compatible chat API for the gateway to be built
and shown against it. Every request gets the next reply of a script, and when
the script is used up it answers "done". It keeps what it received, so a check
can show that the upstream key reached it and that the box's token did not,
and it counts the most requests it was answering at once (`most_at_once`), so
a check can show how many a gateway let out together.

    stub_upstream.py --listen 127.0.0.1:8899 --script replies.json [--seen seen.jsonl]

The script is a JSON list. Each entry has "say" (the reply's text), optionally
"run" (a command the reply asks its caller to run, as a tool call), and
optionally "tokens" (the completion tokens the reply reports, 200 if absent).
An entry with "pieces" answers a streaming request with exactly those pieces,
one write each and 0.05 s apart, and under a Content-Length of its "length"
if it has one, which the pieces may fall short of. A number among the pieces
is a pause of that many seconds. With "patience", it gives up on the stream,
and closes, once a write of it is not taken within that many seconds, as a
server with a send time-out does. An entry with "body" answers with exactly
that body, whatever bytes it holds, and with a "length" under that
Content-Length, which the body may fall short of, and closes. With "chunked"
it sends the body as one chunk instead, which says it has "length" bytes if
there is one. An entry with "pieces" or "body" may give "status", the status
it is answered with (200 if absent), and "content_type" (if absent,
text/event-stream for pieces and application/json for a body).
An entry with "wait" answers after that many seconds, and one with "cut"
sends half of its reply and closes the connection. An entry with "hints"
sends a 103 response, with a header of hints, before its reply.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Stub:
    def __init__(self, script: list[dict], seen_path: str | None = None):
        self.script, self.seen, self.seen_path = script, [], seen_path
        self.lock = threading.Lock()
        # How many requests it is answering now, and the most it ever answered at once.
        self.busy = self.most_at_once = 0

    def taking(self, step: int) -> None:
        with self.lock:
            self.busy += step
            self.most_at_once = max(self.most_at_once, self.busy)

    def next(self, authorization: str, body: dict) -> tuple[int, dict]:
        with self.lock:
            number = len(self.seen)
            self.seen.append({"authorization": authorization, "request": body})
            if self.seen_path:
                with open(self.seen_path, "a", encoding="utf-8") as out:
                    out.write(json.dumps(self.seen[-1]) + "\n")
        entry = self.script[number] if number < len(self.script) else {"say": "done"}
        return number, entry


def message_of(number: int, entry: dict) -> dict:
    message = {"role": "assistant", "content": entry.get("say", "")}
    if "run" in entry:
        message["tool_calls"] = [{"id": f"call_{number}", "type": "function", "function": {
            "name": "run", "arguments": json.dumps({"command": entry["run"]})}}]
    return message


def handler_for(stub: Stub):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def handle(self):
            # A caller that went away, such as a gateway that cut a reply off at its time limit, or one
            # that did not take a write within the entry's "patience".
            with contextlib.suppress(ConnectionError, TimeoutError):
                super().handle()

        def do_POST(self):  # noqa: N802
            stub.taking(1)
            try:
                self.answer()
            finally:
                stub.taking(-1)

        def answer(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw)
            except ValueError:
                body = {}
            number, entry = stub.next(self.headers.get("Authorization", ""), body)
            time.sleep(float(entry.get("wait", 0)))
            usage = {"prompt_tokens": len(raw) // 4, "completion_tokens": int(entry.get("tokens", 200))}
            usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
            message = message_of(number, entry)
            common = {"id": f"stub-{number}", "created": int(time.time()), "model": body.get("model")}
            if "hints" in entry:
                # A response before the reply itself, as a server sends to say what a page will need.
                self.send_response_only(103)
                self.send_header("Link", "</style.css>; rel=preload; as=style")
                self.end_headers()
            if body.get("stream") and "pieces" in entry:
                # A stream sent exactly as these pieces, one write each: for showing what a
                # gateway does with text that lies across two reads.
                self.send_response(int(entry.get("status", 200)))
                self.send_header("Content-Type", entry.get("content_type", "text/event-stream"))
                if "length" in entry:
                    self.send_header("Content-Length", str(entry["length"]))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                self.connection.settimeout(entry.get("patience"))
                for piece in entry["pieces"]:
                    if isinstance(piece, (int, float)):
                        time.sleep(piece)
                        continue
                    self.wfile.write(piece if isinstance(piece, bytes) else piece.encode())
                    self.wfile.flush()
                    time.sleep(0.05)
                return
            if "body" in entry:
                # Exactly these bytes as the reply, whatever they hold: for showing that a gateway
                # keeps a reply it cannot read.
                payload = entry["body"] if isinstance(entry["body"], bytes) else entry["body"].encode()
                length = entry.get("length", len(payload))
                self.send_response(int(entry.get("status", 200)))
                self.send_header("Content-Type", entry.get("content_type", "application/json"))
                if entry.get("chunked"):
                    self.send_header("Transfer-Encoding", "chunked")
                    payload = b"%x\r\n" % length + payload + b"\r\n0\r\n\r\n" * (length == len(payload))
                else:
                    self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(payload)
                self.close_connection = self.close_connection or "length" in entry
                return
            if body.get("stream"):
                chunks = [{**common, "object": "chat.completion.chunk",
                           "choices": [{"index": 0, "delta": message, "finish_reason": None}]},
                          {**common, "object": "chat.completion.chunk", "choices": [], "usage": usage}]
                data = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n"
                kind = "text/event-stream"
            else:
                finish = "tool_calls" if "tool_calls" in message else "stop"
                data = json.dumps({**common, "object": "chat.completion", "usage": usage,
                                   "choices": [{"index": 0, "message": message, "finish_reason": finish}]})
                kind = "application/json"
            payload = data.encode()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if entry.get("cut"):
                # Half of what the length promised, and then the connection closes.
                self.wfile.write(payload[:len(payload) // 2])
                self.close_connection = True
                return
            self.wfile.write(payload)

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def serve(stub: Stub, host: str, port: int) -> ThreadingHTTPServer:
    return Server((host, port), handler_for(stub))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", required=True)
    parser.add_argument("--script", required=True)
    parser.add_argument("--seen")
    args = parser.parse_args()
    with open(args.script, encoding="utf-8") as handle:
        script = json.load(handle)
    host, _, port = args.listen.rpartition(":")
    server = serve(Stub(script, args.seen), host, int(port))
    print(f"stub upstream: listening on {args.listen} with {len(script)} canned replies", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
