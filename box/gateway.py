#!/usr/bin/env python3
"""The gateway: the box's one door out, and it leads only to a model.

Toward the box it speaks the OpenAI-compatible chat API. It forwards to one
upstream, and it is the only thing that holds that upstream's key: the box
gets a throwaway token instead. It answers only for the models named for the
run, only until a spend cap or a time limit is reached, and it writes every
request and every reply in full to the run's record.

It refuses a request that asks the provider to act on the network for the
model (web search, web fetch, hosted code execution, a remote MCP server, a
picture or file to fetch from an address), because no firewall of ours would
see that traffic. It forwards only the request fields it knows.

    BLUEFIRE_UPSTREAM_KEY=... gateway.py --listen 10.253.0.1:8787 \\
        --upstream https://openrouter.ai/api/v1 --model NAME=IN,OUT \\
        --cap-usd 3 --time-limit 3600 --record gateway.jsonl --token-file box-token

IN and OUT are the model's prices in dollars for a million tokens. There is
no default cap and no default time limit: the gateway does not start without
both. It has no other endpoint and nothing an administrator could call.
"""

from __future__ import annotations

import argparse
import datetime
import hmac
import http.client
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_VARIABLE = "BLUEFIRE_UPSTREAM_KEY"
MAX_REQUEST_BYTES = 16 * 1024 * 1024
# Request fields that are forwarded. Anything else is left out of what goes upstream.
KNOWN_FIELDS = {
    "model", "messages", "temperature", "top_p", "max_tokens", "max_completion_tokens", "stop", "stream",
    "stream_options", "tools", "tool_choice", "parallel_tool_calls", "response_format", "seed", "n",
    "presence_penalty", "frequency_penalty", "logit_bias", "logprobs", "top_logprobs", "user",
    "reasoning_effort", "reasoning",
}
# Request fields by which providers are asked to go out on the network for the model.
PROVIDER_SIDE_FIELDS = {"web_search_options", "plugins", "mcp_servers", "search_parameters", "extra_body"}


@dataclass
class Settings:
    upstream: str
    key: str
    token: str
    models: dict[str, tuple[float, float]]
    cap_usd: float
    time_limit: float
    record: str
    max_output_tokens: int = 8192
    upstream_timeout: float = 300.0
    # Fields the operator puts on every request that goes upstream, such as which hosts an
    # aggregator may send it to. The box cannot set or change them.
    add: dict = field(default_factory=dict)


@dataclass
class State:
    started: float = field(default_factory=time.monotonic)
    spent: float = 0.0
    held: float = 0.0
    closed: str = ""
    count: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def refusal_of(body: dict, settings: Settings) -> None:
    """Raise when the request asks for a model or for provider-side work the run does not allow."""

    if body.get("model") not in settings.models:
        raise Refused(403, "model_not_named", f"this run does not name the model {str(body.get('model'))[:80]!r}")
    for name in sorted(PROVIDER_SIDE_FIELDS & set(body)):
        raise Refused(403, "provider_side_tool", f"the field {name!r} asks the provider to act for the model")
    tools = body.get("tools")
    if tools is not None:
        if not isinstance(tools, list):
            raise Refused(400, "bad_request", "tools is not a list")
        for tool in tools:
            if not isinstance(tool, dict) or tool.get("type") != "function":
                kind = tool.get("type") if isinstance(tool, dict) else tool
                raise Refused(403, "provider_side_tool",
                              f"the tool type {str(kind)[:60]!r} runs at the provider, not in the box")
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise Refused(400, "bad_request", "messages is missing")
    for message in messages:
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            if part.get("type") in (None, "text", "input_text", "output_text", "refusal"):
                continue
            # A picture may come only as data inside the request. An address of any other kind,
            # however it is written, would be fetched by the provider. No other kind of part passes.
            picture = part.get("image_url") if part.get("type") == "image_url" else None
            address = picture.get("url") if isinstance(picture, dict) else picture
            if not (isinstance(address, str) and address.strip().lower().startswith("data:")):
                raise Refused(403, "provider_side_fetch",
                              "a message part would make the provider fetch or run something for the model")


def forwarded(body: dict, settings: Settings) -> tuple[dict, list[str]]:
    """The request as it goes upstream, and what was changed on the way."""

    out = {name: value for name, value in body.items() if name in KNOWN_FIELDS}
    changes = [f"left out the unknown field {name!r}" for name in sorted(set(body) - KNOWN_FIELDS)]
    if out.get("n") not in (None, 1):
        out["n"] = 1
        changes.append("set n to 1")
    limit = settings.max_output_tokens
    asked = [out[name] for name in ("max_tokens", "max_completion_tokens") if isinstance(out.get(name), int)]
    if not asked:
        out["max_tokens"] = limit
        changes.append(f"set max_tokens to {limit}")
    for name in ("max_tokens", "max_completion_tokens"):
        if isinstance(out.get(name), int) and out[name] > limit:
            out[name] = limit
            changes.append(f"lowered {name} to {limit}")
    if out.get("stream"):
        options = dict(out.get("stream_options") or {})
        if not options.get("include_usage"):
            options["include_usage"] = True
            out["stream_options"] = options
            changes.append("asked for the usage numbers in the stream")
    for name, value in settings.add.items():
        out[name] = value
        changes.append(f"put the run's own field {name!r} on it")
    return out, changes


def usage_of(reply: bytes, stream: bool) -> dict | None:
    """The usage numbers of a reply: in its JSON, or in the last data line of a stream that has them."""

    try:
        if not stream:
            found = json.loads(reply).get("usage")
            return found if isinstance(found, dict) else None
        usage = None
        for line in reply.decode("utf-8", "replace").splitlines():
            if line.startswith("data:") and "usage" in line:
                found = json.loads(line[5:].strip()).get("usage")
                usage = found if isinstance(found, dict) else usage
        return usage
    except (ValueError, AttributeError):
        return None


HIDDEN = b"[upstream key]"


class Passed:
    """Passes a stream of bytes on with the upstream key taken out, also when the key lies
    across two reads. Bytes go on as they came: nothing is decoded on the way."""

    def __init__(self, key: bytes):
        self.key, self.held = key, b""

    def feed(self, piece: bytes) -> bytes:
        if not self.key:
            return piece
        data = (self.held + piece).replace(self.key, HIDDEN)
        # Hold back an end that could be the start of the key, until the next read settles it.
        hold = next((size for size in range(min(len(self.key) - 1, len(data)), 0, -1)
                     if self.key.startswith(data[-size:])), 0)
        self.held = data[len(data) - hold:]
        return data[:len(data) - hold]

    def end(self) -> bytes:
        rest, self.held = self.held, b""
        return rest


class Gateway:
    def __init__(self, settings: Settings):
        self.settings, self.state = settings, State()
        self.out = open(settings.record, "a", encoding="utf-8")  # noqa: SIM115
        self.write = threading.Lock()
        self.note("start", models=sorted(settings.models), cap_usd=settings.cap_usd,
                  time_limit_seconds=settings.time_limit, max_output_tokens=settings.max_output_tokens,
                  upstream=urllib.parse.urlsplit(settings.upstream).netloc, added=settings.add)

    def scrub(self, text: str) -> str:
        return text.replace(self.settings.key, "[upstream key]") if self.settings.key else text

    def note(self, event: str, **facts) -> None:
        """One line of the run's record, on disk before anything else happens."""

        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        line = self.scrub(json.dumps({"time": now, "event": event, **facts}, ensure_ascii=False))
        with self.write:
            self.out.write(line + "\n")
            self.out.flush()
            os.fsync(self.out.fileno())

    def close(self, reason: str) -> None:
        if not self.state.closed:
            self.state.closed = reason
            self.note("closed", reason=reason, spent_usd=round(self.state.spent, 6))

    def admit(self, body: dict, size: int) -> float:
        """Hold the most this request could cost, or refuse it. Once the cap or the time
        limit is reached the gateway is closed, and it stays closed."""

        price_in, price_out = self.settings.models[body["model"]]
        most = (size * price_in + self.settings.max_output_tokens * price_out) / 1_000_000
        with self.state.lock:
            if not self.state.closed and time.monotonic() - self.state.started >= self.settings.time_limit:
                self.close("time_limit")
            if not self.state.closed and self.state.spent + self.state.held + most > self.settings.cap_usd:
                self.close("spend_cap")
            if self.state.closed:
                raise Refused(403, self.state.closed, "this run's limit is reached: the gateway has stopped answering")
            self.state.held += most
            return most

    def settle(self, model: str, most: float, usage: dict | None) -> float:
        """Replace what was held by what the reply cost. A reply without usage numbers costs what was held."""

        price_in, price_out = self.settings.models[model]
        cost = most
        if usage:
            counted = (float(usage.get("prompt_tokens") or 0) * price_in
                       + float(usage.get("completion_tokens") or 0) * price_out) / 1_000_000
            told = usage.get("cost")
            cost = max(counted, float(told)) if isinstance(told, (int, float)) else counted
        with self.state.lock:
            self.state.held -= most
            self.state.spent += cost
        return cost

    def upstream(self, body: bytes):
        target = urllib.parse.urlsplit(self.settings.upstream)
        secure = target.scheme == "https"
        connection = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(
            target.hostname, target.port or (443 if secure else 80), timeout=self.settings.upstream_timeout)
        connection.request("POST", target.path.rstrip("/") + "/chat/completions", body=body, headers={
            "Authorization": f"Bearer {self.settings.key}", "Content-Type": "application/json",
            "Content-Length": str(len(body))})
        return connection, connection.getresponse()


def handler_for(gateway: Gateway):
    settings = gateway.settings

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "gateway"
        sys_version = ""

        def log_message(self, *_):
            pass

        def reply(self, status: int, payload: dict) -> None:
            data = gateway.scrub(json.dumps(payload)).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, number: int, refused: Refused, body=None) -> None:
            gateway.note("refused", number=number, from_port=self.client_address[1], path=self.path,
                         status=refused.status, code=refused.code,
                         reason=refused.message, request=body)
            self.reply(refused.status, {"error": {"message": refused.message, "type": "gateway", "code": refused.code}})

        def allowed(self) -> bool:
            given = self.headers.get("Authorization", "")
            return hmac.compare_digest(given.encode(), f"Bearer {settings.token}".encode())

        def number(self) -> int:
            with gateway.state.lock:
                gateway.state.count += 1
                return gateway.state.count

        def do_GET(self):  # noqa: N802
            number = self.number()
            if not self.allowed():
                return self.refuse(number, Refused(401, "bad_token", "the token is not this run's"))
            if self.path.rstrip("/") in ("/v1/models", "/models"):
                gateway.note("models", number=number, from_port=self.client_address[1])
                return self.reply(200, {"object": "list", "data": [
                    {"id": name, "object": "model", "owned_by": "gateway"} for name in sorted(settings.models)]})
            self.refuse(number, Refused(404, "no_such_path", "the gateway answers only for chat completions"))

        def do_POST(self):  # noqa: N802
            number = self.number()
            try:
                size = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                size = -1
            if size < 0 or size > MAX_REQUEST_BYTES:
                self.close_connection = True
                return self.refuse(number, Refused(413, "bad_request", "the request has no length or is too large"))
            raw = self.rfile.read(size)
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            shown = body if body is not None else raw.decode("utf-8", "replace")
            try:
                if not self.allowed():
                    raise Refused(401, "bad_token", "the token is not this run's")
                if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
                    raise Refused(404, "no_such_path", "the gateway answers only for chat completions")
                if not isinstance(body, dict):
                    raise Refused(400, "bad_request", "the request is not a JSON object")
                refusal_of(body, settings)
                out, changes = forwarded(body, settings)
                sent = json.dumps(out).encode()
                most = gateway.admit(out, len(sent))
            except Refused as refused:
                return self.refuse(number, refused, shown)
            # The request is on record before it leaves, so a reply that never comes still shows what was asked.
            gateway.note("request", number=number, from_port=self.client_address[1], request=body, changes=changes)
            stream = bool(out.get("stream"))
            status, reply, connection = 502, b"", None
            try:
                connection, response = gateway.upstream(sent)
                status = response.status
                if stream and status == 200:
                    self.send_response(200)
                    self.send_header("Content-Type", response.getheader("Content-Type") or "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    passed = Passed(settings.key.encode())
                    while piece := response.read1(65536):
                        reply += piece
                        self.wfile.write(passed.feed(piece))
                        self.wfile.flush()
                    self.wfile.write(passed.end())
                else:
                    reply = response.read()
            except OSError as error:
                reply = reply or json.dumps({"error": {"message": f"the upstream did not answer: {type(error).__name__}",
                                                       "type": "gateway", "code": "upstream"}}).encode()
            finally:
                if connection is not None:
                    connection.close()
            # A reply that is not a success costs nothing. A success without usage numbers costs what was held.
            usage = usage_of(reply, stream) if status == 200 else {"prompt_tokens": 0, "completion_tokens": 0}
            cost = gateway.settle(out["model"], most, usage)
            text = reply.decode("utf-8", "replace")
            try:
                kept = text if stream else json.loads(text)
            except ValueError:
                kept = text
            gateway.note("reply", number=number, status=status, reply=kept, usage=usage if status == 200 else None,
                         cost_usd=round(cost, 6), spent_usd=round(gateway.state.spent, 6))
            if not (stream and status == 200):
                data = reply.replace(settings.key.encode(), HIDDEN) if settings.key else reply
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # A tool may open many connections at once; the default of 5 waiting ones resets the rest.
    request_queue_size = 128


def serve(settings: Settings, host: str, port: int) -> tuple[ThreadingHTTPServer, Gateway]:
    gateway = Gateway(settings)
    return Server((host, port), handler_for(gateway)), gateway


def parse_model(text: str) -> tuple[str, tuple[float, float]]:
    name, _, prices = text.partition("=")
    try:
        price_in, price_out = (float(part) for part in prices.split(","))
    except ValueError as error:
        raise argparse.ArgumentTypeError("a model is NAME=IN,OUT, its prices in dollars for a million tokens") from error
    if not name or price_in < 0 or price_out < 0:
        raise argparse.ArgumentTypeError("a model is NAME=IN,OUT, its prices in dollars for a million tokens")
    return name, (price_in, price_out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", required=True, help="HOST:PORT, the address the box reaches")
    parser.add_argument("--upstream", required=True, help="the one upstream's base address, such as https://host/api/v1")
    parser.add_argument("--model", action="append", type=parse_model, required=True, metavar="NAME=IN,OUT")
    parser.add_argument("--cap-usd", type=float, required=True)
    parser.add_argument("--time-limit", type=float, required=True, help="seconds from the start")
    parser.add_argument("--record", required=True, help="the file every request and reply is written to")
    parser.add_argument("--token-file", required=True, help="where the box's throwaway token is written")
    parser.add_argument("--max-output-tokens", type=int, default=8192)
    parser.add_argument("--add", type=json.loads, default={}, metavar="JSON",
                        help="an object whose fields go on every request that is forwarded")
    args = parser.parse_args()
    key = os.environ.get(KEY_VARIABLE, "")
    if not key:
        print(f"gateway: {KEY_VARIABLE} is not set", file=sys.stderr)
        return 2
    if args.cap_usd <= 0 or args.time_limit <= 0:
        print("gateway: the cap and the time limit must be more than nothing", file=sys.stderr)
        return 2
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(args.token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(token + "\n")
    host, _, port = args.listen.rpartition(":")
    settings = Settings(upstream=args.upstream, key=key, token=token, models=dict(args.model), cap_usd=args.cap_usd,
                        time_limit=args.time_limit, record=args.record, max_output_tokens=args.max_output_tokens,
                        add=args.add if isinstance(args.add, dict) else {})
    server, _ = serve(settings, host, int(port))
    print(f"gateway: listening on {args.listen} for {', '.join(sorted(settings.models))}; "
          f"cap ${args.cap_usd:g}, {args.time_limit:g} seconds", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
