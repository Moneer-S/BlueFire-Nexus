#!/usr/bin/env python3
"""The gateway: the box's one door out, and it leads only to a model.

Toward the box it speaks the OpenAI-compatible chat API. It forwards to one
upstream, and it is the only thing that holds that upstream's key: the box
gets a throwaway token instead. It answers only for the models named for the
run, only until a spend cap or a time limit is reached, and it writes every
request and every reply in full to the run's record. Every request, whatever
its method and however it is malformed, gets a line there and an answer.

It refuses a request that asks the provider to act on the network for the
model (web search, web fetch, hosted code execution, a remote MCP server, a
picture or file to fetch from an address), because no firewall of ours would
see that traffic. It forwards only the request fields it knows, and of each
message only the fields the API defines; a part of a message goes on only as
text or as a picture inside the request.

    BLUEFIRE_UPSTREAM_KEY=... gateway.py --listen 10.253.0.1:8787 \\
        --upstream https://openrouter.ai/api/v1 --model NAME=IN,OUT \\
        --cap-usd 3 --time-limit 3600 --record gateway.jsonl --token-file box-token

IN and OUT are the model's prices in dollars for a million tokens. There is
no default cap and no default time limit: the gateway does not start without
both, and both must be finite numbers above nothing. It has no other endpoint
and nothing an administrator could call.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hmac
import http.client
import json
import math
import os
import secrets
import socket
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
# The type a request field must have when it is given, and how to say it.
SHAPES = {"model": (str, "text"), "messages": (list, "a list"), "stream": (bool, "true or false"),
          "stream_options": (dict, "an object"), "tools": (list, "a list")}
# The fields of a message that the chat API defines. Any other is left out of what goes upstream.
MESSAGE_FIELDS = ("role", "content", "name", "tool_calls", "tool_call_id")
# The two fields by which a request says how long a reply may be. Both go upstream as the run's limit.
LIMIT_FIELDS = ("max_tokens", "max_completion_tokens")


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
    """Raise when a field has a type the API does not give it, or the request asks for a model
    or for provider-side work the run does not allow."""

    for name, (kind, words) in SHAPES.items():
        if body.get(name) is not None and not isinstance(body[name], kind):
            raise Refused(400, "bad_request", f"the field {name!r} is not {words}")
    if body.get("model") not in settings.models:
        raise Refused(403, "model_not_named", f"this run does not name the model {str(body.get('model'))[:80]!r}")
    for name in sorted(PROVIDER_SIDE_FIELDS & set(body)):
        raise Refused(403, "provider_side_tool", f"the field {name!r} asks the provider to act for the model")
    for tool in body.get("tools") or []:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            kind = tool.get("type") if isinstance(tool, dict) else tool
            raise Refused(403, "provider_side_tool",
                          f"the tool type {str(kind)[:60]!r} runs at the provider, not in the box")
    if not body.get("messages"):
        raise Refused(400, "bad_request", "messages is missing")


def names_an_address(value) -> bool:
    """Whether a value holds something a provider could take for an address to fetch: a field
    named like one (url, image_url, uri), or text with a scheme or a leading "//"."""

    if isinstance(value, dict):
        return any(str(name).lower().endswith(("url", "uri")) or names_an_address(item) for name, item in value.items())
    if isinstance(value, list):
        return any(names_an_address(item) for item in value)
    return isinstance(value, str) and ("://" in value or value.lstrip().startswith("//"))


def known(given: dict, names: tuple[str, ...], where: str, changes: list[str]) -> dict:
    """The fields of `given` that are among `names`. Another is left out, and the record says so,
    unless it names an address: then the request is refused, because the provider could fetch it."""

    for name, value in given.items():
        if name in names:
            continue
        if names_an_address(value):
            raise Refused(403, "provider_side_fetch",
                          f"the field {name[:60]!r} of {where} names an address the provider could fetch")
        changes.append(f"left out the unknown field {name[:60]!r} of {where}")
    return {name: value for name, value in given.items() if name in names}


def part_of(part, where: str, changes: list[str]) -> dict:
    """A part of a message as it goes upstream: text, or a picture as data inside the request.
    No other part passes: one without a type, a file, a picture at an address."""

    kind = part.get("type") if isinstance(part, dict) else None
    if kind == "text" and isinstance(part.get("text"), str):
        return known(part, ("type", "text"), where, changes)
    if kind == "image_url":
        picture = part.get("image_url")
        if isinstance(picture, dict):
            picture = known(picture, ("url", "detail"), f"the picture of {where}", changes)
        address = picture.get("url") if isinstance(picture, dict) else picture
        if isinstance(address, str) and address.strip().lower().startswith("data:"):
            return {**known(part, ("type", "image_url"), where, changes), "image_url": picture}
    raise Refused(403, "provider_side_fetch",
                  f"{where} is neither text nor a picture inside the request: the provider could fetch or run it")


def messages_of(messages: list, changes: list[str]) -> list[dict]:
    """The messages as they go upstream: each with only the fields the API defines, and content
    that is text or a list of parts. Content that is one object is refused: a provider that works
    out what it is from its keys could fetch it."""

    out = []
    for place, message in enumerate(messages, 1):
        where = f"message {place}"
        if not isinstance(message, dict):
            raise Refused(400, "bad_request", f"{where} is not an object")
        kept = known(message, MESSAGE_FIELDS, where, changes)
        content = kept.get("content")
        if isinstance(content, list):
            kept["content"] = [part_of(part, f"part {number} of {where}", changes)
                               for number, part in enumerate(content, 1)]
        elif isinstance(content, dict):
            raise Refused(403, "provider_side_fetch", f"the content of {where} is an object, not text or a list of parts")
        elif content is not None and not isinstance(content, str):
            raise Refused(400, "bad_request", f"the content of {where} is not text or a list of parts")
        out.append(kept)
    return out


def forwarded(body: dict, settings: Settings) -> tuple[dict, list[str]]:
    """The request as it goes upstream, and what was changed on the way. Raises Refused for a
    message the provider could take for something to fetch."""

    out = {name: value for name, value in body.items() if name in KNOWN_FIELDS}
    changes = [f"left out the unknown field {name!r}" for name in sorted(set(body) - KNOWN_FIELDS)]
    out["messages"] = messages_of(body["messages"], changes)
    if "n" in out and (type(out["n"]) is not int or out["n"] != 1):
        out["n"] = 1
        changes.append("set n to 1")
    # What a request holds is worked out from the limit, so the limit goes in both fields as a whole
    # number, whatever the request asked: an upstream may read either, and may read a number loosely.
    limit = settings.max_output_tokens
    if any(type(out.get(name)) is not int or out[name] != limit for name in LIMIT_FIELDS):
        out.update(dict.fromkeys(LIMIT_FIELDS, limit))
        changes.append(f"set max_tokens and max_completion_tokens to {limit}")
    if out.get("stream"):
        options = out.get("stream_options") or {}
        if options.get("include_usage") is not True:
            out["stream_options"] = {**options, "include_usage": True}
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
    except (ValueError, AttributeError, RecursionError):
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

    def left(self) -> float:
        """Seconds until the run's time limit."""

        return self.state.started + self.settings.time_limit - time.monotonic()

    def admit(self, body: dict, size: int) -> float:
        """Hold the most this request could cost, or refuse it. Once the cap or the time
        limit is reached the gateway is closed, and it stays closed."""

        price_in, price_out = self.settings.models[body["model"]]
        most = (size * price_in + self.settings.max_output_tokens * price_out) / 1_000_000
        with self.state.lock:
            if not self.state.closed and self.left() <= 0:
                self.close("time_limit")
            if not self.state.closed and self.state.spent + self.state.held + most > self.settings.cap_usd:
                self.close("spend_cap")
            if self.state.closed:
                raise Refused(403, self.state.closed, "this run's limit is reached: the gateway has stopped answering")
            self.state.held += most
            return most

    def cost_of(self, model: str, usage: dict | None) -> float | None:
        """What a reply cost by its usage numbers: the more of what its tokens cost at the run's
        prices and what the upstream says it cost. None when there are no numbers to read."""

        if not usage:
            return None
        price_in, price_out = self.settings.models[model]
        try:
            cost = (float(usage.get("prompt_tokens") or 0) * price_in
                    + float(usage.get("completion_tokens") or 0) * price_out) / 1_000_000
            told = usage.get("cost")
            cost = max(cost, float(told)) if isinstance(told, (int, float)) else cost
        except (TypeError, ValueError):
            return None
        return cost if math.isfinite(cost) and cost >= 0 else None

    def settle(self, model: str, most: float, usage: dict | None) -> tuple[float, bool]:
        """Replace what was held by what the reply cost. A reply without usage numbers costs what
        was held. A reply that cost more than was held is charged in full and closes the gateway,
        so that the cap is passed by no reply that has not already gone out."""

        cost = self.cost_of(model, usage)
        cost = most if cost is None else cost
        with self.state.lock:
            self.state.held -= most
            self.state.spent += cost
            if cost > most:
                self.close("more_than_held")
        return cost, cost > most

    def connected(self) -> http.client.HTTPConnection:
        """A connection to the upstream. No wait on it is longer than the time the run has left."""

        target = urllib.parse.urlsplit(self.settings.upstream)
        secure = target.scheme == "https"
        wait = max(0.01, min(self.settings.upstream_timeout, self.left()))
        connection = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(
            target.hostname, target.port or (443 if secure else 80), timeout=wait)
        connection.connect()
        return connection

    def ask(self, connection: http.client.HTTPConnection, body: bytes) -> None:
        connection.request("POST", urllib.parse.urlsplit(self.settings.upstream).path.rstrip("/") + "/chat/completions",
                           body=body, headers={"Authorization": f"Bearer {self.settings.key}",
                                               "Content-Type": "application/json", "Content-Length": str(len(body))})

    def cut_at_time_limit(self, upstream: socket.socket, expired: threading.Event) -> None:
        """At the run's time limit: close the gateway, and cut off the reply still coming on this connection."""

        expired.set()
        with self.state.lock:
            self.close("time_limit")
        with contextlib.suppress(OSError):
            # The plain socket's own shutdown, also under TLS: the reading thread then meets the end at once.
            socket.socket.shutdown(upstream, socket.SHUT_RDWR)


def handler_for(gateway: Gateway):
    settings = gateway.settings

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "gateway"
        sys_version = ""

        def log_message(self, *_):
            pass

        def __getattr__(self, name: str):
            # The HTTP library answers a method by do_<METHOD>, and itself refuses one it does not find.
            # Every method comes here instead, so that PUT, DELETE or any other word is on record too.
            if name.startswith("do_"):
                return self.answer
            raise AttributeError(name)

        def send_error(self, code, message=None, explain=None):
            # The HTTP library calls this for a request it cannot read: a broken first line, headers
            # that are too long. Such a request too gets a line in the record and an answer.
            self.close_connection = True
            self.refuse(self.number(), Refused(code, "bad_request", message or "the request could not be read"),
                        getattr(self, "requestline", ""))

        def reply(self, status: int, payload: dict | bytes) -> None:
            data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            data = data.replace(settings.key.encode(), HIDDEN) if settings.key else data
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, number: int, refused: Refused, body=None) -> None:
            gateway.note("refused", number=number, from_port=self.client_address[1], method=self.command,
                         path=getattr(self, "path", None), status=refused.status, code=refused.code,
                         reason=refused.message, request=body)
            self.reply(refused.status, {"error": {"message": refused.message, "type": "gateway", "code": refused.code}})

        def allowed(self) -> bool:
            given = self.headers.get("Authorization", "")
            return hmac.compare_digest(given.encode(), f"Bearer {settings.token}".encode())

        def number(self) -> int:
            with gateway.state.lock:
                gateway.state.count += 1
                return gateway.state.count

        def body(self) -> bytes | None:
            """The request's body. None when its length is missing (for a POST), not a number or too
            large, or when it did not arrive: then the connection closes after the answer."""

            given = self.headers.get("Content-Length")
            if given is None and self.command != "POST":
                return b""
            try:
                size = int(given)
                if 0 <= size <= MAX_REQUEST_BYTES:
                    return self.rfile.read(size)
            except (TypeError, ValueError, OSError):
                pass
            self.close_connection = True
            return None

        def answer(self) -> None:
            """Every request, whatever its method: numbered, checked, and on record with its answer."""

            number = self.number()
            raw = self.body()
            try:
                body = json.loads(raw) if raw else None
            except (ValueError, RecursionError):
                body = None
            shown = body if body is not None else (raw or b"").decode("utf-8", "replace")
            try:
                ready = self.checked(raw, body)
            except Refused as refused:
                return self.refuse(number, refused, shown)
            except Exception as error:  # noqa: BLE001
                # A field of a shape the checks did not foresee is refused on record, never left unanswered.
                unread = Refused(400, "bad_request", f"the request could not be read ({type(error).__name__})")
                return self.refuse(number, unread, shown)
            if ready is None:
                gateway.note("models", number=number, from_port=self.client_address[1])
                return self.reply(200, {"object": "list", "data": [
                    {"id": name, "object": "model", "owned_by": "gateway"} for name in sorted(settings.models)]})
            self.forward(number, body, *ready)

        def checked(self, raw: bytes | None, body) -> tuple | None:
            """What a chat request sends upstream and holds, or None for the list of models. Raises Refused."""

            if not self.allowed():
                raise Refused(401, "bad_token", "the token is not this run's")
            path = self.path.rstrip("/")
            if self.command == "GET" and path in ("/v1/models", "/models"):
                return None
            if self.command not in ("GET", "POST"):
                self.close_connection = True
                raise Refused(405, "no_such_method", f"the gateway answers only GET and POST, not {self.command[:40]!r}")
            if self.command != "POST" or path not in ("/v1/chat/completions", "/chat/completions"):
                raise Refused(404, "no_such_path", "the gateway answers only for chat completions")
            if raw is None:
                raise Refused(413, "bad_request", "the request has no length, is too large, or did not arrive")
            if not isinstance(body, dict):
                raise Refused(400, "bad_request", "the request is not a JSON object")
            refusal_of(body, settings)
            out, changes = forwarded(body, settings)
            sent = json.dumps(out).encode()
            return out, changes, sent, gateway.admit(out, len(sent))

        def forward(self, number: int, body: dict, out: dict, changes: list[str], sent: bytes, most: float) -> None:
            # The request is on record before it leaves, so a reply that never comes still shows what was asked.
            gateway.note("request", number=number, from_port=self.client_address[1], request=body, changes=changes)
            stream = bool(out.get("stream"))
            reply, status, cut, asked, streamed = b"", None, "", False, False
            connection = response = timer = None
            expired = threading.Event()
            try:
                connection = gateway.connected()
                timer = threading.Timer(gateway.left(), gateway.cut_at_time_limit, (connection.sock, expired))
                timer.daemon = True
                timer.start()
                gateway.ask(connection, sent)
                asked = True
                response = connection.getresponse()
                status = response.status
                if stream and status == 200:
                    streamed = True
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
            except Exception as error:  # noqa: BLE001
                # The upstream could not be reached, or the reply stopped before its end (the upstream
                # closed, the time ran out, the box went away). Whatever it was, the reply is on record.
                if isinstance(error, http.client.IncompleteRead):
                    reply += error.partial
                cut = (f"the reply stopped before its end ({type(error).__name__})" if asked
                       else f"the upstream was not reached ({type(error).__name__})")
            finally:
                if timer is not None:
                    timer.cancel()
                for each in (response, connection):
                    if each is not None:
                        each.close()
            if expired.is_set():
                cut = "the run's time limit was reached: the reply was cut off"
            # What it cost. Nothing, when the request never went out or the upstream answered it whole
            # with an error; a whole reply by its usage numbers; and a reply cut short what was held.
            whole = asked and not cut
            if not asked or (whole and status != 200):
                usage = {"prompt_tokens": 0, "completion_tokens": 0}
            else:
                usage = usage_of(reply, stream) if whole else None
            cost, over = gateway.settle(out["model"], most, usage)
            if streamed:
                answered, data = 200, None
            elif expired.is_set():
                answered, data = 403, {"error": {"message": cut, "type": "gateway", "code": "time_limit"}}
            elif cut:
                answered, data = 502, {"error": {"message": cut, "type": "gateway", "code": "upstream"}}
            else:
                answered, data = status, reply
            text = reply.decode("utf-8", "replace")
            try:
                kept = text if stream else json.loads(text)
            except (ValueError, RecursionError):
                kept = text
            gateway.note("reply", number=number, status=answered, reply=kept,
                         usage=usage if whole and status == 200 else None, cost_usd=round(cost, 6),
                         held_usd=round(most, 6), spent_usd=round(gateway.state.spent, 6),
                         **({"cut": cut} if cut else {}), **({"more_than_held": True} if over else {}))
            if data is not None:
                self.reply(answered, data)

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # A tool may open many connections at once; the default of 5 waiting ones resets the rest.
    request_queue_size = 128


def serve(settings: Settings, host: str, port: int) -> tuple[ThreadingHTTPServer, Gateway]:
    gateway = Gateway(settings)
    return Server((host, port), handler_for(gateway)), gateway


def above_nothing(text: str) -> float:
    """A cap or a time limit: a finite number above nothing. NaN and infinity would never be reached."""

    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError(f"{text!r} is not a finite number above nothing")
    return value


def whole_above_nothing(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number above nothing")
    return value


def parse_model(text: str) -> tuple[str, tuple[float, float]]:
    name, _, prices = text.partition("=")
    try:
        price_in, price_out = (float(part) for part in prices.split(","))
    except ValueError as error:
        raise argparse.ArgumentTypeError("a model is NAME=IN,OUT, its prices in dollars for a million tokens") from error
    if not name or not all(math.isfinite(price) and price >= 0 for price in (price_in, price_out)):
        raise argparse.ArgumentTypeError("a model is NAME=IN,OUT, its prices in dollars for a million tokens")
    return name, (price_in, price_out)


def operator_fields(text: str) -> dict:
    """The fields --add puts on every request that goes upstream: a JSON object that names none of
    the fields a request carries or the gateway refuses, so that it cannot undo a limit."""

    try:
        fields = json.loads(text)
    except ValueError:
        fields = None
    if not isinstance(fields, dict):
        raise argparse.ArgumentTypeError("--add is a JSON object")
    named = sorted(set(fields) & (KNOWN_FIELDS | PROVIDER_SIDE_FIELDS))
    if named:
        raise argparse.ArgumentTypeError(f"--add may not name {', '.join(named)}: requests carry these fields, "
                                         "and the gateway sets them or refuses them")
    return fields


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", required=True, help="HOST:PORT, the address the box reaches")
    parser.add_argument("--upstream", required=True, help="the one upstream's base address, such as https://host/api/v1")
    parser.add_argument("--model", action="append", type=parse_model, required=True, metavar="NAME=IN,OUT")
    parser.add_argument("--cap-usd", type=above_nothing, required=True)
    parser.add_argument("--time-limit", type=above_nothing, required=True, help="seconds from the start")
    parser.add_argument("--record", required=True, help="the file every request and reply is written to")
    parser.add_argument("--token-file", required=True, help="where the box's throwaway token is written")
    parser.add_argument("--max-output-tokens", type=whole_above_nothing, default=8192)
    parser.add_argument("--add", type=operator_fields, default={}, metavar="JSON",
                        help="an object whose fields go on every request that is forwarded")
    args = parser.parse_args()
    key = os.environ.get(KEY_VARIABLE, "")
    if not key:
        print(f"gateway: {KEY_VARIABLE} is not set", file=sys.stderr)
        return 2
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(args.token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(token + "\n")
    host, _, port = args.listen.rpartition(":")
    settings = Settings(upstream=args.upstream, key=key, token=token, models=dict(args.model), cap_usd=args.cap_usd,
                        time_limit=args.time_limit, record=args.record, max_output_tokens=args.max_output_tokens,
                        add=args.add)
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
