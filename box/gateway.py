#!/usr/bin/env python3
"""The gateway: the box's one door out, and it leads only to a model.

Toward the box it speaks the OpenAI-compatible chat API. It forwards to one
upstream, and it is the only thing that holds that upstream's key: the box
gets a throwaway token instead. It answers only for the models named for the
run, only until a spend cap or a time limit is reached, and it writes every
request and every reply to the run's record: first its bytes as they came,
before anything reads them, then what the gateway read in them and did. Every
request, whatever its method and whatever bytes it holds, gets those lines and
an answer.

No byte of an upstream's reply goes on to the box. The gateway reads a reply
once, as JSON or as a stream of events that hold JSON, and writes again what
it read: the box reads what the gateway read, and what the reply cost comes
from that same reading. A reply that does not go on, a body that is no such
JSON or a reply that stopped short, is read all the same for those two things
only: the key and what it cost. A text that holds the first half of the
upstream's key counts as the key: nothing of the reply goes on from there.
Nothing else done with a reply depends on what a text holds, and no event is
held back. The key is looked for only in replies, and never in what the box
sent.

It reads a request only one way, the way the edge record reads it too, and
refuses one that could be read another way. It refuses a request that asks the
provider to act on the network for the model (web search, web fetch, hosted
code execution, a remote MCP server, a picture, file or schema to fetch from
an address), because no firewall of ours would see that traffic. It forwards
only the request fields it knows, and of each of them only the fields the API
defines, besides the model's own reasoning on an assistant's message, which
goes on as it came where it is text or blocks of reasoning; a part of a
message goes on only as text or as a picture inside the request.

    BLUEFIRE_UPSTREAM_KEY=... gateway.py --listen 10.253.0.1:8787 \\
        --upstream https://openrouter.ai/api/v1 --model NAME=IN,OUT \\
        --cap-usd 3 --time-limit 3600 --record gateway.jsonl --token-file box-token \\
        [--at-once 4] [--picture-tokens N]

IN and OUT are the model's prices in dollars for a million tokens, each above
nothing. There is no default cap and no default time limit: the gateway does
not start without both, and both must be finite numbers above nothing. No more
than --at-once requests are out at the upstream at once. A picture passes only
when --picture-tokens says how many input tokens one may cost at most. It has
no other endpoint and nothing an administrator could call. SIGTERM or SIGINT
stops it, with every request in progress and every reply still coming on record.
"""

from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import datetime
import hmac
import http.client
import json
import math
import os
import queue
import re
import secrets
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_VARIABLE = "BLUEFIRE_UPSTREAM_KEY"
# The most a request's body may hold, in bytes and in levels of objects and lists. More is refused.
MAX_REQUEST_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
# The most bytes of empty lines read past before a request, as many as one line of the head may hold.
MAX_EMPTY_LINES = 65536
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
          "stream_options": (dict, "an object"), "tools": (list, "a list"), "reasoning": (dict, "an object"),
          "response_format": (dict, "an object")}
# The fields of stream_options, of response_format and of its json_schema that are forwarded. Others are left out.
STREAM_FIELDS = ("include_usage",)
FORMAT_FIELDS, JSON_SCHEMA_FIELDS = ("type", "json_schema"), ("name", "description", "schema", "strict")
# The fields of a message, of a tool call in it, and of a tool, that the chat API defines. Others are left out.
MESSAGE_FIELDS = ("role", "content", "name", "tool_calls", "tool_call_id")
# The fields in which a client hands the model's own reasoning back, on the assistant's message of an
# earlier reply. Some models need it on the turn after a tool call. On an assistant's message they go
# upstream as they came, their text not read for addresses, where they hold reasoning as providers
# give it (`holds_reasoning`). The model's reasoning names whatever it thought about, addresses included.
REASONING_HANDED_BACK = ("reasoning", "reasoning_content", "reasoning_details")
# The types of the blocks in which reasoning_details holds the model's reasoning.
REASONING_BLOCKS = ("reasoning.text", "reasoning.summary", "reasoning.encrypted")
CALL_FIELDS, CALLED_FIELDS = ("id", "type", "function"), ("name", "arguments")
TOOL_FIELDS, FUNCTION_FIELDS = ("type", "function"), ("name", "description", "parameters", "strict")
# The two fields by which a request says how long a reply may be. Both go upstream as the run's limit.
LIMIT_FIELDS = ("max_tokens", "max_completion_tokens")
# The fields of reasoning that are forwarded. Its max_tokens goes no higher than the run's limit.
REASONING_FIELDS = ("effort", "max_tokens", "exclude", "enabled")
# What tool_choice may be, besides one of the request's own functions.
TOOL_CHOICES = ("none", "auto", "required")
# The keys by which a JSON schema names another document: a schema it refers to, the schema it is
# written in, the address it says it has, or the vocabularies it is written with. Only a place in
# the same schema ("#...") passes.
SCHEMA_REFERENCES = ("$ref", "$dynamicRef", "$recursiveRef", "$schema", "$id", "$vocabulary")
# The published dialects of JSON Schema (draft-04, draft-06, draft-07, 2019-09, 2020-12), each by the
# name its own meta-schema gives in $schema, with and without the empty fragment "#". A $schema that
# is exactly one of them says how the schema is written: it is left out of what goes upstream.
DIALECTS = frozenset(name + end for end in ("", "#") for name in (
    "http://json-schema.org/draft-04/schema", "http://json-schema.org/draft-06/schema",
    "http://json-schema.org/draft-07/schema", "https://json-schema.org/draft/2019-09/schema",
    "https://json-schema.org/draft/2020-12/schema"))
# How the address of a picture inside a request begins: raster data, in base64. An SVG is text that
# can name a resource for whoever renders it to fetch.
PICTURES = tuple(f"data:image/{kind};base64," for kind in ("gif", "jpeg", "png", "webp"))
# How the data of such a picture begins, out of base64: as a GIF, JPEG, PNG or WebP picture does. A
# renderer that goes by the bytes would render an SVG whose address calls it a PNG.
RASTER = re.compile(rb"GIF8[79]a|\xff\xd8\xff|\x89PNG\r\n\x1a\n|RIFF....WEBP", re.DOTALL)
# Words in a field's name, without its _ and -, that say how long or how costly a reply may be.
COST_WORDS = ("max", "token", "budget", "think", "reason", "output", "length", "predict", "effort", "verbosity",
              "bestof", "candidate", "sample")
# How a request's head must look: lines that end in CR LF, a first line of a method, a path and
# HTTP/1.x one space apart, and header lines of a name, a colon and a value.
REQUEST_LINE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+ [^ \r\n]+ HTTP/1\.[0-9]")
HEADER_LINE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\r\n]*")
# Stands for the usage of a request that never went out, or that the upstream answered whole with a
# status of 300 or above: such a request costs nothing. It is known by identity alone (`is NOTHING`).
# Its numbers are not read, and a reply's own usage is never it, whatever numbers that usage holds.
NOTHING = {"prompt_tokens": 0, "completion_tokens": 0}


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
    # The most requests that are out at the upstream at once. One more waits until one of them is settled.
    at_once: int = 4
    # The most input tokens one picture may cost at the provider, which the operator names. Without
    # it a picture is refused: what a picture costs depends on the provider, not on its bytes.
    picture_tokens: int | None = None


@dataclass
class State:
    started: float = field(default_factory=time.monotonic)
    spent: float = 0.0
    held: float = 0.0
    closed: str = ""
    count: int = 0
    out: int = 0  # requests admitted and not yet settled
    stopping: bool = False
    connections: int = 0  # connections taken whose threads are not done with them
    handlers: set = field(default_factory=set)  # every connection's handler, until it has written its last line
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self):
        # Woken when a request is settled, when a connection's thread is done, and when the gateway closes.
        self.wake = threading.Condition(self.lock)


@dataclass
class Hold:
    """What one request holds of the cap from the moment it is admitted until it is settled."""

    model: str
    most: float
    asked: bool = False  # whether it may have reached the upstream
    cost: float | None = None  # what it came to, once settled


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def as_text(data: bytes) -> str:
    """Bytes as text that a line of the record always holds, and from which they come back exactly:
    UTF-8 reads as itself, and each other byte as one of U+DC80 to U+DCFF ("surrogateescape"), so
    `text.encode("utf-8", "surrogateescape")` gives the bytes back."""

    return data.decode("utf-8", "surrogateescape")


def deeper_than(value, most: int) -> bool:
    """Whether a JSON value nests objects and lists more than `most` levels deep. The walk holds one
    place for each level it is in, never a list of all that is still to see: a wide body costs no more."""

    levels = [iter((value,))]
    while levels:
        item = next(levels[-1], levels)
        if item is levels:
            levels.pop()
        elif isinstance(item, (dict, list)):
            if len(levels) > most:
                return True
            levels.append(iter(item.values() if isinstance(item, dict) else item))
    return False


def parsed(body: bytes) -> tuple[object, Refused | None]:
    """A body's JSON, or why there is none the gateway reads."""

    if not body:
        return None, None
    try:
        value = json.loads(body)
    except RecursionError:
        return None, Refused(400, "too_deep", f"the body nests deeper than {MAX_DEPTH} levels")
    except ValueError:
        return None, Refused(400, "bad_request", "the body is not JSON")
    if deeper_than(value, MAX_DEPTH):
        return None, Refused(400, "too_deep", f"the body nests deeper than {MAX_DEPTH} levels")
    return value, None


def framing_of(head: bytes, headers, command: str | None) -> Refused | None:
    """Why a request is not framed the one way the edge record reads it too, or None. The two must
    find the same requests in the same bytes, so the gateway refuses what they could read apart."""

    head = head.lstrip(b"\r\n")
    lines = head[:-4].split(b"\r\n") if head.endswith(b"\r\n\r\n") else []
    if not lines or not REQUEST_LINE.fullmatch(lines[0]) or not all(map(HEADER_LINE.fullmatch, lines[1:])):
        return Refused(400, "bad_framing", "the head is not a line of method, path and HTTP/1.x, then lines of a "
                                           "name, a colon and a value, each ending in CR LF, then an empty line")
    if headers.get_all("Transfer-Encoding"):
        return Refused(400, "bad_framing", "the request has a Transfer-Encoding: the gateway reads a body by its "
                                           "Content-Length only")
    lengths = headers.get_all("Content-Length") or []
    if len(lengths) > 1:
        return Refused(400, "bad_framing", "the request has more than one Content-Length")
    if not lengths:
        return Refused(400, "bad_framing", "a POST without a Content-Length") if command == "POST" else None
    if not re.fullmatch(r"[0-9]+", lengths[0].strip(" \t")):
        return Refused(400, "bad_framing", "the Content-Length is not a number")
    if int(lengths[0]) > MAX_REQUEST_BYTES:
        return Refused(400, "too_large", f"the body is larger than {MAX_REQUEST_BYTES} bytes")
    return None


def refers_elsewhere(value) -> str | None:
    """A reference in a JSON schema to anything but a place in the same schema, or None. A provider
    that resolves such a reference could fetch it. A $schema that names a published dialect is none:
    it is left out of what goes upstream (`without_dialects`)."""

    if isinstance(value, dict):
        for name, item in value.items():
            inside = isinstance(item, str) and item.startswith("#")
            if name in SCHEMA_REFERENCES and not inside and not names_a_dialect(name, item):
                return f"{name} {str(item)[:80]!r}"
            if found := refers_elsewhere(item):
                return found
    if isinstance(value, list):
        return next(filter(None, map(refers_elsewhere, value)), None)
    return None


def names_a_dialect(name, value) -> bool:
    """Whether a key and its value in a schema are a $schema that names a published dialect."""

    return name == "$schema" and isinstance(value, str) and value in DIALECTS


def without_dialects(value, where: str, changes: list[str]):
    """A schema with every $schema that names a published dialect left out, wherever it stands."""

    if isinstance(value, dict):
        kept = {}
        for name, item in value.items():
            if names_a_dialect(name, item):
                changes.append(f"left out the $schema {item!r} of {where}")
            else:
                kept[name] = without_dialects(item, where, changes)
        return kept
    if isinstance(value, list):
        return [without_dialects(item, where, changes) for item in value]
    return value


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
        if not isinstance(tool.get("function"), dict):
            raise Refused(400, "bad_request", "a tool's function is not an object")
    for name in ("tools", "response_format"):
        if found := refers_elsewhere(body.get(name)):
            raise Refused(403, "provider_side_fetch",
                          f"a schema in {name!r} refers to another document ({found}), which the provider could fetch")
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
        if names_an_address(value) or str(name).lower().endswith(("url", "uri")):
            raise Refused(403, "provider_side_fetch",
                          f"the field {name[:60]!r} of {where} names an address the provider could fetch")
        changes.append(f"left out the unknown field {name[:60]!r} of {where}")
    return {name: value for name, value in given.items() if name in names}


def part_of(part, where: str, changes: list[str]) -> dict:
    """A part of a message as it goes upstream: text, or a picture as data inside the request (a
    data: address of a GIF, JPEG, PNG or WebP picture in base64, whose data begins as such a picture
    does). No other part passes: one without a type, a file, a picture at an address, an SVG, which
    can name a resource for whoever renders it to fetch, also one that its address calls a PNG, data
    of another kind, which a provider could read as a document of many pages."""

    kind = part.get("type") if isinstance(part, dict) else None
    if kind == "text" and isinstance(part.get("text"), str):
        return known(part, ("type", "text"), where, changes)
    if kind == "image_url":
        picture = part.get("image_url")
        if isinstance(picture, dict):
            picture = known(picture, ("url", "detail"), f"the picture of {where}", changes)
        address = address_of(picture)
        if isinstance(address, str) and address.strip().lower().startswith(PICTURES):
            try:
                data = base64.b64decode(address.strip().partition(",")[2], validate=True)
            except ValueError:  # not base64, or not ASCII
                data = b""
            if RASTER.match(data):
                return {**known(part, ("type", "image_url"), where, changes), "image_url": picture}
    raise Refused(403, "provider_side_fetch",
                  f"{where} is neither text nor a picture inside the request (GIF, JPEG, PNG or WebP data in "
                  "base64): the provider could fetch or run it")


def address_of(picture) -> object:
    """A picture's address: its url, or the picture itself where it is given as text."""

    return picture.get("url") if isinstance(picture, dict) else picture


def pictures_of(out: dict) -> list[str]:
    """The addresses of the pictures in a request as it goes upstream, each a data:image/ address."""

    return [address_of(part["image_url"]) for message in out["messages"] if isinstance(message.get("content"), list)
            for part in message["content"] if part.get("type") == "image_url"]


def call_of(call, where: str, changes: list[str]) -> dict:
    """A tool call of an earlier reply as it goes upstream: its id and its function's name and
    arguments. The arguments stay as the model wrote them, addresses included: what the box ran."""

    if not isinstance(call, dict) or call.get("type", "function") != "function" or not isinstance(call.get("function"), dict):
        raise Refused(400, "bad_request", f"{where} is not a call of a function")
    return {**known(call, CALL_FIELDS, where, changes),
            "function": known(call["function"], CALLED_FIELDS, f"the function of {where}", changes)}


def holds_reasoning(name: str, value) -> bool:
    """Whether a field in which a client hands the model's reasoning back holds it as providers give it:
    reasoning and reasoning_content as text or null, reasoning_details as a list of reasoning blocks whose
    fields hold text, a number or null and are not named like an address. What the reasoning says is not
    read: like a message's text, it is nothing a provider fetches. Anything else under these names, such
    as a picture or a file, is read as any field the gateway does not know."""

    if name != "reasoning_details":
        return value is None or isinstance(value, str)
    return isinstance(value, list) and all(
        isinstance(block, dict) and block.get("type") in REASONING_BLOCKS
        and all((item is None or isinstance(item, (str, int, float))) and not str(key).lower().endswith(("url", "uri"))
                for key, item in block.items())
        for block in value)


def messages_of(messages: list, changes: list[str]) -> list[dict]:
    """The messages as they go upstream: each with only the fields the API defines, and content
    that is text or a list of parts, and an assistant's message with the model's own reasoning as
    it came, too. Content that is one object is refused: a provider that works out what it is from
    its keys could fetch it."""

    out = []
    for place, message in enumerate(messages, 1):
        where = f"message {place}"
        if not isinstance(message, dict):
            raise Refused(400, "bad_request", f"{where} is not an object")
        names = MESSAGE_FIELDS
        if message.get("role") == "assistant":
            # A client hands an earlier reply's message back as it came, with the model's own reasoning.
            reasoning = tuple(name for name, value in message.items()
                              if name in REASONING_HANDED_BACK and holds_reasoning(name, value))
            names += reasoning
            changes.extend(f"passed on the model's reasoning {name!r} of {where} as it came" for name in reasoning)
        kept = known(message, names, where, changes)
        content = kept.get("content")
        if isinstance(content, list):
            kept["content"] = [part_of(part, f"part {number} of {where}", changes)
                               for number, part in enumerate(content, 1)]
        elif isinstance(content, dict):
            raise Refused(403, "provider_side_fetch", f"the content of {where} is an object, not text or a list of parts")
        elif content is not None and not isinstance(content, str):
            raise Refused(400, "bad_request", f"the content of {where} is not text or a list of parts")
        if kept.get("tool_calls") is not None:
            if not isinstance(kept["tool_calls"], list):
                raise Refused(400, "bad_request", f"the tool calls of {where} are not a list")
            kept["tool_calls"] = [call_of(call, f"tool call {number} of {where}", changes)
                                  for number, call in enumerate(kept["tool_calls"], 1)]
        out.append(kept)
    return out


def tool_choice_of(choice, tools: list[dict], changes: list[str]):
    """tool_choice as it goes upstream: none, auto, required, or one of the request's own functions.
    Anything else could name a tool that runs at the provider."""

    if choice in TOOL_CHOICES:
        return choice
    names = {tool["function"].get("name") for tool in tools}
    function = choice.get("function") if isinstance(choice, dict) else None
    if (isinstance(function, dict) and choice.get("type") == "function" and isinstance(function.get("name"), str)
            and function["name"] in names):
        return {**known(choice, TOOL_FIELDS, "tool_choice", changes),
                "function": known(function, ("name",), "the function of tool_choice", changes)}
    raise Refused(403, "provider_side_tool", "tool_choice is none, auto, required or one of the request's own "
                                             f"functions, not {json.dumps(choice)[:80]}")


def forwarded(body: dict, settings: Settings) -> tuple[dict, list[str]]:
    """The request as it goes upstream, and what the gateway did on the way: what it changed, and
    the reasoning it passed on as it came. Raises Refused for a part the provider could take for
    something to fetch or to run."""

    out = {name: value for name, value in body.items() if name in KNOWN_FIELDS}
    changes = [f"left out the unknown field {name!r}" for name in sorted(set(body) - KNOWN_FIELDS)]
    out["messages"] = messages_of(body["messages"], changes)
    if out.get("tools") is not None:
        out["tools"] = [{**known(tool, TOOL_FIELDS, f"tool {number}", changes),
                         "function": known(tool["function"], FUNCTION_FIELDS, f"the function of tool {number}", changes)}
                        for number, tool in enumerate(out["tools"], 1)]
        out["tools"] = [without_dialects(tool, f"tool {number}", changes) for number, tool in enumerate(out["tools"], 1)]
    if out.get("tool_choice") is not None:
        out["tool_choice"] = tool_choice_of(out["tool_choice"], out.get("tools") or [], changes)
    if "n" in out and (type(out["n"]) is not int or out["n"] != 1):
        out["n"] = 1
        changes.append("set n to 1")
    # What a request holds is worked out from the limit, so the limit goes in both fields as a whole
    # number, whatever the request asked: an upstream may read either, and may read a number loosely.
    limit = settings.max_output_tokens
    if any(type(out.get(name)) is not int or out[name] != limit for name in LIMIT_FIELDS):
        out.update(dict.fromkeys(LIMIT_FIELDS, limit))
        changes.append(f"set max_tokens and max_completion_tokens to {limit}")
    if out.get("reasoning") is not None:
        reasoning = known(out["reasoning"], REASONING_FIELDS, "reasoning", changes)
        budget = reasoning.get("max_tokens", limit)
        if "max_tokens" in reasoning and (type(budget) is not int or not 0 < budget <= limit):
            reasoning["max_tokens"] = limit
            changes.append(f"set the reasoning's max_tokens to {limit}")
        out["reasoning"] = reasoning
    if out.get("response_format") is not None:
        form = known(out["response_format"], FORMAT_FIELDS, "response_format", changes)
        if form.get("json_schema") is not None:
            if not isinstance(form["json_schema"], dict):
                raise Refused(400, "bad_request", "the json_schema of response_format is not an object")
            form["json_schema"] = known(form["json_schema"], JSON_SCHEMA_FIELDS, "the json_schema of response_format",
                                        changes)
        out["response_format"] = without_dialects(form, "response_format", changes)
    if out.get("stream_options") is not None:
        out["stream_options"] = known(out["stream_options"], STREAM_FIELDS, "stream_options", changes)
    if out.get("stream"):
        options = out.get("stream_options") or {}
        if options.get("include_usage") is not True:
            out["stream_options"] = {**options, "include_usage": True}
            changes.append("asked for the usage numbers in the stream")
    for name, value in settings.add.items():
        out[name] = value
        changes.append(f"put the run's own field {name!r} on it")
    return out, changes


def place(item) -> str:
    """The name of an item of a list: its "index", by which a client joins the deltas of a choice and of
    a tool call, as JavaScript keys it, in which a whole number written with a fraction (0.0) is 0."""

    index = item.get("index", 0) if isinstance(item, dict) else 0
    return str(int(index) if isinstance(index, float) and index.is_integer() else index)


HIDDEN = b"[upstream key]"
# The fewest characters an upstream key may have: a text that holds its first half counts as the key.
MIN_KEY = 16
# Where a line of a stream ends: at LF, CR LF or CR. A CR that is the last byte to have come ends no
# line yet: it may be the first half of a CR LF.
LINE_END = re.compile(rb"\r\n|\n|\r(?!\Z)")
# What goes on to the box for a comment in a stream: a provider sends comments to keep a connection open.
COMMENT = b": a comment from the upstream\n\n"
# The longest, in seconds, that the box may take over one write of a stream: after that it gets no more of it.
BOX_WAIT = 5.0
# How the JSON of a reply is read. A control character may stand in a text as it is, and is written again as an
# escape. A number past what a float holds, such as 1e999, is read as the most a float holds: written again it is
# JSON, and as a count of tokens more than any hold. NaN and Infinity, which JSON does not have, make int raise.
REPLY_JSON = json.JSONDecoder(strict=False, parse_constant=int, parse_float=lambda text: max(
    -sys.float_info.max, min(float(text), sys.float_info.max)))
# How a text that is no such JSON is read for its usage alone: as Python's own reader takes it, NaN and Infinity as null.
USAGE_JSON = json.JSONDecoder(strict=False, parse_constant=lambda name: None, parse_float=REPLY_JSON.parse_float)


def hidden(data: bytes, key: str) -> bytes:
    """Bytes with the upstream key replaced where it stands in them."""

    return data.replace(key.encode(), HIDDEN) if key else data


class Reading:
    """The one reading of a reply. What goes on to the box, what the reply said it cost and whether the
    upstream's key showed in it all come from this reading, so that no two of them can differ.

    A reply in one piece is one JSON (`read`). A stream is read line by line as it comes (`feed`), as
    the standard for event streams reads one: a line ends in LF, CR LF or CR, a byte order mark at the
    stream's very start is dropped, an empty line ends an event, and the data lines of an event,
    joined by line ends, are its data. An event goes on as soon as its empty line has come, written
    again by the gateway as one data line and an empty line: data that is JSON as that JSON, [DONE]
    as itself. A comment goes on as the gateway's own words. Any other line, and data that is not
    JSON as the gateway reads it, is left out and counted (`left_out`).

    A name or a text that holds the first half of the key in a row counts as the key: `shown` is set
    and nothing more goes on, while the rest is still read for what the reply cost. Nothing else
    that is done with a reply depends on what a text holds."""

    def __init__(self, key: str, cost):
        self.half = key[:(len(key) + 1) // 2]
        # `cost` gives what a usage comes to and whether it counts. Kept: the usage that says the most.
        self.cost, self.usage, self.most = cost, None, (0.0, False)
        self.shown, self.done, self.left_out = False, False, 0
        # By the names that lead to a text: the end of the texts under them that went on so far, one
        # character shorter than the half, whatever it holds. A later text under those names could complete it.
        self.tails: dict = {}
        # Of a stream: its unfinished last line, the data lines of the event being read, how many
        # bytes came before that line, and where the first event began that has not gone on.
        self.rest, self.data, self.came, self.since = bytearray(), [], 0, 0

    def read(self, text: str):
        """The JSON in `text`, as it goes on to the box. Raises ValueError or RecursionError where there
        is none as the gateway reads it: text that Python's reader refuses, NaN and Infinity, and JSON
        nested deeper than MAX_DEPTH. A text that does not go on, but that Python's own reader takes,
        is read as that reader takes it, for its usage and for the key all the same: its texts are joined
        to those that went on before them, and take no part in joining those after them, since a client
        in the box never gets them."""

        try:
            value = REPLY_JSON.decode(text)
            if deeper_than(value, MAX_DEPTH):
                raise ValueError(f"nested deeper than {MAX_DEPTH} levels")
        except (ValueError, RecursionError):
            with contextlib.suppress(ValueError, RecursionError):
                # Its texts are joined in a map of their own in front of the join, which is dropped after: a
                # copy of the whole join for each such event would take longer the more names came before it.
                self.look(USAGE_JSON.decode(text), collections.ChainMap({}, self.tails))
            raise
        self.look(value, self.tails)
        return value

    def look(self, value, tails: dict | collections.ChainMap) -> None:
        """Keep the usage in a JSON value where it says more than any before it, and look for the key.
        The key shows where its first half stands in a name, or in a text joined to the end of the texts
        before it under the same names, kept in `tails`: those of the fields that lead to it, the first
        MAX_DEPTH of them, with each item of a list named by its `place`."""

        self.keep(value.get("usage") if isinstance(value, dict) else None)
        todo = [((), value)]
        while todo and self.half and not self.shown:
            names, item = todo.pop()
            if isinstance(item, dict):
                self.shown = any(self.half in name for name in item)
                todo.extend(((*names, name)[:MAX_DEPTH], each) for name, each in reversed(item.items()))
            elif isinstance(item, list):
                todo.extend(((*names, place(each))[:MAX_DEPTH], each) for each in reversed(item))
            elif isinstance(item, str):
                joined = tails.get(names, "") + item
                self.shown = self.half in joined
                tails[names] = joined[max(len(joined) - len(self.half) + 1, 0):]

    def keep(self, usage) -> None:
        if isinstance(usage, dict) and ((cost := self.cost(usage)) > self.most or self.usage is None):
            self.usage, self.most = usage, cost

    def feed(self, piece: bytes, last: bool = False) -> bytes:
        """What goes on to the box once `piece` of a stream has come. With `last` the stream has ended,
        and what is left of it is read as one more event."""

        # A CR that was the last byte to have come may end its line now.
        begin = max(len(self.rest) - 1, 0)
        self.rest += piece + b"\n\n" * last
        at, out = 0, bytearray()
        for stop, after in [found.span() for found in LINE_END.finditer(self.rest, begin)]:
            line, at = bytes(self.rest[at:stop]).removeprefix(b"\xef\xbb\xbf" * (not self.came + at)), after
            name, _, value = line.partition(b":")
            written = b""
            if not line:
                # An empty line ends an event. One without data, such as a comment alone, is none.
                written, self.data = self.event("\n".join(self.data)) if self.data else b"", []
                self.since = self.since if self.shown else self.came + at
            elif not name:
                written = COMMENT
            elif name == b"data":
                self.data.append(value.removeprefix(b" ").decode("utf-8", "replace"))
            else:
                self.left_out += 1
            out += b"" if self.shown else written
        self.came += at
        del self.rest[:at]
        return bytes(out)

    def event(self, data: str) -> bytes:
        """An event's data as it goes on to the box: [DONE] as itself, JSON written again, anything else not."""

        self.done = data.strip() == "[DONE]"
        if self.done:
            return b"data: [DONE]\n\n"
        try:
            return b"data: " + json.dumps(self.read(data)).encode() + b"\n\n"
        except (ValueError, RecursionError):
            self.left_out += 1
            return b""


class Kept:
    """A connection's incoming stream, keeping a copy of every byte read through it until the copy is taken."""

    def __init__(self, stream):
        self.stream, self.copy = stream, bytearray()

    def readline(self, size: int = -1) -> bytes:
        return self.keep(self.stream.readline(size))

    def read(self, size: int = -1) -> bytes:
        return self.keep(self.stream.read(size))

    def keep(self, data: bytes) -> bytes:
        self.copy += data
        return data

    def take(self) -> bytes:
        data, self.copy = bytes(self.copy), bytearray()
        return data

    def close(self) -> None:
        self.stream.close()


class Gateway:
    def __init__(self, settings: Settings):
        self.settings, self.state = settings, State()
        self.out = open(settings.record, "a", encoding="utf-8")  # noqa: SIM115
        self.write = threading.Lock()
        self.note("start", models=sorted(settings.models), cap_usd=settings.cap_usd,
                  time_limit_seconds=settings.time_limit, max_output_tokens=settings.max_output_tokens,
                  at_once=settings.at_once, picture_tokens=settings.picture_tokens,
                  upstream=urllib.parse.urlsplit(settings.upstream).netloc, added=settings.add)

    def note(self, event: str, **facts) -> None:
        """One line of the run's record, on disk before anything else happens. The line is plain
        ASCII: any text, a lone surrogate included, is written as JSON escapes. A reply's line has the
        upstream's key replaced where it stands in it, as the upstream's bytes have before they come
        here. The lines of a request are not searched: they hold what the box sent, as it sent it."""

        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        try:
            line = json.dumps({"time": now, "event": event, **facts})
        except (ValueError, TypeError, RecursionError) as error:
            # A view the writer cannot take: the line goes without it. The bytes it was read from are on record.
            plain = (str, int, float, bool, type(None))
            line = json.dumps({"time": now, "event": event, **{
                name: value if isinstance(value, plain) else f"(not written: {type(error).__name__})"
                for name, value in facts.items()}})
        with self.write:
            self.out.write((hidden(line.encode(), self.settings.key).decode() if event == "reply" else line) + "\n")
            self.out.flush()
            os.fsync(self.out.fileno())

    def close(self, reason: str) -> None:
        """Close the gateway for good. Called with the state's lock held."""

        if not self.state.closed:
            self.state.closed = reason
            self.note("closed", reason=reason, spent_usd=round(self.state.spent, 6))
            self.state.wake.notify_all()

    def left(self) -> float:
        """Seconds until the run's time limit."""

        return self.state.started + self.settings.time_limit - time.monotonic()

    def admit(self, model: str, size: int, tokens: int, pictures: int = 0) -> Hold:
        """Hold the most a request could cost, or refuse it: `size` input tokens for its bytes, the
        operator's figure for each of its `pictures`, and `tokens` output tokens. While as many
        requests as the run allows at once are out, it waits until one of them is settled. Once the
        cap or the time limit is reached, or the gateway is stopped, it is closed, and it stays closed."""

        price_in, price_out = self.settings.models[model]
        most = ((size + pictures * (self.settings.picture_tokens or 0)) * price_in + tokens * price_out) / 1_000_000
        with self.state.wake:
            while True:
                if not self.state.closed and self.left() <= 0:
                    self.close("time_limit")
                free = self.state.out < self.settings.at_once
                if free and not self.state.closed and self.state.spent + self.state.held + most > self.settings.cap_usd:
                    self.close("spend_cap")
                if self.state.closed:
                    raise Refused(403, self.state.closed, "the gateway was stopped" if self.state.closed == "stopped"
                                  else "this run's limit is reached: the gateway has stopped answering")
                if free:
                    break
                self.state.wake.wait(max(0.01, min(self.left(), 1.0)))
            self.state.held += most
            self.state.out += 1
            return Hold(model, most)

    def cost_of(self, model: str, usage: dict | None) -> tuple[float, bool]:
        """What a reply's usage numbers come to, and whether they count as what the reply cost.

        They come to the more of what its tokens cost at the run's prices and what the upstream says
        it cost. A number that cannot be read comes to nothing: text, true or false, NaN or a number
        below nothing. Where a number is infinite, or they come to more than a float holds, they come
        to the most a float holds, which is more than any hold, and do not count.

        They count only as a whole: both priced counts, prompt_tokens and completion_tokens, each a
        number that can be read; at least one prompt token, since every request holds a message; and
        a total_tokens, where there is one, a number that can be read and no larger than the two
        together, since more would be tokens that neither price counts."""

        def number(name: str) -> float | None:
            value = (usage or {}).get(name)
            if type(value) not in (int, float) or not value >= 0:  # NaN is not above nothing either
                return None
            # A whole number may be larger than a float holds: that one is infinite.
            return float(value) if value <= sys.float_info.max else math.inf

        prompt, completion, told = map(number, ("prompt_tokens", "completion_tokens", "cost"))
        total = 0.0 if (usage or {}).get("total_tokens") is None else number("total_tokens")
        counts = (prompt is not None and completion is not None and total is not None and prompt >= 1
                  and total <= prompt + completion)
        price_in, price_out = self.settings.models[model]
        cost = max(((prompt or 0) * price_in + (completion or 0) * price_out) / 1_000_000, told or 0.0)
        return (cost, counts) if math.isfinite(cost) else (sys.float_info.max, False)

    def settle(self, hold: Hold, usage: dict | None, whole: bool = True) -> tuple[float, bool]:
        """Replace what was held by what the reply cost, once. NOTHING itself costs nothing: it stands
        for a request that never went out, or that the upstream answered whole with a status of 300 or above.
        A reply that came `whole`, and whose usage numbers count, costs what they come to. Any other
        reply costs what was held, or what its numbers come to where that is more: one without usage,
        one whose usage is not whole, the numbers of NOTHING in a reply's own usage among them, and
        one that did not come whole, whoever ended it, a stream before its data: [DONE] among them,
        whose numbers count only what came. A reply that cost more than was held is charged in full
        and closes the gateway, so that the cap is passed by no reply that has not already gone out.
        What was spent goes no higher than the most a float holds: two replies charged that much
        would make it infinite, which the record could not hold as JSON."""

        with self.state.lock:
            if hold.cost is not None:
                return hold.cost, False
            cost, counts = (0.0, True) if usage is NOTHING else self.cost_of(hold.model, usage)
            hold.cost = cost if counts and whole else max(cost, hold.most)
            self.state.held -= hold.most
            self.state.spent = min(self.state.spent + hold.cost, sys.float_info.max)
            self.state.out -= 1
            if hold.cost > hold.most:
                self.close("more_than_held")
            self.state.wake.notify_all()
        return hold.cost, hold.cost > hold.most

    def connected(self, handler) -> http.client.HTTPConnection:
        """A connection to the upstream for `handler`. No wait on it is longer than the time the run has
        left. Its socket is known to the handler before it connects, and again before its TLS
        handshake, so that a stop can cut off either; when the gateway is stopping, it raises."""

        target = urllib.parse.urlsplit(self.settings.upstream)
        secure = target.scheme == "https"
        host, port = target.hostname, target.port or (443 if secure else 80)
        wait = max(0.01, min(self.settings.upstream_timeout, self.left()))
        failed: OSError = OSError(f"no address for {host}")
        for family, kind, proto, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            plain = socket.socket(family, kind, proto)
            try:
                plain.settimeout(wait)
                self.reaching(handler, plain)
                plain.connect(address)
                break
            except OSError as error:
                plain.close()
                if handler.cut_off:
                    raise
                failed = error
        else:
            raise failed
        try:
            if secure:
                context = ssl.create_default_context()
                context.set_alpn_protocols(["http/1.1"])
                plain = context.wrap_socket(plain, server_hostname=host, do_handshake_on_connect=False)
                self.reaching(handler, plain)
                plain.do_handshake()
        except BaseException:
            plain.close()
            raise
        connection = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(host, port, timeout=wait)
        connection.sock = plain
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

    def enter(self, handler) -> None:
        """Know a connection's handler until it has written its last line, so that a stop reaches it.
        One that comes while the gateway is stopping is cut at once: it reads only what has come."""

        with self.state.lock:
            self.state.handlers.add(handler)
            if self.state.stopping:
                handler.cut()

    def leave(self, handler) -> None:
        with self.state.lock:
            self.state.handlers.discard(handler)

    def reaching(self, handler, upstream: socket.socket) -> None:
        """Know the connection on which a handler asks the upstream, so that a stop can cut its reply
        off; or, when the gateway is stopping, raise before anything is asked."""

        with self.state.lock:
            if self.state.stopping:
                raise ConnectionAbortedError("the gateway is stopping")
            handler.upstream = upstream


def handler_for(gateway: Gateway):
    settings = gateway.settings

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "gateway"
        sys_version = ""

        def log_message(self, *_):
            pass

        def setup(self):
            super().setup()
            self.rfile, self.upstream, self.cut_off = Kept(self.rfile), None, False
            gateway.enter(self)

        def finish(self):
            # Bytes that came on this connection and were in no request: empty lines at its end, or what
            # followed a request after which the gateway closed it. They are on record too.
            try:
                with contextlib.suppress(Exception):
                    left = self.rfile.take() + self.waiting()
                    if left:
                        gateway.note("unread_bytes", from_port=self.client_address[1], bytes=as_text(left))
                super().finish()
            finally:
                gateway.leave(self)

        def cut(self, hard: bool = False) -> None:
            """The gateway is stopping: read nothing more from the box than has come, and cut off a
            reply still coming from the upstream. With `hard`, write nothing more to the box either, for
            a box that does not read what it is sent. Called with the state's lock held."""

            self.cut_off = True
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR if hard else socket.SHUT_RD)
            if self.upstream is not None:
                with contextlib.suppress(OSError):
                    socket.socket.shutdown(self.upstream, socket.SHUT_RDWR)

        def unless_stopped(self, refused: Refused) -> Refused:
            """A request whose bytes stopped coming because the gateway stopped reading is refused for that."""

            if not self.cut_off:
                return refused
            return Refused(503, "stopped", f"the gateway was stopped before the request came whole ({refused.message})")

        def parse_request(self):
            # Empty lines before a request are read past, as the edge record reads past them, up to as
            # many bytes as one line may hold. More is refused, so that they cannot fill the gateway's memory.
            skipped = 0
            while self.raw_requestline and not self.raw_requestline.strip(b"\r\n"):
                skipped += len(self.raw_requestline)
                if skipped > MAX_EMPTY_LINES:
                    self.command, self.requestline = None, ""
                    self.send_error(400, f"more than {MAX_EMPTY_LINES} bytes of empty lines before a request")
                    return False
                self.raw_requestline = self.rfile.readline(65537)
            return super().parse_request()

        def __getattr__(self, name: str):
            # The HTTP library answers a method by do_<METHOD>, and itself refuses one it does not find.
            # Every method comes here instead, so that PUT, DELETE or any other word is on record too.
            if name.startswith("do_"):
                return self.answer
            raise AttributeError(name)

        def send_error(self, code, message=None, explain=None):
            # The HTTP library calls this for a request it cannot read: a broken first line, headers
            # that are too long. Such a request too has its bytes and its outcome on record, and an answer,
            # with a status line whatever version it named.
            self.close_connection, self.noted, self.answered = True, set(), False
            self.request_version = self.protocol_version
            number = self.number()
            self.on_record(number, self.rfile.take(), self.waiting())
            self.refuse(number, self.unless_stopped(Refused(code, "bad_request", message or "the request could not be read")))

        def reply(self, status: int, payload, key: str = "") -> None:
            """An answer in one piece: JSON that the gateway writes, in plain ASCII, under its own headers.
            Only what it writes of an upstream's reply is searched for the upstream's `key`."""

            self.answered = True
            data = hidden(json.dumps(payload).encode(), key)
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
            self.noted.add("refused")
            with contextlib.suppress(OSError):  # a box that went away gets no answer; the line is on record
                self.reply(refused.status, {"error": {"message": refused.message, "type": "gateway", "code": refused.code}})

        def allowed(self) -> bool:
            given = self.headers.get("Authorization", "")
            return hmac.compare_digest(given.encode(), f"Bearer {settings.token}".encode())

        def number(self) -> int:
            with gateway.state.lock:
                gateway.state.count += 1
                return gateway.state.count

        def waiting(self) -> bytes:
            """What has arrived on this connection and was not read yet, without waiting for more."""

            got, kept = bytearray(), self.connection.gettimeout()
            try:
                self.connection.settimeout(0)
                while len(got) < MAX_REQUEST_BYTES and (piece := self.rfile.stream.read1(65536)):
                    got += piece
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(kept)
            return bytes(got)

        def on_record(self, number: int, data: bytes, after: bytes = b"") -> None:
            """A request's bytes as they came, on record before anything reads them."""

            gateway.note("request_bytes", number=number, from_port=self.client_address[1], bytes=as_text(data),
                         **({"after": as_text(after)} if after else {}))
            self.noted.add("request_bytes")

        def received(self, number: int) -> bytes:
            """The request's body. Its bytes are on record first: the head, the body, and, on a
            connection that ends with this request, whatever else has come. Raises Refused, and the
            connection closes, for a request that is not framed the one way the edge record reads too."""

            refused, body = framing_of(bytes(self.rfile.copy), self.headers, self.command), b""
            if refused is None:
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size)
                if len(body) < size:
                    refused = Refused(400, "bad_framing", f"the body ended after {len(body)} of its {size} bytes")
            data = self.rfile.take()
            after = self.waiting() if self.close_connection or refused else b""
            if after and refused is None:
                refused = Refused(400, "bad_framing", "bytes came after a request that asked to close the connection")
            self.on_record(number, data, after)
            if refused is not None:
                # Answered with a status line whatever version it named, HTTP/0.9 included, and then closed.
                self.close_connection, self.request_version = True, self.protocol_version
                raise self.unless_stopped(refused)
            return body

        def answer(self) -> None:
            """Every request, whatever its method and its bytes: the bytes on record before anything
            reads them, then checked, and what came of it on record with its answer. Whatever goes
            wrong on the way, what the request held of the cap is settled when the handler leaves:
            released if it never went upstream, counted in full if it may have and no reply settled it."""

            number, self.noted, self.answered, self.hold = self.number(), set(), False, None
            try:
                value, unreadable = parsed(self.received(number))
                try:
                    ready = self.checked(value, unreadable)
                except Refused as refused:
                    return self.refuse(number, refused, value)
                except Exception as error:  # noqa: BLE001
                    # A field of a shape the checks did not foresee is refused on record, never left unanswered.
                    unread = Refused(400, "bad_request", f"the request could not be read ({type(error).__name__})")
                    return self.refuse(number, unread, value)
                if ready is None:
                    gateway.note("models", number=number, from_port=self.client_address[1])
                    self.noted.add("models")
                    return self.reply(200, {"object": "list", "data": [
                        {"id": name, "object": "model", "owned_by": "gateway"} for name in sorted(settings.models)]})
                self.forward(number, value, *ready)
            except Refused as refused:
                self.refuse(number, refused)
            except Exception as error:  # noqa: BLE001
                self.failed(number, error)
            finally:
                if self.hold is not None:
                    gateway.settle(self.hold, None if self.hold.asked else NOTHING)

        def failed(self, number: int, error: Exception) -> None:
            """What nothing foresaw still leaves the request on record and, where it can, answered."""

            self.close_connection = True
            words = f"the gateway failed on this request ({type(error).__name__})"
            if "request_bytes" not in self.noted:
                self.on_record(number, self.rfile.take())
            if self.noted.isdisjoint({"request", "refused", "models"}):
                return self.refuse(number, Refused(500, "gateway_error", words))
            if "request" in self.noted and "reply" not in self.noted and self.hold is not None:
                cost, _ = gateway.settle(self.hold, None if self.hold.asked else NOTHING)
                gateway.note("reply", number=number, status=500, reply=None, usage=None, cost_usd=round(cost, 6),
                             held_usd=round(self.hold.most, 6), spent_usd=round(gateway.state.spent, 6), cut=words)
                self.noted.add("reply")
                if not self.answered:
                    with contextlib.suppress(OSError):
                        self.reply(500, {"error": {"message": words, "type": "gateway", "code": "gateway_error"}})

        def checked(self, body, unreadable: Refused | None) -> tuple | None:
            """What a chat request sends upstream, or None for the list of models. Holds what the
            request could cost. Raises Refused."""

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
            if unreadable is not None:
                raise unreadable
            if not isinstance(body, dict):
                raise Refused(400, "bad_request", "the request is not a JSON object")
            refusal_of(body, settings)
            out, changes = forwarded(body, settings)
            sent = json.dumps(out).encode()
            # A picture costs the provider's price for a picture, not its bytes: the hold counts the
            # operator's figure for each, and one token for each byte of the rest.
            pictures = pictures_of(out)
            if pictures and settings.picture_tokens is None:
                raise Refused(403, "picture_not_priced", "this run takes no picture: it was not told the most "
                                                         "input tokens a picture may cost (--picture-tokens)")
            # A reasoning budget may come on top of the reply's own limit, so the hold counts both.
            budget = (out.get("reasoning") or {}).get("max_tokens", 0)
            self.hold = gateway.admit(out["model"], len(sent) - sum(map(len, pictures)),
                                      settings.max_output_tokens + budget, len(pictures))
            return out, changes, sent

        def forward(self, number: int, body: dict, out: dict, changes: list[str], sent: bytes) -> None:
            hold = self.hold
            # The request is on record before it leaves, so a reply that never comes still shows what was asked.
            gateway.note("request", number=number, from_port=self.client_address[1], request=body, changes=changes)
            self.noted.add("request")
            # What goes on to the box comes from one reading of the reply, `reading`. `reply` holds the upstream's
            # bytes for the record, and `went` what went on to the box of a stream: both grow in place as it comes.
            reading = Reading(settings.key, lambda usage: gateway.cost_of(hold.model, usage))
            reply, went, status, cut, streamed, gone = bytearray(), bytearray(), None, "", False, False
            connection = response = timer = error = None
            expired, for_box = threading.Event(), queue.SimpleQueue()

            def to_box() -> None:
                # A stream is written to the box by a thread of its own, so that the reading of the upstream
                # never waits for the box: what the box has not taken yet waits here. It is written 4 KiB at a
                # time, and a box that has gone away, or has not taken one such write within BOX_WAIT seconds,
                # gets no more. Its reply is still read to its end and settled like any other, so that neither
                # makes a reply cost less.
                nonlocal gone
                try:
                    self.connection.settimeout(BOX_WAIT)
                    self.end_headers()
                    while (events := for_box.get()) is not None:
                        for at in range(0, len(events), 4096):
                            went.extend(events[at:at + 4096])  # on record whether or not it still reaches the box
                            self.wfile.write(events[at:at + 4096])
                except OSError:
                    gone = True

            def on(events: bytes) -> None:
                if events and not gone:
                    for_box.put(hidden(events, settings.key))

            writer = threading.Thread(target=to_box, daemon=True)
            try:
                connection = gateway.connected(self)
                timer = threading.Timer(gateway.left(), gateway.cut_at_time_limit, (connection.sock, expired))
                timer.daemon = True
                timer.start()
                # From here on the upstream may have the request, so what it holds counts unless a reply settles it.
                hold.asked = True
                gateway.ask(connection, sent)
                response = connection.getresponse()
                while 100 <= response.status < 200:
                    # A response that comes before the reply itself, such as a 103 with hints, is read past.
                    response.headers = None
                    response.begin()
                status = response.status
                # A reply goes on as a stream only where the upstream itself calls it a stream of events.
                if out.get("stream") and status == 200 and response.headers.get_content_type() == "text/event-stream":
                    streamed = self.answered = self.close_connection = True
                    self.send_response(200)
                    # The gateway's own headers: no header of the upstream goes on to the box.
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    writer.start()
                # Every reply is read as it comes, so that what came is kept however the reply ends: a read
                # of the whole drops what it had read when the upstream stops short, resets or goes silent.
                while piece := response.read1(65536):
                    reply += piece
                    if streamed:
                        on(reading.feed(piece))
                if response.length:
                    # The connection ended before the Content-Length that the upstream gave: http.client
                    # ends such a read without an error, where it raises for a reply in chunks that stops.
                    raise http.client.IncompleteRead(b"", response.length)
            except Exception as failure:  # noqa: BLE001
                # The upstream could not be reached, or the reply stopped before its end (the upstream
                # closed, the time ran out, the gateway was stopped). Whatever it was, the reply is on record.
                cut = (f"the reply stopped before its end ({type(failure).__name__})" if hold.asked
                       else f"the upstream was not reached ({type(failure).__name__})")
            finally:
                if timer is not None:
                    timer.cancel()
                with gateway.state.lock:
                    self.upstream = None
                for each in (response, connection):
                    if each is not None:
                        each.close()
            reply = bytes(reply)
            if expired.is_set():
                cut = "the run's time limit was reached: the reply was cut off"
            elif self.cut_off:
                cut = ("the gateway was stopped: the reply was cut off" if hold.asked
                       else "the gateway was stopped before the request went upstream")
            if streamed:
                # What is left of a stream after its last empty line is read as one more event, the box's last.
                on(reading.feed(b"", last=True))
                for_box.put(None)
            # A reply is whole when it came in one piece to its end, or as a stream that ended with
            # data: [DONE]: until then a stream's usage may be a running count of what came so far.
            whole, value, read = not cut and (reading.done or not streamed), None, True
            if not streamed and status is not None:
                # A reply in one piece is read as UTF-8, a byte order mark before it dropped and bytes that are not
                # UTF-8 read as U+FFFD, one for each broken sequence, as Python's decoder replaces them, and that
                # text as JSON: also where it stopped short, then for the key and what it cost only. Any other body
                # does not go on, and is read once more for those two only: as JSON in the encoding that its first
                # bytes name (UTF-16 or UTF-32), or else as events.
                try:
                    value = reading.read(reply.decode("utf-8-sig", "replace"))
                except (ValueError, RecursionError):
                    again, read = Reading(settings.key, reading.cost), False
                    try:
                        again.read(reply.decode(json.detect_encoding(reply), "replace"))
                    except (ValueError, RecursionError):
                        again.feed(reply, last=True)
                    reading.usage, reading.most, reading.shown = again.usage, again.most, again.shown
                    if whole:
                        cut = (f"the upstream answered {status} with a body of {len(reply)} bytes that is not JSON as "
                               "the gateway reads it: the body did not go on")
                        error = status if status >= 400 else 502, "upstream_not_json"
            # The upstream's bytes go on record as they came, the key replaced where it stands in them as bytes.
            # Where the key showed in the reading they end before the event, or the reply, that held it.
            kept = reply[:reading.since] if reading.shown else reply
            if reading.shown:
                cut = ("a text of the reply held the first half of the upstream's key: nothing of the reply went on "
                       f"from there, and {len(reply) - len(kept)} bytes of it are on no line of the record")
                error = 502, "upstream_key"
            gateway.note("reply_bytes", number=number, status=status, bytes=as_text(hidden(kept, settings.key)))
            # What it cost: nothing, when the request never went out or the upstream answered it whole with a
            # status of 300 or above (an error, or another address to ask); else by the usage read that says the most.
            usage = NOTHING if not hold.asked or (whole and status >= 300) else reading.usage
            whole = whole and read  # a body read only the second way costs at least what was held for it
            cost, over = gateway.settle(hold, usage, whole or usage is NOTHING)
            if streamed:
                writer.join()  # settled first: what the reply cost does not wait for the box either
            # The line shows that usage as the upstream sent it, or, where the key showed, only the numbers
            # that what the reply cost is read from. It says so where the reply cost what was held for it
            # and not what its usage comes to.
            uncounted = usage is not NOTHING and not over and not (whole and reading.most[1])
            if reading.shown and usage and usage is not NOTHING:
                usage = {name: usage[name] for name in ("prompt_tokens", "completion_tokens", "total_tokens", "cost")
                         if type(usage.get(name)) in (int, float)}
            # What the box is answered: the events of a stream as they went on, a reply in one piece as
            # the gateway writes its JSON again, or the gateway's own error, which says why.
            if streamed or not cut:
                answered, data = (200 if streamed else status), value
            else:
                answered, code = error or ((403, "time_limit") if expired.is_set() else
                                           (503, "stopped") if self.cut_off else (502, "upstream"))
                data = {"error": {"message": cut, "type": "gateway", "code": code}}
            gateway.note("reply", number=number, status=answered, reply=went.decode() if streamed else data,
                         usage=None if usage is NOTHING else usage, **({"usage_counted": False} if uncounted else {}),
                         cost_usd=round(cost, 6), held_usd=round(hold.most, 6), spent_usd=round(gateway.state.spent, 6),
                         **{name: fact for name, fact in (("cut", cut), ("more_than_held", over),
                                                          ("left_out", reading.left_out), ("box_gone", gone)) if fact})
            self.noted.add("reply")
            if not streamed:
                self.reply(answered, data, settings.key)

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # A tool may open many connections at once; the default of 5 waiting ones resets the rest.
    request_queue_size = 128

    def __init__(self, address, gateway: Gateway):
        super().__init__(address, handler_for(gateway))
        self.gateway = gateway

    def process_request(self, request, client_address):
        # A connection is counted before its thread starts, and until that thread is done with it,
        # so that a stop waits for it also while its handler has not begun.
        with self.gateway.state.lock:
            self.gateway.state.connections += 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.ended()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.ended()

    def ended(self) -> None:
        with self.gateway.state.lock:
            self.gateway.state.connections -= 1
            self.gateway.state.wake.notify_all()


def serve(settings: Settings, host: str, port: int) -> tuple[ThreadingHTTPServer, Gateway]:
    gateway = Gateway(settings)
    return Server((host, port), gateway), gateway


def stop(server: ThreadingHTTPServer, gateway: Gateway, wait: float = 5.0) -> None:
    """Stop the gateway, leaving nothing that reached it off the record. It closes for good, reads
    nothing more than has come on each connection, and cuts off every reply still coming from the
    upstream. Each request in progress then gets its lines as on any other way out of its handler:
    one whose bytes stopped short is refused with them, one waiting to go out is refused, and a
    reply cut off is written with what arrived and costs what was held for it. So are connections
    the kernel had taken that the server had not yet. A handler still writing to a box that does not
    read after `wait` seconds is cut off from the box too. The last line says what was spent."""

    with gateway.state.lock:
        gateway.state.stopping = True
        gateway.close("stopped")
        for handler in list(gateway.state.handlers):
            handler.cut()
    server.shutdown()
    server.socket.setblocking(False)
    while True:
        try:
            connection, address = server.socket.accept()
        except OSError:
            break
        connection.setblocking(True)
        server.process_request(connection, address)
    with gateway.state.wake:
        if not gateway.state.wake.wait_for(lambda: not gateway.state.connections, wait):
            for handler in list(gateway.state.handlers):
                handler.cut(hard=True)
            gateway.state.wake.wait_for(lambda: not gateway.state.connections, wait)
        spent, held, unfinished = gateway.state.spent, gateway.state.held, gateway.state.connections
    gateway.note("stopped", spent_usd=round(spent, 6), held_usd=round(held, 6), unfinished=unfinished)
    # The listening socket alone: the server's own close would wait for a handler that has not finished.
    server.socket.close()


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
    """NAME=IN,OUT. Both prices are above nothing: at a price of nothing the cap would not count what is sent."""

    name, _, prices = text.partition("=")
    words = "a model is NAME=IN,OUT, its prices in dollars for a million tokens, each a finite number above nothing"
    try:
        price_in, price_out = (float(part) for part in prices.split(","))
    except ValueError as error:
        raise argparse.ArgumentTypeError(words) from error
    if not name or not all(math.isfinite(price) and price > 0 for price in (price_in, price_out)):
        raise argparse.ArgumentTypeError(words)
    return name, (price_in, price_out)


def cost_names(value) -> list[str]:
    """The names, at any depth of `value`, that say how long or how costly a reply may be."""

    if isinstance(value, list):
        return [name for item in value for name in cost_names(item)]
    if not isinstance(value, dict):
        return []
    found = [str(name) for name in value
             if any(word in str(name).lower().replace("_", "").replace("-", "") for word in COST_WORDS)]
    return found + [name for item in value.values() for name in cost_names(item)]


def operator_fields(text: str) -> dict:
    """The fields --add puts on every request that goes upstream: a JSON object that names none of
    the fields a request carries or the gateway refuses, and nowhere a field that says how long or
    how costly a reply may be, so that it cannot undo a limit."""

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
    costly = cost_names(fields)
    if costly:
        raise argparse.ArgumentTypeError(f"--add may not name {', '.join(costly)}: a field that says how long or "
                                         "how costly a reply may be is the gateway's to set")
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
    parser.add_argument("--at-once", type=whole_above_nothing, default=4,
                        help="the most requests out at the upstream at once (default 4)")
    parser.add_argument("--picture-tokens", type=whole_above_nothing,
                        help="the most input tokens one picture may cost at the provider; without it, pictures are refused")
    parser.add_argument("--add", type=operator_fields, default={}, metavar="JSON",
                        help="an object whose fields go on every request that is forwarded")
    args = parser.parse_args()
    key = os.environ.get(KEY_VARIABLE, "")
    if not re.fullmatch(rf"[!#-\[\]-~]{{{MIN_KEY},}}", key):
        # The key is looked for as it stands here, also in the JSON that the gateway writes, where a quote or a
        # backslash would stand escaped: so it holds nothing that an upstream, or that JSON, would write otherwise.
        print(f"gateway: {KEY_VARIABLE} is not set" if not key else
              f"gateway: {KEY_VARIABLE} is not {MIN_KEY} or more printable ASCII characters with no white space, "
              "quote or backslash (look for a space or a line end after the key)", file=sys.stderr)
        return 2
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(args.token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(token + "\n")
    host, _, port = args.listen.rpartition(":")
    settings = Settings(upstream=args.upstream, key=key, token=token, models=dict(args.model), cap_usd=args.cap_usd,
                        time_limit=args.time_limit, record=args.record, max_output_tokens=args.max_output_tokens,
                        add=args.add, at_once=args.at_once, picture_tokens=args.picture_tokens)
    # SIGTERM or SIGINT stops the gateway with every request in progress on record. The two are
    # blocked in every thread and taken here alone, so that no handler is interrupted by them.
    stopping = {signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_BLOCK, stopping)
    server, gateway = serve(settings, host, int(port))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"gateway: listening on {host}:{server.server_address[1]} for {', '.join(sorted(settings.models))}; "
          f"cap ${args.cap_usd:g}, {args.time_limit:g} seconds", flush=True)
    signal.sigwait(stopping)
    stop(server, gateway)
    return 0


if __name__ == "__main__":
    sys.exit(main())
