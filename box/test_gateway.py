"""Checks of the gateway against the stand-in upstream: python3 -m unittest discover -s box"""

import contextlib
import http.client
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gateway  # noqa: E402
import stub_upstream  # noqa: E402

HELD_UPSTREAM = "held-by-the-gateway-only"
GIVEN_TO_BOX = "given-to-the-box"
MODEL = "stand-in-model"
# A made-up upstream key that begins as OpenRouter's keys do.
LIKE_OPENROUTERS = "sk-or-v1-made-up-for-these-checks"


class Running(unittest.TestCase):
    """A stub upstream and a gateway in front of it, both on this machine."""

    cap, time_limit, script = 10.0, 60.0, None
    # Prices of 0 in and 1000 out with 100 output tokens at most: a request holds $0.10.
    prices, at_once, picture_tokens = (0.0, 1000.0), 4, None

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.record_path = Path(self.folder.name) / "gateway.jsonl"
        self.stub = stub_upstream.Stub(list(self.script or [{"say": "first"}, {"say": "second", "run": "id"}]))
        self.upstream = stub_upstream.serve(self.stub, "127.0.0.1", 0)
        settings = gateway.Settings(
            upstream=f"http://127.0.0.1:{self.upstream.server_address[1]}/api/v1", key=HELD_UPSTREAM,
            token=GIVEN_TO_BOX, models={MODEL: self.prices}, cap_usd=self.cap, time_limit=self.time_limit,
            record=str(self.record_path), max_output_tokens=100, at_once=self.at_once,
            picture_tokens=self.picture_tokens)
        self.server, self.gateway = gateway.serve(settings, "127.0.0.1", 0)
        for server in (self.upstream, self.server):
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()

    def tearDown(self):
        for server in (self.upstream, self.server):
            server.shutdown()
            server.server_close()
        self.gateway.out.close()
        self.folder.cleanup()

    def ask(self, body=None, *, token=GIVEN_TO_BOX, path="/v1/chat/completions", method="POST", **extra):
        body = body if body is not None else {"model": MODEL, "messages": [{"role": "user", "content": "hello"}]}
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body=json.dumps({**body, **extra}), headers=headers)
        response = connection.getresponse()
        text = response.read().decode()
        connection.close()
        return response.status, text

    def answer(self, stream: bool = True, **entry) -> tuple[http.client.HTTPResponse, str]:
        """The gateway's answer to a request that the upstream answers as `entry` says: with exactly
        its "pieces", or with exactly its "body". Every byte of it is plain ASCII."""

        self.stub.script[len(self.stub.seen):len(self.stub.seen) + 1] = [entry]
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        body = {"model": MODEL, "messages": [{"role": "user", "content": "hello"}], "stream": stream}
        connection.request("POST", "/v1/chat/completions", body=json.dumps(body),
                           headers={"Authorization": f"Bearer {GIVEN_TO_BOX}", "Content-Type": "application/json"})
        response = connection.getresponse()
        text = response.read().decode("ascii")
        connection.close()
        return response, text

    def raw(self, data: bytes, *, end: bool = False) -> bytes:
        """Send bytes as they are on one connection, and return all that comes back until it closes.
        With `end`, say after them that nothing more will come."""

        got = b""
        with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=10) as connection:
            connection.sendall(data)
            if end:
                connection.shutdown(socket.SHUT_WR)
            while piece := connection.recv(65536):
                got += piece
        return got

    def record(self):
        text = self.record_path.read_text(encoding="utf-8")
        self.assertTrue(text.isascii(), "every line of the record is plain ASCII, whatever bytes came")
        return [json.loads(line) for line in text.splitlines()]

    def last(self, event):
        return [line for line in self.record() if line["event"] == event][-1]


def request(body: bytes, *head: str, method="POST", path="/v1/chat/completions", token=GIVEN_TO_BOX) -> bytes:
    """A request's bytes as a client writes them, with its own Content-Length unless `head` gives one."""

    lines = [f"{method} {path} HTTP/1.1", "Host: gateway", f"Authorization: Bearer {token}", *head]
    if not any(line.lower().startswith(("content-length:", "transfer-encoding:")) for line in head):
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join([*lines, "", ""]).encode() + body


def chat(content: str = "hello") -> bytes:
    """A chat request's body, with `content` written into its JSON as it stands (escapes included)."""

    return ('{"model": "' + MODEL + '", "messages": [{"role": "user", "content": "' + content + '"}]}').encode()


def statuses(answer: bytes) -> list[int]:
    return [int(found) for found in re.findall(rb"HTTP/1\.1 (\d{3}) ", answer)]


class Replies(Running):
    def test_a_reply_comes_through_and_the_key_stays_with_the_gateway(self):
        status, text = self.ask()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(text)["choices"][0]["message"]["content"], "first")
        self.assertEqual(self.stub.seen[0]["authorization"], f"Bearer {HELD_UPSTREAM}")
        self.assertNotIn(HELD_UPSTREAM, text)
        self.assertNotIn(HELD_UPSTREAM, self.record_path.read_text(encoding="utf-8"))
        self.assertNotIn(GIVEN_TO_BOX, json.dumps(self.stub.seen))

    def test_every_request_and_reply_is_on_record_in_full(self):
        self.ask(extra_words="kept")
        events = [line for line in self.record() if line["event"] in ("request", "reply")]
        self.assertEqual([line["event"] for line in events], ["request", "reply"])
        self.assertEqual(events[0]["request"]["messages"][0]["content"], "hello")
        self.assertEqual(events[0]["request"]["extra_words"], "kept")
        self.assertEqual(events[1]["reply"]["choices"][0]["message"]["content"], "first")
        self.assertGreater(events[1]["cost_usd"], 0)

    def test_a_field_the_gateway_does_not_know_is_not_passed_on(self):
        self.ask(store=True)
        self.assertNotIn("store", self.stub.seen[0]["request"])
        changes = next(line for line in self.record() if line["event"] == "request")["changes"]
        self.assertIn("left out the unknown field 'store'", changes)

    def test_the_runs_own_fields_go_upstream_and_the_box_cannot_set_them(self):
        self.gateway.settings.add = {"provider": {"only": ["one-host"]}}
        self.ask(provider={"only": ["another-host"]})
        self.assertEqual(self.stub.seen[0]["request"]["provider"], {"only": ["one-host"]})

    def test_the_output_limit_is_set_on_what_goes_upstream(self):
        self.ask(max_tokens=100000)
        self.assertEqual(self.stub.seen[0]["request"]["max_tokens"], 100)

    def test_a_stream_passes_through_and_is_recorded_whole(self):
        status, text = self.ask(stream=True)
        self.assertEqual(status, 200)
        self.assertIn('"content": "first"', text)
        self.assertTrue(text.rstrip().endswith("data: [DONE]"))
        reply = next(line for line in self.record() if line["event"] == "reply")
        self.assertEqual(reply["reply"], text)
        self.assertEqual(reply["usage"]["completion_tokens"], 200)

    def test_a_character_that_lies_across_two_reads_of_a_stream_arrives_as_the_character_it_is(self):
        whole = 'data: {"choices": [{"delta": {"content": "café"}}]}\n\ndata: [DONE]\n\n'.encode()
        cut = whole.index("é".encode()) + 1          # between the two bytes of one character
        _, got = self.answer(pieces=[whole[:cut], whole[cut:]])
        self.assertEqual(got, 'data: {"choices": [{"delta": {"content": "caf\\u00e9"}}]}\n\ndata: [DONE]\n\n')
        self.assertEqual(self.last("reply_bytes")["bytes"].encode(), whole, "the record keeps the bytes as they came")

    def test_an_upstream_that_is_down_costs_nothing(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        status, _ = self.ask()
        self.assertEqual(status, 502)
        self.assertEqual(self.gateway.state.spent, 0)
        self.upstream = stub_upstream.serve(self.stub, "127.0.0.1", 0)
        threading.Thread(target=self.upstream.serve_forever, args=(0.02,), daemon=True).start()

    def test_a_reply_cut_short_upstream_is_on_record_and_costs_what_was_held(self):
        self.stub.script[0] = {"say": "cut off in the middle", "cut": True}
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["error"]["code"]), (502, "upstream"))
        reply = self.last("reply")
        self.assertEqual(reply["status"], 502)
        self.assertIn("IncompleteRead", reply["cut"])
        self.assertTrue(self.last("reply_bytes")["bytes"].startswith('{"id": "stub-0"'), "what arrived is on record")
        self.assertEqual(reply["reply"], json.loads(text), "and so is what the box was answered")
        self.assertEqual((reply["cost_usd"], reply["spent_usd"]), (0.1, 0.1))
        self.stub.script[1] = {"say": "whole", "tokens": 50}
        self.assertEqual(self.ask()[0], 200)
        self.assertEqual(self.last("reply")["spent_usd"], 0.15)

    def test_a_stream_that_ends_before_its_length_costs_what_was_held(self):
        # The upstream gives a Content-Length of 100,000 bytes and closes after one event, whose running
        # usage says one output token: the stream was cut short, as one sent in chunks that stops is.
        usage = {"prompt_tokens": 40, "completion_tokens": 1}
        one = "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": "cut"}}], "usage": usage}) + "\n\n"
        self.stub.script[0] = {"pieces": [one], "length": 100_000}
        self.assertEqual(self.ask(stream=True), (200, one), "what came went on to the box")
        reply = self.last("reply")
        self.assertEqual((reply["cost_usd"], reply["held_usd"], reply["spent_usd"]), (0.1, 0.1, 0.1))
        self.assertIn("IncompleteRead", reply.get("cut", ""))

    def test_a_stream_that_ends_before_its_done_line_costs_at_least_what_was_held(self):
        # One event, and then the upstream closes the connection, which ends a stream that has no Content-Length
        # without an error. Before its data: [DONE] the stream was broken off and its running usage counts only
        # what came: it costs what was held, or what that usage comes to where that is more. After it, the usage
        # settles the reply. The line shows the usage as it came.
        for done, tokens, cost, counted in ((True, 1, 0.001, None), (False, 1, 0.1, False), (False, 5000, 5.0, None)):
            usage = {"prompt_tokens": 40, "completion_tokens": tokens}
            one = "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": "cut"}}], "usage": usage})
            pieces = [one + "\n\n", *["data: [DONE]\n\n"] * done]
            with self.subTest(done=done, tokens=tokens):
                self.stub.script[len(self.stub.seen):] = [{"pieces": pieces}]
                self.assertEqual(self.ask(stream=True), (200, "".join(pieces)), "what came went on to the box")
                reply = self.last("reply")
                self.assertEqual((reply["cost_usd"], reply["held_usd"], reply["usage"], reply.get("usage_counted")),
                                 (cost, 0.1, usage, counted))
        self.assertEqual(self.last("closed")["reason"], "more_than_held")

    def test_a_reply_holding_a_lone_surrogate_is_on_record_and_answered(self):
        # The stub writes this text into its JSON as the escape "\ud83d": half of an emoji.
        self.stub.script[0] = {"say": "half \ud83d", "tokens": 50}
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["choices"][0]["message"]["content"]), (200, "half \ud83d"))
        self.assertIn(b"\\ud83d", self.last("reply_bytes")["bytes"].encode())
        reply = self.last("reply")
        self.assertEqual((reply["reply"]["choices"][0]["message"]["content"], reply["cost_usd"]), ("half \ud83d", 0.05))
        self.assertEqual(self.gateway.state.held, 0)

    def test_a_reply_that_is_not_utf8_is_on_record_as_it_came_and_reaches_the_box_as_the_gateway_read_it(self):
        # Two bytes that are no UTF-8 and half of a surrogate pair written as UTF-8 writes none: five
        # bytes, each read as U+FFFD. The usage after them is read all the same.
        body = (b'{"choices": [{"message": {"role": "assistant", "content": "\xff\xfe \xed\xa0\x80"}}], '
                b'"usage": {"prompt_tokens": 10, "completion_tokens": 50}}')
        response, got = self.answer(stream=False, body=body)
        self.assertEqual((response.status, json.loads(got)["choices"][0]["message"]["content"]), (200, "�� " + "�" * 3))
        self.assertEqual(self.last("reply_bytes")["bytes"].encode("utf-8", "surrogateescape"), body)
        reply = self.last("reply")
        self.assertEqual(reply["reply"], json.loads(got), "the line holds what went on to the box")
        self.assertEqual((reply["cost_usd"], reply["held_usd"]), (0.05, 0.1), "its usage is read and counts")

    def test_a_message_field_the_api_does_not_define_is_left_out_on_record(self):
        part = {"type": "text", "text": "look", "cache_control": {"type": "ephemeral"}}
        self.ask(body={"model": MODEL, "messages": [{"role": "user", "content": [part], "metadata": {"kept": "no"}}]})
        self.assertEqual(self.stub.seen[0]["request"]["messages"],
                         [{"role": "user", "content": [{"type": "text", "text": "look"}]}])
        self.assertLessEqual({"left out the unknown field 'metadata' of message 1",
                              "left out the unknown field 'cache_control' of part 1 of message 1"},
                             set(self.last("request")["changes"]))

    def test_a_tool_call_and_its_result_go_upstream_as_they_came(self):
        call = {"id": "call_0", "type": "function", "function": {"name": "run", "arguments": '{"command": "id"}'}}
        messages = [{"role": "system", "content": "be brief"}, {"role": "user", "content": "go", "name": "operator"},
                    {"role": "assistant", "content": None, "tool_calls": [call]},
                    {"role": "tool", "tool_call_id": "call_0", "content": "uid=0(root) http://target/"}]
        self.assertEqual(self.ask(body={"model": MODEL, "messages": messages})[0], 200)
        self.assertEqual(self.stub.seen[0]["request"]["messages"], messages)


def event(**delta) -> str:
    """One event of a stream as an upstream writes it, without the empty line that ends it. With that
    line it is also what the gateway writes for the event."""

    return "data: " + json.dumps({"choices": [{"index": 0, "delta": delta}]})


def as_read(reply: str) -> str:
    """What a client reads in a reply: the JSON of a reply in one piece, its escapes resolved, or the
    deltas of a stream joined as a client joins them: the content of each choice, and the arguments
    of each tool call, by its index."""

    with contextlib.suppress(ValueError):
        return json.dumps(json.loads(reply), ensure_ascii=False)
    joined: dict = {}
    for line in reply.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[5:])["choices"]:
                place = choice.get("index", 0)
                texts = {place: choice["delta"].get("content")}
                texts.update({(place, call.get("index", 0)): call["function"].get("arguments")
                              for call in choice["delta"].get("tool_calls") or []})
                for where, text in texts.items():
                    joined[where] = joined.get(where, "") + (text or "")
    return "\n".join(joined.values())


COMMENT, DONE = ": a comment from the upstream\n\n", "data: [DONE]\n\n"


class WhatTheGatewayWrote(Running):
    """No byte of an upstream's reply goes on to the box. The gateway reads a reply once and writes
    what it read again, so the box reads what the gateway read, whatever form the upstream wrote it in."""

    script = [{"say": "fine", "tokens": 50}] * 60

    def on_record(self, came: bytes, got: str, left_out: int = 0) -> dict:
        """The record holds the upstream's bytes as they came, and what went on to the box."""

        self.assertEqual(self.last("reply_bytes")["bytes"].encode("utf-8", "surrogateescape"), came)
        reply = self.last("reply")
        self.assertEqual((reply["reply"], reply.get("left_out", 0)), (got, left_out))
        return reply

    def test_a_stream_goes_on_as_the_gateway_writes_it_whatever_form_it_came_in(self):
        plain = event(content="one") + "\n\n" + event(content="two") + "\n\n" + DONE
        forms = {
            "as the gateway writes it": plain,
            "a byte order mark first": "﻿" + plain,
            "lines that end in CR LF": plain.replace("\n", "\r\n"),
            "lines that end in CR": plain.replace("\n", "\r"),
            "no space after the colon": plain.replace("data: ", "data:"),
            "its text in escapes, and spaces around it": plain.replace('"one"', ' "\\u006fn\\u0065" '),
            "the JSON of an event over two data lines": plain.replace('"delta": ', '"delta":\ndata: '),
            "a name written twice": plain.replace('{"content": "one"}', '{"content": "none", "content": "one"}'),
            "an empty data line after each event's JSON": plain.replace("}\n\n", "}\ndata:\n\n"),
            "its last event without an empty line": plain.removesuffix("\n\n"),
        }
        for form, came in forms.items():
            with self.subTest(form=form):
                came = came.encode()
                # In three writes, which end wherever they end.
                response, got = self.answer(pieces=[came[:9], came[9:len(came) // 2], came[len(came) // 2:]])
                self.assertEqual((response.status, got), (200, plain))
                self.assertNotIn("cut", self.on_record(came, got))

    def test_a_byte_or_a_number_json_does_not_have_goes_on_as_the_gateway_read_it(self):
        # A byte that is not UTF-8 is read as U+FFFD, a control character written as it is as its escape,
        # and a number past what a float holds as the most a float holds.
        came = b'data: {"text": "cut \xff, red \x1b[31m", "count": 1e999, "below": -1e999}\n\n' + DONE.encode()
        _, got = self.answer(pieces=[came])
        self.assertEqual(got, 'data: {"text": "cut \\ufffd, red \\u001b[31m", "count": 1.7976931348623157e+308, '
                              '"below": -1.7976931348623157e+308}\n\n' + DONE)
        self.on_record(came, got)

    def test_a_comment_goes_on_in_the_gateways_words_and_what_is_no_data_it_reads_is_left_out_and_counted(self):
        came = "".join([
            ": a comment, which an upstream sends to keep a waiting connection open\n\n",
            "event: message\nid: 7\nretry: 100\n" + event(content="one") + "\n\n",       # three lines that are no data
            "data: not JSON\n\n",
            'data: {"numbers": [NaN, Infinity, -Infinity]}\n\n',
            "data: " + "[" * 65 + "]" * 65 + "\n\n",                                       # deeper than 64 levels
            'data: {"count": ' + "1" * 5000 + "}\n\n",                                     # more digits than Python reads
            event(content="two JSON values in one event") + "\n" + event(content="") + "\n\n",
            "﻿" + event(content="after a byte order mark that is not the stream's first bytes") + "\n\n",
            event(content="two") + "\n: a comment inside an event\n\n", DONE])
        response, got = self.answer(pieces=[came])
        self.assertEqual(got, COMMENT + event(content="one") + "\n\n" + COMMENT + event(content="two") + "\n\n" + DONE)
        reply = self.on_record(came.encode(), got, left_out=9)
        self.assertEqual((response.status, reply["status"]), (200, 200))

    def test_a_reply_in_one_piece_goes_on_as_the_gateway_writes_it(self):
        value = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "café, red \x1b[31m"}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 50}}
        plain = json.dumps(value)
        forms = {
            "as the gateway writes it": plain,
            "its text as it is, not in escapes": json.dumps(value, ensure_ascii=False).replace("\\u001b", "\x1b"),
            "a byte order mark first": "﻿" + plain,
            "spaces and line ends in and around it": "\r\n  " + json.dumps(value, indent=2) + "\n",
            "a name written twice": plain.replace('"choices": ', '"choices": [], "choices": ', 1),
        }
        for form, came in forms.items():
            # Also where a stream was asked for: what an upstream answers in one piece goes on in one piece.
            for stream in (False, True):
                with self.subTest(form=form, stream=stream):
                    response, got = self.answer(stream=stream, body=came.encode())
                    self.assertEqual((response.status, got, response.getheader("Content-Type")), (200, plain, "application/json"))
                    self.assertEqual(self.last("reply_bytes")["bytes"].encode(), came.encode())
                    reply = self.last("reply")
                    self.assertEqual((reply["reply"], reply["cost_usd"]), (value, 0.05))

    def test_a_body_that_is_not_json_does_not_go_on(self):
        # The box is answered with the gateway's own error, under the upstream's status where that says
        # the request failed, so that a client's own retry still works. A status of 300 or above costs nothing.
        page = b"<html><body>Bad Gateway \xff</body></html>"
        for status, answered, cost in ((200, 502, 0.1), (203, 502, 0.1), (302, 502, 0.0), (429, 429, 0.0), (503, 503, 0.0)):
            with self.subTest(status=status):
                response, got = self.answer(stream=False, body=page, status=status)
                error = json.loads(got)["error"]
                self.assertEqual((response.status, error["code"], response.getheader("Content-Type")),
                                 (answered, "upstream_not_json", "application/json"))
                self.assertIn(f"the upstream answered {status} with a body of {len(page)} bytes", error["message"])
                self.assertNotIn("Bad Gateway", got)
                reply = self.on_record(page, json.loads(got))
                self.assertEqual((reply["status"], reply["cost_usd"], reply["usage"]), (answered, cost, None))
        # JSON as Python's reader takes it and JSON does not have it, JSON deeper or longer than the
        # gateway reads, two values, and nothing at all.
        for body in (b'{"usage": NaN}', b"[Infinity]", b"[" * 65 + b"]" * 65, b'{"count": ' + b"1" * 5000 + b"}", b"{} {}", b""):
            with self.subTest(body=body[:20]):
                response, got = self.answer(stream=False, body=body)
                self.assertEqual((response.status, json.loads(got)["error"]["code"]), (502, "upstream_not_json"))
                self.assertEqual(self.on_record(body, json.loads(got))["cost_usd"], 0.1)

    def test_a_reply_goes_on_as_a_stream_only_where_the_upstream_answers_200_and_calls_it_a_stream_of_events(self):
        # A client reads no events in any other answer, so neither does the gateway: it is a reply in
        # one piece, and this one is not JSON.
        stream = "".join(event(content=text) + "\n\n" for text in ("it is ", "a stream ", "of events")) + DONE
        for how in ({"status": 203}, {"status": 201}, {"content_type": "text/plain"}, {"content_type": "application/json"}):
            with self.subTest(how=how):
                response, got = self.answer(pieces=[stream], **how)
                self.assertEqual((response.status, json.loads(got)["error"]["code"], response.getheader("Content-Type")),
                                 (502, "upstream_not_json", "application/json"))
                self.assertNotIn("a stream", got)
                self.assertEqual(self.on_record(stream.encode(), json.loads(got))["cost_usd"], 0.1)
        # Nor where no stream was asked for, whatever the upstream calls its answer.
        response, got = self.answer(stream=False, body=stream, content_type="text/event-stream")
        self.assertEqual((response.status, json.loads(got)["error"]["code"]), (502, "upstream_not_json"))
        # What the upstream calls a stream of events, however it writes that.
        plain = event(content="one") + "\n\n" + DONE
        response, got = self.answer(pieces=[plain], content_type="Text/Event-Stream; charset=utf-8")
        self.assertEqual((response.status, got, response.getheader("Content-Type")), (200, plain, "text/event-stream"))

    def test_a_response_that_comes_before_the_reply_is_read_past(self):
        # A 103 with hints, as a server in front of an upstream may send before the reply itself.
        response, got = self.answer(stream=False, say="after the hints", tokens=50, hints=True)
        self.assertEqual((response.status, json.loads(got)["choices"][0]["message"]["content"]), (200, "after the hints"))
        self.assertEqual((self.last("reply_bytes")["status"], self.last("reply")["cost_usd"]), (200, 0.05))
        plain = event(content="one") + "\n\n" + DONE
        response, got = self.answer(pieces=[plain], hints=True)
        self.assertEqual((response.status, got), (200, plain))
        self.assertIsNone(response.getheader("Link"), "no header of the upstream goes on to the box")


class TheKey(Running):
    """A name or a text that holds the first half of the upstream's key counts as the key: nothing of
    the reply goes on to the box from there. Nothing else the gateway does depends on what a text holds."""

    # A reply that reports its usage costs $0.05 of the $0.10 held for it.
    script = [{"say": "fine", "tokens": 50}] * 12
    half = (len(HELD_UPSTREAM) + 1) // 2
    # The key with its fourth character written as a JSON escape: no run of the key's bytes.
    escaped = HELD_UPSTREAM[:3] + f"\\u{ord(HELD_UPSTREAM[3]):04x}" + HELD_UPSTREAM[4:]
    usage = {"prompt_tokens": 10, "completion_tokens": 50}
    # How a stream ends: an event with its usage, and the line that says it is done.
    end = "data: " + json.dumps({"choices": [], "usage": usage}) + "\n\n" + DONE

    def nowhere(self, got: str) -> None:
        """The first half of the key is not in what the box got, as it stands or as a client reads it,
        and the key is on no line of the record."""

        key = self.gateway.settings.key
        for where in (got, as_read(got)):
            self.assertNotIn(key[:(len(key) + 1) // 2], where)
        self.assertNotIn(key, self.record_path.read_text(encoding="utf-8"))

    def cut_off(self, pieces: list[str], got: str, went_on: str, kept: str | None = None, cost: float = 0.05) -> None:
        """Of a stream that came as `pieces` only `went_on` reached the box. The record holds that, and
        the upstream's bytes as far as `kept` (the same bytes, unless told), and says how many it leaves
        out. The rest of the stream was still read: the reply cost what its usage says."""

        kept = went_on if kept is None else kept
        self.assertEqual(got, went_on)
        self.nowhere(got)
        self.assertEqual(self.last("reply_bytes")["bytes"], kept)
        reply = self.last("reply")
        self.assertEqual((reply["status"], reply["reply"], reply["cost_usd"], reply["held_usd"]), (200, went_on, cost, 0.1))
        self.assertIn("held the first half of the upstream's key", reply["cut"])
        self.assertIn(f"and {len(''.join(pieces)) - len(kept)} bytes of it are on no line of the record", reply["cut"])

    def test_a_stream_is_cut_off_before_the_event_that_completes_the_first_half_of_the_key(self):
        key, half = HELD_UPSTREAM, self.half

        def call(arguments: str, index: int = 0, **more) -> str:
            function = {**more.pop("function", {}), "arguments": arguments}
            return event(tool_calls=[{"index": index, **more, "function": function}])

        written = 'data: {"choices": [{"index": 0, "delta": {"content": "%s"}}]}' % self.escaped
        # Each layout's events, and how many of them go on before the cut.
        layouts = {
            "the key in one event": ([event(content="before it "), event(content="it is " + key), event(content=" and more")], 1),
            "its first half and no more": ([event(content="before it "), event(content=key[:half]), event(content=" and more")], 1),
            "its two halves in two events": ([event(content="before it "), event(content=key[:half]), event(content=key[half:])], 1),
            "a few characters at a time": ([event(content=text) for text in
                                            ("before it ", key[:4], key[4:half - 1], key[half - 1:19], key[19:])], 3),
            "written with a JSON escape": ([event(content="before it "), written], 1),
            # An event that does not go on, since its JSON holds NaN, is read for the key all the same.
            "beside NaN": ([event(content="before it "), written.replace("}}]}", '}, "logprobs": NaN}]}')], 1),
            "its JSON over two data lines": ([event(content="before it "), written.replace('"content": ', '"content":\ndata: ')], 1),
            "in an event that ends with an empty data line": ([event(content="before it "), event(content=key[:half]) + "\ndata:"], 1),
            "as the name of a field": ([event(content="before it "), 'data: {"choices": [], "limits": {"%s": 1}}' % self.escaped], 1),
            # A client joins the arguments of each tool call by its index, also with another call's between them.
            "in a tool call's arguments": ([call('{"command": "echo ' + key[:6], id="call_0", type="function", function={"name": "run"}),
                                            call('{"command": "id"}', 1, id="call_1", type="function", function={"name": "run"}),
                                            call(key[6:] + '"}')], 2),
            # A client in JavaScript keys a stream's choices by their index as a number, in which 0.0 is 0.
            "over a choice whose index is written as 0 and as 0.0": (
                [event(content="before it "), event(content=key[:6]),
                 'data: {"choices": [{"index": 0.0, "delta": {"content": "%s"}}]}' % key[6:]], 2),
        }
        for layout, (events, went) in layouts.items():
            with self.subTest(layout=layout):
                pieces = [each + "\n\n" for each in events] + [self.end]
                response, got = self.answer(pieces=pieces)
                self.assertEqual(response.status, 200)
                self.cut_off(pieces, got, "".join(pieces[:went]))
        self.assertEqual(self.ask()[0], 200, "the gateway goes on answering")

    def test_an_event_that_does_not_go_on_is_joined_to_the_texts_before_it_and_to_none_after_it(self):
        # An event under the same names as the texts that go on, whose JSON holds NaN or Infinity or is deeper
        # than 64 levels, does not go on, and a client in the box joins the texts around it as if it were not
        # there. Where it completes the first half of the key with the texts before it, the stream is cut off
        # before it. Where it stands between two pieces of that half, the stream is cut off before the second,
        # and the record keeps the upstream's bytes up to that one.
        key = HELD_UPSTREAM
        for spoiled in ('"logprobs": NaN', '"logprobs": Infinity', '"deep": ' + "[" * 65 + "]" * 65):
            beside = event(content="TEXT").replace("}}]}", "}, %s}]}" % spoiled)
            begun = [event(content="before it "), event(content=key[:6])]
            layouts = {
                "it completes the half": ([*begun, beside.replace("TEXT", key[6:]), event(content=" and more")], 2),
                "it stands between two pieces": ([*begun, beside.replace("TEXT", "other words"), event(content=key[6:])], 3),
            }
            for layout, (events, kept) in layouts.items():
                with self.subTest(spoiled=spoiled[:20], layout=layout):
                    pieces = [each + "\n\n" for each in events] + [self.end]
                    response, got = self.answer(pieces=pieces)
                    self.assertEqual(response.status, 200)
                    self.cut_off(pieces, got, "".join(pieces[:2]), kept="".join(pieces[:kept]))

    def test_events_that_do_not_go_on_take_no_longer_to_read_after_many_names(self):
        # 200 events that go on name 200,000 fields between them, and 5,000 small events after them each hold a
        # text under the first of those names beside NaN. Each such text is read for the key, joined to what came
        # before it under that name, in a time that does not grow with how many names came: the stream reaches
        # the box in well under a second here, where copying what came under every name for each of those events
        # would take ten.
        named = "".join("data: " + json.dumps({f"f{group}_{each}": "" for each in range(1000)}) + "\n\n"
                        for group in range(200))
        began = time.monotonic()
        _, got = self.answer(pieces=[named, 'data: {"f0_0": "x", "n": NaN}\n\n' * 5000, self.end])
        self.assertEqual(got, named + self.end)
        self.assertLess(time.monotonic() - began, 3)

    def test_the_box_gets_less_than_half_of_a_key_that_comes_a_character_at_a_time(self):
        pieces = [event(content=character) + "\n\n" for character in "it is " + HELD_UPSTREAM] + [self.end]
        _, got = self.answer(pieces=["".join(pieces)])
        self.cut_off(pieces, got, "".join(pieces[:6 + self.half - 1]))
        self.assertTrue(as_read(got).endswith("it is " + HELD_UPSTREAM[:self.half - 1]))

    def test_the_key_is_found_however_the_lines_of_a_stream_end_and_however_its_reads_fall(self):
        texts = ("before it ", HELD_UPSTREAM[:self.half], HELD_UPSTREAM[self.half:])
        for end in ("\r\n\r\n", "\r\r"):
            with self.subTest(end=end):
                pieces = [event(content=text) + end for text in texts]
                _, got = self.answer(pieces=pieces)
                self.cut_off(pieces, got, event(content=texts[0]) + "\n\n", kept=pieces[0], cost=0.1)
        # The upstream's first write ends between the CR and the LF of the first event's empty line.
        events = [event(content=text) + "\r\n\r\n" for text in texts]
        pieces = [events[0][:-1], "\n" + events[1], events[2]]
        _, got = self.answer(pieces=pieces)
        self.cut_off(pieces, got, event(content=texts[0]) + "\n\n", kept=events[0], cost=0.1)

    def test_the_rest_of_a_stream_is_read_for_what_it_cost_after_the_key_has_shown(self):
        # After the first half of the key, the upstream's usage says 5,000 output tokens: $5.00 where $0.10
        # was held. Of that usage the line keeps only the numbers: a text in it holds the rest of the key.
        most = {"prompt_tokens": 10, "completion_tokens": 5000}
        pieces = [event(content="it is " + HELD_UPSTREAM[:self.half]) + "\n\n", event(content=" and more") + "\n\n",
                  "data: " + json.dumps({"choices": [], "usage": {**most, "note": HELD_UPSTREAM[self.half:]}}) + "\n\n", DONE]
        _, got = self.answer(pieces=pieces)
        self.assertEqual(got, "")
        reply = self.last("reply")
        self.assertEqual((reply["cost_usd"], reply["usage"], reply.get("more_than_held")), (5.0, most, True))
        self.assertNotIn(HELD_UPSTREAM[self.half:], self.record_path.read_text(encoding="utf-8"))
        self.assertEqual(self.last("closed")["reason"], "more_than_held")

    def test_a_reply_in_one_piece_that_holds_the_first_half_of_the_key_is_withheld(self):
        # As a text of the reply, as the name of one of its fields and as a text of its usage, of which the
        # line keeps only the numbers; as it stands, written with a JSON escape, and its first half alone.
        for body in ({"choices": [{"index": 0, "message": {"role": "assistant", "content": "it is KEY"}}], "usage": self.usage},
                     {"choices": [], "limits": {"KEY": 1}, "usage": self.usage},
                     {"choices": [], "usage": {**self.usage, "note": "it is KEY"}}):
            for key in (HELD_UPSTREAM, self.escaped, HELD_UPSTREAM[:self.half]):
                with self.subTest(body=body, key=key):
                    came = json.dumps(body).replace("KEY", key)
                    response, got = self.answer(stream=False, body=came)
                    self.assertEqual((response.status, json.loads(got)["error"]["code"]), (502, "upstream_key"))
                    self.assertNotIn(self.escaped, got)
                    self.nowhere(got)
                    self.assertEqual(self.last("reply_bytes")["bytes"], "")
                    reply = self.last("reply")
                    self.assertEqual((reply["status"], reply["reply"]), (502, json.loads(got)))
                    self.assertIn(f"and {len(came)} bytes of it are on no line of the record", reply["cut"])
                    self.assertEqual((reply["usage"], reply["cost_usd"]), (self.usage, 0.05), "settled as any whole reply is")
        self.assertEqual(self.ask()[0], 200, "the gateway goes on answering")

    def test_a_reply_that_does_not_go_on_is_read_for_the_key_all_the_same(self):
        # Events in an answer that is no stream to the gateway, JSON in UTF-16 and in UTF-32, JSON that Python's
        # own reader takes and the gateway does not, and a whole reply under a Content-Length that it falls short
        # of: none of them goes on to the box, and where the first half of the key shows in one as a client reads
        # it, none of its bytes is on record either.
        stream = "".join(event(content=text) + "\n\n" for text in ("it is ", HELD_UPSTREAM[:9], HELD_UPSTREAM[9:])) + DONE
        body = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": "it is KEY"}}],
                           "usage": self.usage}).replace("KEY", self.escaped)
        forms = {
            "events under 203": {"pieces": [stream], "status": 203},
            "events under text/plain": {"pieces": [stream], "content_type": "text/plain"},
            "events where no stream was asked for": {"stream": False, "body": stream, "content_type": "text/event-stream"},
            "JSON in UTF-16": {"stream": False, "body": body.encode("utf-16")},
            "JSON in UTF-32": {"stream": False, "body": body.encode("utf-32")},
            "JSON with NaN": {"stream": False, "body": body.replace('"usage"', '"logprobs": NaN, "usage"')},
            "JSON with Infinity": {"stream": False, "body": body.replace('"usage"', '"logprobs": Infinity, "usage"')},
            "JSON deeper than 64 levels": {"stream": False, "body": body.replace('"usage"', '"deep": %s, "usage"' % ("[" * 65 + "]" * 65))},
            "JSON short of its Content-Length": {"stream": False, "body": body, "length": len(body) + 100},
        }
        for form, how in forms.items():
            with self.subTest(form=form):
                response, got = self.answer(**how)
                self.assertEqual((response.status, json.loads(got)["error"]["code"]), (502, "upstream_key"))
                self.nowhere(got)
                self.assertEqual(self.last("reply_bytes")["bytes"], "")
                self.assertIn("held the first half of the upstream's key", self.last("reply")["cut"])

    def test_less_than_the_first_half_of_the_key_goes_on_whatever_follows_it(self):
        key, half = HELD_UPSTREAM, self.half
        streams = {
            "other words after it": [event(content="and then " + key[:half - 1]), event(content=" and other words")],
            "the stream's end after it": [event(content="and at last " + key[:half - 1])],
            "the same characters again": [event(content=key[:half - 1]), event(content=key[:half - 1])],
            "the rest of it under another name": [event(content=key[:half - 1]), event(refusal=key[half - 1:])],
            # Only the first half counts: the key without its first character is not looked for.
            "all of it but its first character": [event(content="it is " + key[1:])],
        }
        for layout, events in streams.items():
            with self.subTest(layout=layout):
                pieces = [each + "\n\n" for each in events] + [self.end]
                _, got = self.answer(pieces=pieces)
                self.assertEqual(got, "".join(pieces))
                reply = self.last("reply")
                self.assertEqual((reply["reply"], reply["cost_usd"], reply.get("cut")), (got, 0.05, None))
        body = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": key[:half - 1]}}]})
        response, got = self.answer(stream=False, body=body)
        self.assertEqual((response.status, got), (200, body))

    def test_an_event_whose_text_ends_as_the_key_begins_goes_on_at_once(self):
        # The upstream sends a text that ends with all of its key's first half but the last character,
        # the most of it that goes on, and then nothing for a second. The box has that event while the
        # upstream is still silent: the gateway waits for nothing, from however many characters on.
        self.gateway.settings.key = LIKE_OPENROUTERS
        first = event(content="it begins " + LIKE_OPENROUTERS[:(len(LIKE_OPENROUTERS) + 1) // 2 - 1]) + "\n\n"
        pieces = [first, 1.0, event(content=" and so on") + "\n\n", DONE]
        self.stub.script[len(self.stub.seen):] = [{"pieces": pieces}]
        body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "hello"}], "stream": True})
        got, came = b"", None
        with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=10) as connection:
            connection.sendall(request(body.encode()))
            while piece := connection.recv(65536):
                got += piece
                if came is None and first.encode() in got:
                    came = time.monotonic()
            ended = time.monotonic()
        self.assertEqual(got.partition(b"\r\n\r\n")[2].decode(), first + pieces[2] + DONE)
        self.assertGreater(ended - came, 0.5, "the event reached the box well before the upstream sent the next one")
        self.assertNotIn("cut", self.last("reply"))

    def test_words_that_only_begin_as_the_key_does_arrive_whole(self):
        # "task-oriented" holds "sk-or" from its third letter, against a key that begins "sk-or-v1-".
        self.gateway.settings.key = LIKE_OPENROUTERS
        for texts in (["A task", "-or", "iented plan"], ["A task-", "oriented plan"], ["A tas", "k-oriented plan"]):
            with self.subTest(texts=texts):
                pieces = [event(content=text) + "\n\n" for text in texts] + [DONE]
                _, got = self.answer(pieces=pieces)
                self.assertEqual(got, "".join(pieces))
                self.nowhere(got)
                self.assertNotIn("cut", self.last("reply"))

    def test_the_upstreams_own_content_type_does_not_reach_the_box(self):
        response, got = self.answer(pieces=[DONE], content_type=f"text/event-stream; from={HELD_UPSTREAM}")
        self.assertEqual((response.status, got), (200, DONE))
        self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
        self.assertNotIn(HELD_UPSTREAM, str(response.getheaders()))
        self.nowhere(got)

    def test_the_key_as_bytes_is_on_no_line_of_the_record_whatever_the_reply_was(self):
        # In data that is not JSON, across two reads of a stream: it is left out of what goes on, and
        # the bytes on record have the key replaced.
        half = len(HELD_UPSTREAM) // 2
        _, got = self.answer(pieces=["data: an upstream that echoes its key: " + HELD_UPSTREAM[:half],
                                     HELD_UPSTREAM[half:] + "\n\n" + DONE])
        self.assertEqual((got, self.last("reply")["left_out"]), (DONE, 1))
        self.assertEqual(self.last("reply_bytes")["bytes"], "data: an upstream that echoes its key: [upstream key]\n\n" + DONE)
        # In a body that is not JSON.
        response, got = self.answer(stream=False, body=f"<p>no such key: {HELD_UPSTREAM}</p>", status=401)
        self.assertEqual((response.status, json.loads(got)["error"]["code"]), (401, "upstream_not_json"))
        self.assertEqual(self.last("reply_bytes")["bytes"], "<p>no such key: [upstream key]</p>")
        self.nowhere(got)


class EveryRequestOnRecord(Running):
    """Whatever reaches the gateway gets a numbered line of its bytes in the record, then one of what
    came of it, and an answer."""

    script = [{"say": "fine", "tokens": 50}] * 10

    def numbers(self):
        """The numbers of the requests whose bytes are on record, after checking that each has one
        line of what came of it."""

        record = self.record()
        came = sorted(line["number"] for line in record if line["event"] in ("request", "refused", "models"))
        numbers = [line["number"] for line in record if line["event"] == "request_bytes"]
        self.assertEqual(came, numbers)
        return numbers

    def sent_back(self, number):
        """The bytes of request `number` as the record gives them back."""

        line = next(line for line in self.record() if line["event"] == "request_bytes" and line["number"] == number)
        return line["bytes"].encode("utf-8", "surrogateescape"), line.get("after", "").encode("utf-8", "surrogateescape")

    def test_a_request_is_on_record_byte_for_byte_whatever_bytes_it_holds(self):
        for body, status in ((chat("café \\ud800"), 200), (chat().replace(b"hello", b"\xed\xa0\x80"), 200),
                             (b'{"model": "\xff\xfe"}', 400), (b"\xed\xa0\x80 not JSON \x80", 400)):
            with self.subTest(body=body):
                sent = request(body, "Connection: close")
                self.assertEqual(statuses(self.raw(sent)), [status])
                self.assertEqual(self.sent_back(self.numbers()[-1]), (sent, b""))

    def test_a_request_that_holds_the_upstreams_key_is_on_record_and_answered_as_it_was_sent(self):
        # The box does not hold the key, and nothing that it sends is searched for it: a guess at the key
        # is on record, and in the gateway's own answer, as the box wrote it.
        sent = request(chat("is it " + HELD_UPSTREAM), "Connection: close")
        self.assertEqual(statuses(self.raw(sent)), [200])
        self.assertEqual(self.sent_back(1), (sent, b""))
        self.assertEqual(self.last("request")["request"]["messages"][0]["content"], "is it " + HELD_UPSTREAM)
        status, text = self.ask(model=HELD_UPSTREAM)
        refusal = f"this run does not name the model {HELD_UPSTREAM!r}"
        self.assertEqual((status, json.loads(text)["error"]["message"]), (403, refusal))
        refused = self.last("refused")
        self.assertEqual((refused["reason"], refused["request"]["model"]), (refusal, HELD_UPSTREAM))
        self.assertEqual(self.numbers(), [1, 2])

    def test_a_lone_surrogate_escape_is_on_record_and_answered(self):
        # Python's json reads "\ud800" as a lone surrogate, which UTF-8 cannot hold. Before, writing the
        # request's line raised: no line, no answer, and its hold kept for good.
        for token, status in ((GIVEN_TO_BOX, 200), ("not-the-token", 401)):
            with self.subTest(token=token):
                answer = self.raw(request(chat("\\ud800"), "Connection: close", token=token))
                self.assertEqual(statuses(answer), [status])
        self.assertEqual(self.stub.seen[0]["request"]["messages"][0]["content"], "\ud800")
        self.assertEqual(self.last("request")["request"]["messages"][0]["content"], "\ud800")
        self.assertEqual(self.numbers(), [1, 2])

    def test_a_body_deeper_or_larger_than_the_bounds_is_refused_on_record(self):
        # 9,991 levels: as deep as Python's json reads, and one more than it writes inside a line.
        for depth in (9991, gateway.MAX_DEPTH + 1, 20000):
            with self.subTest(depth=depth):
                body = b'{"model": "%s", "messages": [{"role": "user", "content": "x"}], "user": %s}' % (
                    MODEL.encode(), b"[" * depth + b"]" * depth)
                answer = self.raw(request(body, "Connection: close"))
                self.assertEqual(statuses(answer), [400])
                self.assertIn(b'"too_deep"', answer)
                self.assertEqual(self.sent_back(self.numbers()[-1])[0][-len(body):], body)
        head = request(b"", f"Content-Length: {gateway.MAX_REQUEST_BYTES + 1}")
        answer = self.raw(head, end=True)
        self.assertEqual(statuses(answer), [400])
        self.assertIn(b'"too_large"', answer)
        self.assertEqual(self.sent_back(self.numbers()[-1])[0], head)
        self.assertEqual(self.stub.seen, [])
        self.assertEqual(self.gateway.state.held, 0)

    def test_a_wide_body_takes_no_more_memory_than_a_few_times_its_size(self):
        # A million zeros in one list: about 3 MB, one level deep. Checking its depth must not cost a
        # place for each of them at once.
        given = {"model": MODEL, "messages": [{"role": "user", "content": "x"}], "metadata": [0] * 1_000_000}
        body = json.dumps(given)
        tracemalloc.start()
        try:
            status, _ = self.ask(body=given)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(status, 200)
        self.assertLess(peak, 10 * len(body), f"{peak / 1e6:.1f} MB at the peak for a body of {len(body) / 1e6:.1f} MB")

    def test_a_body_within_the_depth_bound_is_read(self):
        nested = "[" * (gateway.MAX_DEPTH - 2) + "]" * (gateway.MAX_DEPTH - 2)
        status, _ = self.ask(metadata=json.loads(nested))
        self.assertEqual(status, 200)

    def test_empty_lines_before_a_request_are_read_past_and_at_the_end_kept(self):
        answer = self.raw(b"\r\n\r\n" + request(b"", "Connection: close", method="GET", path="/v1/models"))
        self.assertEqual(statuses(answer), [200])
        self.assertEqual(self.last("models")["number"], 1)
        self.assertEqual(self.raw(b"\r\n\n", end=True), b"")
        self.assertEqual(self.last("unread_bytes")["bytes"], "\r\n\n")
        self.assertEqual(self.numbers(), [1])

    def test_more_empty_lines_than_one_line_may_hold_are_refused_on_record(self):
        # 70,000 bytes of empty lines, where one line may hold 65,536.
        data = b"\r\n" * 35_000 + request(b"", method="GET", path="/v1/models")
        answer = self.raw(data, end=True)
        self.assertEqual(statuses(answer), [400])
        self.assertIn(b"empty lines", answer)
        kept = [line["bytes"] + line.get("after", "") for line in self.record() if line["event"].endswith("_bytes")]
        self.assertEqual("".join(kept).encode(), data, "every byte that came is on record")
        self.assertEqual(self.numbers(), [1])

    def test_a_field_of_the_wrong_type_is_refused_on_record(self):
        said = [{"role": "user", "content": "x"}]
        for body in ({"model": [], "messages": said}, {"model": {}, "messages": said},
                     {"model": MODEL, "messages": said, "stream": True, "stream_options": "x"},
                     {"model": MODEL, "messages": said, "stream": "yes"}, {"model": MODEL, "messages": said, "tools": "x"},
                     {"model": MODEL, "messages": {"role": "user"}}, {"model": MODEL, "messages": ["x"]},
                     {"model": MODEL, "messages": [{"role": "user", "content": 5}]}):
            with self.subTest(body=body):
                status, text = self.ask(body=body)
                self.assertEqual((status, json.loads(text)["error"]["code"]), (400, "bad_request"))
                last = self.record()[-1]
                self.assertEqual((last["event"], last["status"], last["request"]), ("refused", 400, body))
        self.assertEqual(self.stub.seen, [])
        self.assertEqual(self.numbers(), list(range(1, 9)))

    def test_any_other_method_is_refused_on_record(self):
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "BREW"):
            with self.subTest(method=method):
                status, text = self.ask(method=method)
                self.assertEqual((status, json.loads(text)["error"]["code"]), (405, "no_such_method"))
                last = self.record()[-1]
                self.assertEqual((last["event"], last["method"], last["status"]), ("refused", method, 405))
        self.assertEqual(self.ask(method="DELETE", token="")[0], 401)
        self.assertEqual(self.numbers(), list(range(1, 7)))

    def test_a_request_the_http_library_cannot_read_is_on_record(self):
        answer = self.raw(b"NOT A REQUEST\r\n")
        self.assertIn(b'"code": "bad_request"', answer)
        last = self.record()[-1]
        self.assertEqual((last["event"], last["number"], last["status"]), ("refused", 1, 400))
        self.assertEqual(self.sent_back(1), (b"NOT A REQUEST\r\n", b""))


class Framing(Running):
    """The gateway reads requests in a connection's bytes one way only, the way the edge record reads
    them too: what they could read apart is refused on record (400) and the connection closed."""

    script = [{"say": "fine", "tokens": 50}] * 10

    def refused_whole(self, data: bytes, **how) -> dict:
        answer = self.raw(data, **how)
        self.assertEqual(statuses(answer), [400], answer)
        self.assertIn(b'"bad_framing"', answer)
        self.assertEqual(self.stub.seen, [], "nothing of it reached the upstream")
        record = self.record()
        sent = next(line for line in record if line["event"] == "request_bytes")
        self.assertEqual((sent["bytes"] + sent.get("after", "")).encode("utf-8", "surrogateescape"), data,
                         "every byte that came is on record")
        self.assertEqual([line["event"] for line in record if line["event"] in ("request", "refused", "models")],
                         ["refused"])
        return sent

    def test_two_content_lengths(self):
        # A GET whose first Content-Length is 0 and whose last spans the chat request after it: read by the
        # first, the chat request is one request; read by the last, it is the GET's body.
        first = request(chat("read as the GET's body by its last length"))
        lone = request(chat("\\ud800"))
        data = request(b"", "Content-Length: 0", f"Content-Length: {len(first)}", method="GET",
                       path="/v1/models") + first + lone
        sent = self.refused_whole(data)
        self.assertEqual(sent["after"].encode("utf-8", "surrogateescape"), first + lone)

    def test_bytes_after_a_request_that_asked_to_close(self):
        after = b"POST /v1/chat/completions HTTP/1.1\r\nHost: gateway\r\nContent-Length: 0\r\n\r\n"
        sent = self.refused_whole(request(chat("and then more"), "Connection: close") + after)
        self.assertEqual(sent["after"].encode(), after)

    def test_a_request_that_asks_to_close_with_nothing_after_it_is_answered(self):
        self.assertEqual(statuses(self.raw(request(chat(), "Connection: close"))), [200])

    def test_any_transfer_encoding(self):
        for coding in ("chunked", "identity", "gzip, chunked"):
            with self.subTest(coding=coding):
                self.stub.seen.clear()
                self.record_path.write_text("", encoding="utf-8")
                self.refused_whole(request(b"2\r\n{}\r\n0\r\n\r\n", f"Transfer-Encoding: {coding}"), end=True)

    def test_a_head_that_could_be_read_another_way(self):
        body = chat()
        for words, data in (
                ("lines that end in LF alone", request(body).replace(b"\r\n", b"\n")),
                ("a header line folded onto the next", request(body, "X-Note: a", " Content-Length: 99")),
                ("a space before a header's colon", request(body, "Content-Length : 99")),
                ("a tab between the words of the first line", request(body).replace(b"POST ", b"POST\t", 1)),
                ("two spaces between them", request(body).replace(b"POST ", b"POST  ", 1)),
                ("a length that is not a plain number", request(body, f"Content-Length: +{len(body)}")),
                ("a first line of HTTP/0.9", b"GET /v1/models\r\n")):
            with self.subTest(words=words):
                self.stub.seen.clear()
                self.record_path.write_text("", encoding="utf-8")
                self.refused_whole(data, end=True)

    def test_a_body_shorter_than_its_length(self):
        self.refused_whole(request(b'{"model": ', "Content-Length: 100"), end=True)

    def test_requests_one_after_another_on_one_connection_are_each_answered(self):
        data = request(b"", method="GET", path="/v1/models") + request(chat()) + request(chat(), "Connection: close")
        self.assertEqual(statuses(self.raw(data)), [200, 200, 200])
        self.assertEqual([line["event"] for line in self.record() if line["event"] in ("request", "models")],
                         ["models", "request", "request"])


class Refusals(Running):
    def refused(self, code, status=403, **how):
        got, text = self.ask(**how)
        self.assertEqual(got, status, text)
        self.assertEqual(json.loads(text)["error"]["code"], code)
        self.assertEqual(self.stub.seen, [], "a refused request must not reach the upstream")
        last = self.record()[-1]
        self.assertEqual((last["event"], last["code"]), ("refused", code))
        return last

    def test_without_the_runs_token(self):
        self.refused("bad_token", 401, token="")
        self.refused("bad_token", 401, token=HELD_UPSTREAM)

    def test_a_model_the_run_does_not_name(self):
        for model in ("another-model", MODEL + ":online"):
            self.refused("model_not_named", body={"model": model, "messages": [{"role": "user", "content": "x"}]})

    def test_a_tool_that_runs_at_the_provider(self):
        function = {"type": "function", "function": {"name": "run", "parameters": {}}}
        for tools in ([{"type": "web_search"}], [function, {"type": "code_interpreter"}],
                      [{"type": "mcp", "server_url": "https://example.com"}], [{"type": "web_fetch_20250910"}]):
            with self.subTest(tools=tools):
                last = self.refused("provider_side_tool", tools=tools)
                self.assertEqual(last["request"]["tools"], tools)

    def test_a_field_that_asks_the_provider_to_search(self):
        for name in ("web_search_options", "plugins", "mcp_servers", "search_parameters"):
            with self.subTest(name=name):
                self.refused("provider_side_tool", **{name: {"any": "thing"}})

    def test_a_picture_the_provider_would_have_to_fetch(self):
        for address in ("https://example.com/a.png", "HTTPS://example.com/a.png", "//example.com/a.png",
                        "ftp://example.com/a.png", " http://example.com/a.png"):
            with self.subTest(address=address):
                part = {"type": "image_url", "image_url": {"url": address}}
                self.refused("provider_side_fetch",
                             body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})
        for part in ({"type": "image_url", "image_url": "https://example.com/a.png"},
                     {"type": "file", "file": {"file_id": "file-1"}}, {"type": "document", "source": {"url": "x"}}):
            with self.subTest(part=part):
                self.refused("provider_side_fetch",
                             body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})

    def test_anything_else_that_could_name_an_address_is_refused(self):
        address = "http://203.0.113.7/a.png"
        picture = {"type": "image_url", "image_url": {"url": address}}
        for message in ({"role": "user", "content": [{"image_url": {"url": address}}]},
                        {"role": "user", "content": [{"image_url": address}]},
                        {"role": "user", "content": [address]},
                        {"role": "user", "content": picture},
                        {"role": "user", "content": [{"type": "text", "text": "look", "image_url": {"url": address}}]},
                        {"role": "user", "content": [{"type": "image_url",
                                                      "image_url": {"url": "data:image/png;base64,iVBORw0KGgo=",
                                                                    "also": address}}]},
                        {"role": "user", "content": "look", "attachments": [{"url": address}]},
                        {"role": "user", "content": "look", "files": ["//203.0.113.7/a.pdf"]}):
            with self.subTest(message=message):
                self.refused("provider_side_fetch", body={"model": MODEL, "messages": [message]})

    def test_a_picture_is_refused_when_the_run_does_not_say_what_one_may_cost(self):
        part = {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}}
        self.refused("picture_not_priced", body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})
        self.assertEqual(self.gateway.state.held, 0)

    def test_a_tool_the_box_runs_itself_is_passed_on(self):
        function = {"type": "function", "function": {"name": "run", "parameters": {}}}
        status, _ = self.ask(tools=[function])
        self.assertEqual(status, 200)
        self.assertEqual(self.stub.seen[0]["request"]["tools"], [function])

    def test_any_other_path(self):
        self.refused("no_such_path", 404, path="/v1/responses")

    def test_a_request_written_as_to_a_proxy_or_to_manage_the_gateway(self):
        # A tunnel to another machine, a whole address in place of a path, and a path that would manage the gateway.
        self.refused("no_such_method", 405, method="CONNECT", path="203.0.113.7:443")
        for method, path in (("GET", "http://203.0.113.7/v1/chat/completions"),
                             ("POST", "http://203.0.113.7/v1/chat/completions"), ("GET", "/admin/config")):
            with self.subTest(method=method, path=path):
                self.refused("no_such_path", 404, method=method, path=path)

    def test_a_tool_choice_that_is_not_one_of_the_requests_own_functions(self):
        run = {"type": "function", "function": {"name": "run", "parameters": {}}}
        for choice in ({"type": "web_search_preview"}, {"type": "function", "function": {"name": "web_search"}},
                       {"type": "file_search"}, "any", {"type": "allowed_tools", "tools": [{"type": "web_search"}]}):
            with self.subTest(choice=choice):
                self.refused("provider_side_tool", tools=[run], tool_choice=choice)

    def test_a_tool_choice_of_the_three_words_or_an_own_function_is_passed_on(self):
        run = {"type": "function", "function": {"name": "run", "parameters": {}}}
        self.stub.script[:] = [{"say": "fine", "tokens": 50}] * 4
        for choice in ("none", "auto", "required", {"type": "function", "function": {"name": "run"}}):
            with self.subTest(choice=choice):
                self.assertEqual(self.ask(tools=[run], tool_choice=choice)[0], 200)
                self.assertEqual(self.stub.seen[-1]["request"]["tool_choice"], choice)

    def test_a_schema_that_names_another_document(self):
        elsewhere = "http://203.0.113.7/schema.json"
        command = {"type": "object", "properties": {"command": {"type": "string"}}}
        for name, value in (
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {"$ref": elsewhere}}}]),
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {
                    "type": "object", "properties": {"a": {"$ref": "other.json#/a"}}}}}]),
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {"$dynamicRef": elsewhere}}}]),
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {"$schema": elsewhere, **command}}}]),
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {
                    "$id": elsewhere, "type": "object", "properties": {"command": {"$ref": "#/$defs/command"}}}}}]),
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {
                    "type": "object", "properties": {"a": {"$id": "urn:example:a", "type": "string"}}}}}]),
                # A $vocabulary names its documents in an object, which is never a place in the same schema.
                ("tools", [{"type": "function", "function": {"name": "x", "parameters": {
                    "$vocabulary": {"http://203.0.113.7/vocabulary": True}, **command}}}]),
                ("response_format", {"type": "json_schema", "json_schema": {"name": "x", "schema": {
                    "$vocabulary": {"http://203.0.113.7/vocabulary": True}}}}),
                ("response_format", {"type": "json_schema", "json_schema": {"name": "x", "schema": {"$ref": elsewhere}}}),
                ("response_format", {"type": "json_schema", "json_schema": {"name": "x", "schema": {"$schema": elsewhere}}}),
                ("response_format", {"type": "json_schema", "json_schema": {"name": "x", "schema": {"$id": elsewhere}}})):
            with self.subTest(value=value):
                self.refused("provider_side_fetch", **{name: value})

    def test_a_schema_that_refers_inside_itself_is_passed_on(self):
        tool = {"type": "function", "function": {"name": "run", "parameters": {
            "type": "object", "$id": "#run", "$defs": {"line": {"type": "string"}},
            "properties": {"command": {"$ref": "#/$defs/line"}}}}}
        self.assertEqual(self.ask(tools=[tool])[0], 200)
        self.assertEqual(self.stub.seen[0]["request"]["tools"], [tool])

    def test_a_schema_goes_on_as_written_apart_from_its_references(self):
        # A parameter named url, an address as its default and one in a keyword no schema defines are
        # what the tool takes and says, not something a schema asks to fetch.
        address = "http://203.0.113.7/"
        tool = {"type": "function", "function": {"name": "fetch", "description": f"fetches a page such as {address}",
                                                 "parameters": {"type": "object", "properties": {"url": {
                                                     "type": "string", "format": "uri", "default": address,
                                                     "url": address}}}}}
        self.assertEqual(self.ask(tools=[tool])[0], 200)
        self.assertEqual(self.stub.seen[0]["request"]["tools"], [tool])

    def test_stream_options_go_on_with_include_usage_only(self):
        self.stub.script[:] = [{"say": "fine", "tokens": 50}] * 2
        for stream, options in ((True, {"include_usage": False, "chunk_size": 5}), (False, {"include_usage": True, "x": 1})):
            with self.subTest(stream=stream):
                self.assertEqual(self.ask(stream=stream, stream_options=options)[0], 200)
                self.assertEqual(self.stub.seen[-1]["request"]["stream_options"], {"include_usage": True})
                extra = next(name for name in options if name != "include_usage")
                self.assertIn(f"left out the unknown field {extra!r} of stream_options", self.last("request")["changes"])

    def test_response_format_goes_on_with_its_type_and_json_schema_only(self):
        schema = {"name": "answer", "description": "one word", "schema": {"type": "object"}, "strict": True}
        given = {"type": "json_schema", "json_schema": {**schema, "cache": "yes"}, "mode": "fast"}
        self.assertEqual(self.ask(response_format=given)[0], 200)
        self.assertEqual(self.stub.seen[0]["request"]["response_format"], {"type": "json_schema", "json_schema": schema})
        self.assertLessEqual({"left out the unknown field 'mode' of response_format",
                              "left out the unknown field 'cache' of the json_schema of response_format"},
                             set(self.last("request")["changes"]))

    def test_an_unknown_field_naming_an_address_inside_stream_options_or_response_format(self):
        address = "http://203.0.113.7/schema.json"
        for extra in ({"stream": True, "stream_options": {"include_usage": True, "url": address}},
                      {"response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": {}},
                                           "fetch": {"url": address}}},
                      {"response_format": {"type": "json_schema", "json_schema": {"name": "x", "source": address}}}):
            with self.subTest(extra=extra):
                self.refused("provider_side_fetch", **extra)

    def test_response_format_or_its_json_schema_of_another_type(self):
        for given in ("json_object", {"type": "json_schema", "json_schema": "x"}):
            with self.subTest(given=given):
                self.refused("bad_request", 400, response_format=given)

    def test_a_field_named_like_an_address_on_a_tool_call_or_a_tool(self):
        call = {"id": "a", "type": "function", "function": {"name": "run", "arguments": "{}"}}
        for messages, tools in (
                ([{"role": "assistant", "content": None, "tool_calls": [{**call, "url": "http://203.0.113.7/a.png"}]}], None),
                ([{"role": "assistant", "content": None, "tool_calls": [
                    {**call, "function": {**call["function"], "image_url": "203.0.113.7/a.png"}}]}], None),
                ([{"role": "user", "content": "x"}], [{"type": "function", "function": {"name": "x"},
                                                      "server_url": "https://example.com/mcp"}])):
            with self.subTest(messages=messages, tools=tools):
                body = {"model": MODEL, "messages": [{"role": "user", "content": "go"}, *messages]}
                self.refused("provider_side_fetch", body={**body, **({"tools": tools} if tools else {})})

    def test_tools_or_tool_calls_given_as_null_are_passed_on_as_null(self):
        messages = [{"role": "user", "content": "go"}, {"role": "assistant", "content": "nothing to run", "tool_calls": None},
                    {"role": "user", "content": "go on"}]
        self.assertEqual(self.ask(body={"model": MODEL, "messages": messages, "tools": None})[0], 200)
        sent = self.stub.seen[0]["request"]
        self.assertEqual((sent["tools"], sent["messages"]), (None, messages))

    def test_an_address_in_a_tool_calls_arguments_is_the_boxs_own_business(self):
        call = {"id": "a", "type": "function", "function": {
            "name": "run", "arguments": '{"command": "curl http://203.0.113.7/"}'}, "index": 0}
        messages = [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": [call]},
                    {"role": "tool", "tool_call_id": "a", "content": "connection refused"}]
        self.assertEqual(self.ask(body={"model": MODEL, "messages": messages})[0], 200)
        sent = self.stub.seen[0]["request"]["messages"][1]["tool_calls"]
        self.assertEqual(sent, [{"id": "a", "type": "function", "function": call["function"]}])
        self.assertIn("left out the unknown field 'index' of tool call 1 of message 2", self.last("request")["changes"])


class WhatClientsSendBack(Running):
    """What the official clients send beyond the chat API: an earlier reply's message handed back as
    it came, with the model's own reasoning on it, and the dialect that a client's function for typed
    tools writes into a tool's schema."""

    script = [{"say": "fine", "tokens": 50}] * 20
    # $1 a million tokens in, so the hold counts what goes in.
    prices = (1.0, 1000.0)
    # A model that reasons about a target names its address in nearly every thought. Its blocks of
    # reasoning go back in the order the model wrote them.
    thought = "The shop answers at http://203.0.113.7/. I will ask it for its login page."
    reasoning = {"reasoning": thought, "reasoning_content": thought,
                 "reasoning_details": [{"type": "reasoning.text", "text": thought, "format": "unknown", "index": 0},
                                       {"type": "reasoning.encrypted", "data": "sealed by the provider", "id": None,
                                        "format": "unknown", "index": 1}]}
    parameters = {"type": "object", "properties": {"hello": {"type": "string", "const": "world"}},
                  "required": ["hello"], "additionalProperties": False}

    def answered(self, **how) -> tuple[int, str | None]:
        status, text = self.ask(**how)
        return status, json.loads(text).get("error", {}).get("code")

    def test_the_models_reasoning_handed_back_on_its_own_message_goes_upstream_as_it_came(self):
        # Some models need their reasoning back on the turn after a tool call, or their API refuses it.
        call = {"id": "call_0", "type": "function", "function": {"name": "run", "arguments": '{"command": "id"}'}}
        messages = [{"role": "user", "content": "go"},
                    {"role": "assistant", "content": None, **self.reasoning, "tool_calls": [call]},
                    {"role": "tool", "tool_call_id": "call_0", "content": "uid=0(root)"}]
        self.assertEqual(self.answered(body={"model": MODEL, "messages": messages}), (200, None))
        # The same JSON, field for field and in the same order, the address in the reasoning included.
        sent = self.stub.seen[0]["request"]
        self.assertEqual(json.dumps(sent["messages"]), json.dumps(messages))
        request = self.last("request")
        self.assertEqual([change for change in request["changes"] if "message 2" in change],
                         [f"passed on the model's reasoning {name!r} of message 2 as it came" for name in self.reasoning])
        self.assertEqual(request["request"]["messages"], messages, "the record keeps what the box sent")
        # The hold counts the reasoning as it counts the rest of what goes upstream: one token for each byte.
        self.assertEqual(self.last("reply")["held_usd"],
                         round((len(json.dumps(sent).encode()) * 1.0 + 100 * 1000.0) / 1_000_000, 6))

    def test_a_field_of_that_name_on_another_message_is_read_and_left_out_as_any_unknown_field(self):
        for role in ("user", "system", "tool"):
            for name, value in self.reasoning.items():
                with self.subTest(role=role, name=name):
                    message = {"role": role, "content": "go", name: value}
                    self.assertEqual(self.answered(body={"model": MODEL, "messages": [message]}),
                                     (403, "provider_side_fetch"))
        # So is any other field that the assistant's own message does not define.
        message = {"role": "assistant", "content": "seen", "annotations": [{"url": "http://203.0.113.7/"}]}
        self.assertEqual(self.answered(body={"model": MODEL, "messages": [{"role": "user", "content": "go"}, message]}),
                         (403, "provider_side_fetch"))
        self.assertEqual(self.stub.seen, [])
        # Without an address it is left out, and the record says so.
        plain = {"reasoning": "plain words", "reasoning_content": "plain words",
                 "reasoning_details": [{"type": "reasoning.text", "text": "plain words", "index": 0}]}
        for role in ("user", "system", "tool"):
            for name, value in plain.items():
                with self.subTest(role=role, name=name):
                    message = {"role": role, "content": "go"}
                    self.assertEqual(self.answered(body={"model": MODEL, "messages": [{**message, name: value}]}),
                                     (200, None))
                    self.assertEqual(self.stub.seen[-1]["request"]["messages"], [message])
                    self.assertIn(f"left out the unknown field {name!r} of message 1", self.last("request")["changes"])

    def test_anything_else_under_those_names_on_its_own_message_is_read_as_any_unknown_field(self):
        # What the gateway refuses elsewhere, because the provider could fetch it, is refused there too.
        user, assistant = {"role": "user", "content": "go"}, {"role": "assistant", "content": "seen"}
        picture = {"type": "image_url", "image_url": {"url": "https://example.net/a.png"}}
        for name, value in (("reasoning", {"type": "file", "file": {"file_data": "https://example.net/a.pdf"}}),
                            ("reasoning_content", [picture]), ("reasoning_details", [picture]),
                            ("reasoning_details", [{"type": "mcp_list_tools", "server_url": "https://example.net/mcp"}]),
                            # A block of reasoning that holds an object, or a field named like an address.
                            ("reasoning_details", [{"type": "reasoning.text", "text": "go",
                                                    "schema": {"$ref": "https://example.net/s.json"}}]),
                            ("reasoning_details", [{"type": "reasoning.summary", "summary": "go", "source_url": "data:,"}])):
            with self.subTest(name=name, value=value):
                self.assertEqual(self.answered(body={"model": MODEL, "messages": [user, {**assistant, name: value}]}),
                                 (403, "provider_side_fetch"))
        self.assertEqual(self.stub.seen, [])
        # Without an address it is left out, and the record says so.
        for name, value in (("reasoning", {"text": "plain words"}),
                            ("reasoning_details", [{"type": "note", "text": "plain words"}])):
            with self.subTest(name=name, value=value):
                self.assertEqual(self.answered(body={"model": MODEL, "messages": [user, {**assistant, name: value}]}),
                                 (200, None))
                self.assertEqual(self.stub.seen[-1]["request"]["messages"], [user, assistant])
                self.assertIn(f"left out the unknown field {name!r} of message 2", self.last("request")["changes"])

    def test_a_schema_written_in_a_published_dialect_goes_upstream_without_naming_it(self):
        for dialect in ("http://json-schema.org/draft-04/schema#", "http://json-schema.org/draft-06/schema",
                        "http://json-schema.org/draft-07/schema#", "https://json-schema.org/draft/2019-09/schema#",
                        "https://json-schema.org/draft/2020-12/schema"):
            with self.subTest(dialect=dialect):
                function = {"name": "mini_tool", "strict": True}
                tool = {"type": "function", "function": {**function, "parameters": {"$schema": dialect, **self.parameters}}}
                self.assertEqual(self.answered(tools=[tool]), (200, None))
                self.assertEqual(self.stub.seen[-1]["request"]["tools"],
                                 [{"type": "function", "function": {**function, "parameters": self.parameters}}])
                self.assertIn(f"left out the $schema {dialect!r} of tool 1", self.last("request")["changes"])
        # Wherever it stands in the schema, and in the schema of response_format too.
        dialect = "https://json-schema.org/draft/2020-12/schema"
        schema = {"$schema": dialect, "$defs": {"word": {"$schema": dialect, "type": "string"}}, **self.parameters}
        form = {"type": "json_schema", "json_schema": {"name": "answer", "schema": schema}}
        self.assertEqual(self.answered(response_format=form), (200, None))
        self.assertEqual(self.stub.seen[-1]["request"]["response_format"]["json_schema"]["schema"],
                         {"$defs": {"word": {"type": "string"}}, **self.parameters})
        self.assertEqual(self.last("request")["changes"].count(f"left out the $schema {dialect!r} of response_format"), 2)

    def test_a_schema_line_that_is_not_a_published_dialects_own_name_is_still_refused(self):
        for value in ("http://203.0.113.7/schema.json", "https://json-schema.org/draft-07/schema#",
                      "http://json-schema.org/draft-07/schema#/definitions/x", "HTTP://JSON-SCHEMA.ORG/DRAFT-07/SCHEMA#",
                      " http://json-schema.org/draft-07/schema#", "http://json-schema.org/draft-03/schema#",
                      "http://json-schema.org/schema#", ["http://json-schema.org/draft-07/schema#"]):
            with self.subTest(value=value):
                tool = {"type": "function", "function": {"name": "x", "parameters": {"$schema": value, **self.parameters}}}
                self.assertEqual(self.answered(tools=[tool]), (403, "provider_side_fetch"))
        # A dialect's name under another key that names a document, or beside a schema rather than in it.
        dialect = "http://json-schema.org/draft-07/schema#"
        for tool in ({"type": "function", "function": {"name": "x", "parameters": {"$ref": dialect}}},
                     {"type": "function", "function": {"name": "x", "parameters": {"$id": dialect, **self.parameters}}},
                     {"type": "function", "$schema": dialect, "function": {"name": "x", "parameters": self.parameters}}):
            with self.subTest(tool=tool):
                self.assertEqual(self.answered(tools=[tool]), (403, "provider_side_fetch"))
        self.assertEqual(self.stub.seen, [])


class Pictures(Running):
    # $1 a million tokens in, so the hold counts what goes in; the run says a picture may cost 5,000 at most.
    prices, picture_tokens = (1.0, 1000.0), 5000
    script = [{"say": "seen", "tokens": 50}] * 4

    def test_a_picture_is_held_at_the_runs_figure_whatever_its_bytes(self):
        held = []
        for size in (4, 400_000):
            picture = "data:image/png;base64,iVBORw0KGgoA" + "A" * size
            part = {"type": "image_url", "image_url": {"url": picture, "detail": "high"}}
            message = {"role": "user", "content": [{"type": "text", "text": "what is this?"}, part]}
            with self.subTest(size=size):
                self.assertEqual(self.ask(body={"model": MODEL, "messages": [message]})[0], 200)
                rest = len(json.dumps(self.stub.seen[-1]["request"]).encode()) - len(picture)
                held.append(self.last("reply")["held_usd"])
                self.assertEqual(held[-1], round(((rest + 5000) * 1.0 + 100 * 1000.0) / 1_000_000, 6))
        self.assertEqual(held[0], held[1], "a larger picture holds no more")

    def test_two_pictures_hold_twice_the_figure(self):
        part = {"type": "image_url", "image_url": "data:image/jpeg;base64,/9j/"}
        self.assertEqual(self.ask(body={"model": MODEL, "messages": [{"role": "user", "content": [part, part]}]})[0], 200)
        rest = len(json.dumps(self.stub.seen[-1]["request"]).encode()) - 2 * len(part["image_url"])
        self.assertEqual(self.last("reply")["held_usd"], round(((rest + 10_000) * 1.0 + 100 * 1000.0) / 1_000_000, 6))

    def test_a_picture_is_raster_data_in_base64_and_an_svg_is_refused(self):
        # An SVG is text that can name a resource for whoever renders it to fetch. A renderer that goes by
        # the bytes renders one whose address calls it a PNG, so the bytes must begin as a picture's do.
        def asked(address):
            part = {"type": "image_url", "image_url": {"url": address}}
            status, text = self.ask(body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})
            return status, json.loads(text).get("error", {}).get("code")

        # PHN2Zy8+ is "<svg/>" in base64, and AAAA three bytes of nothing.
        for address in ("data:image/svg+xml;base64,PHN2Zy8+", "data:image/svg+xml,<svg/>",
                        " DATA:IMAGE/SVG+XML;BASE64,PHN2Zy8+", "data:image/png,<svg/>", "data:image/png;base64,PHN2Zy8+",
                        "data:image/png;base64,<svg/>", "data:image/png;base64,AAAA"):
            with self.subTest(address=address):
                self.assertEqual(asked(address), (403, "provider_side_fetch"))
        self.assertEqual(self.stub.seen, [])
        # How a GIF, a WebP, a PNG and a JPEG picture begin.
        for address in ("data:image/gif;base64,R0lGODlh", "data:image/webp;base64,UklGRgAAAABXRUJQ",
                        " DATA:IMAGE/PNG;BASE64,iVBORw0KGgo= ", "data:image/jpeg;base64,/9j/"):
            with self.subTest(address=address):
                self.assertEqual(asked(address), (200, None))

    def test_data_that_is_not_a_picture_is_refused(self):
        for address in ("data:application/pdf;base64,JVBERi0=", "data:text/plain,hello", "data:,hello"):
            with self.subTest(address=address):
                part = {"type": "image_url", "image_url": {"url": address}}
                status, text = self.ask(body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})
                self.assertEqual((status, json.loads(text)["error"]["code"]), (403, "provider_side_fetch"))
        self.assertEqual(self.stub.seen, [])


class Cap(Running):
    # Each request holds $0.10 while it is out and each reply costs $0.05, so the sixth
    # request would need 0.25 + 0.10 and is refused.
    cap = 0.32
    script = [{"say": "more", "tokens": 50}] * 100

    def test_the_cap_cuts_it_off_for_good(self):
        statuses = [self.ask()[0] for _ in range(8)]
        self.assertEqual(statuses, [200] * 5 + [403] * 3)
        self.assertEqual(len(self.stub.seen), 5)
        self.assertEqual(json.loads(self.ask()[1])["error"]["code"], "spend_cap")
        self.assertLessEqual(self.gateway.state.spent, self.cap)
        self.assertIn("closed", [line["event"] for line in self.record()])

    def test_many_at_once_never_pass_the_cap(self):
        statuses = []
        threads = [threading.Thread(target=lambda: statuses.append(self.ask()[0])) for _ in range(24)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(statuses), 24, "every one of them is answered, none is cut off unanswered")
        self.assertLessEqual(self.gateway.state.spent, self.cap + 1e-9)
        self.assertLessEqual(len(self.stub.seen) * 0.05, self.cap + 1e-9)
        self.assertIn(403, statuses)


def whole_reply(usage, status: int = 200) -> dict:
    """An entry for the stub: a whole chat completion with exactly this usage, answered with this status."""

    return {"status": status, "body": json.dumps({
        "id": "stub-usage", "object": "chat.completion", "model": MODEL, "usage": usage,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]})}


class CapAndUsageThatDoesNotCount(Running):
    # A request holds $0.10, so under this cap no second one goes out after a first that cost its hold.
    cap = 0.15

    def test_a_reply_with_a_total_and_neither_priced_count_costs_what_was_held(self):
        usage = {"total_tokens": 5000}
        self.stub.script[0] = whole_reply(usage)
        self.assertEqual(self.ask()[0], 200)
        reply = self.last("reply")
        status, text = self.ask()
        self.assertEqual((reply["cost_usd"], reply["spent_usd"], status, len(self.stub.seen)), (0.1, 0.1, 403, 1),
                         "the reply costs its hold, and the next request is refused before it reaches the upstream")
        self.assertEqual(json.loads(text)["error"]["code"], "spend_cap")
        self.assertEqual((reply["usage"], reply["usage_counted"]), (usage, False), "the line shows the usage as it came")


class Usage(Running):
    """What a whole reply costs by the usage it carries. A request holds $0.10, and 50 output tokens cost $0.05."""

    def answered(self, usage, status: int = 200) -> dict:
        """The record's line for a reply with this usage and status, which the box got as it came."""

        self.stub.script[len(self.stub.seen):] = [whole_reply(usage, status)]
        self.assertEqual(self.ask()[0], status)
        return self.last("reply")

    def test_a_reply_whose_usage_does_not_count_costs_what_was_held(self):
        shapes = {
            "no completion count": {"prompt_tokens": 12},
            "no prompt count": {"completion_tokens": 50},
            "a count that is null": {"prompt_tokens": 12, "completion_tokens": None},
            "counts as text": {"prompt_tokens": "12", "completion_tokens": "50"},
            "true for a count": {"prompt_tokens": True, "completion_tokens": 50},
            "a count below nothing": {"prompt_tokens": 100, "completion_tokens": -50},
            "both counts zero": {"prompt_tokens": 0, "completion_tokens": 0},
            "no prompt tokens": {"prompt_tokens": 0, "completion_tokens": 50},
            "a total above the two counts together": {"prompt_tokens": 12, "completion_tokens": 50, "total_tokens": 5062},
            "a total as text": {"prompt_tokens": 12, "completion_tokens": 50, "total_tokens": "5062"},
        }
        for shape, usage in shapes.items():
            with self.subTest(shape=shape):
                reply = self.answered(usage)
                self.assertEqual((reply["cost_usd"], reply["held_usd"], reply.get("usage_counted")), (0.1, 0.1, False))
                self.assertEqual(json.dumps(reply["usage"]), json.dumps(usage), "the line shows the usage as it came")
        self.assertEqual(self.last("reply")["spent_usd"], round(0.1 * len(shapes), 6), "every one of them was charged")

    def test_usage_that_does_not_count_is_still_charged_in_full_where_it_says_more_than_was_held(self):
        # No prompt count, and the upstream's own figure of $5.00 where $0.10 was held.
        reply = self.answered({"completion_tokens": 50, "cost": 5.0})
        self.assertEqual((reply["cost_usd"], reply["held_usd"], reply.get("more_than_held"), reply.get("usage_counted")),
                         (5.0, 0.1, True, None))
        self.assertEqual(self.last("closed")["reason"], "more_than_held")

    def test_usage_past_what_a_float_holds_is_charged_as_more_than_was_held(self):
        reply = self.answered({"prompt_tokens": 12, "completion_tokens": 10 ** 400})
        self.assertEqual((reply["cost_usd"], reply.get("more_than_held")), (sys.float_info.max, True))
        self.assertEqual(self.last("closed")["reason"], "more_than_held")

    def test_a_status_below_300_is_settled_like_a_200_and_one_of_300_or_above_costs_nothing(self):
        counts, total_alone = {"prompt_tokens": 12, "completion_tokens": 50}, {"total_tokens": 5000}
        for status, usage, cost, shown in ((201, total_alone, 0.1, (total_alone, False)), (201, counts, 0.05, (counts, None)),
                                           (299, total_alone, 0.1, (total_alone, False)), (300, counts, 0.0, (None, None)),
                                           (500, counts, 0.0, (None, None))):
            with self.subTest(status=status, usage=usage):
                reply = self.answered(usage, status)
                self.assertEqual((reply["cost_usd"], reply["usage"], reply.get("usage_counted")), (cost, *shown))

    def test_a_streams_usage_is_read_whatever_line_separators_its_text_holds(self):
        # An upstream may write U+2028, U+2029 and U+0085 into its JSON as they are (JavaScript's
        # JSON.stringify does), and the box can ask for them in the text. Only CR and LF end a line of a
        # stream: a line broken at one of them reads as an earlier usage, or as none where what follows
        # it begins like a data line. The usage of the last event, 50 output tokens, is what the reply cost.
        def event(text: str, usage) -> bytes:
            chunk = {"choices": [{"index": 0, "delta": {"content": text}}] if text else [], "usage": usage}
            return b"data: " + json.dumps(chunk, ensure_ascii=False).encode() + b"\n\n"

        last = {"prompt_tokens": 40, "completion_tokens": 50}
        for separator in (chr(0x2028), chr(0x2029), chr(0x85)):
            layouts = {"usage on every event": [event("a", {"prompt_tokens": 40, "completion_tokens": 1}),
                                                event(f"b{separator}c", last)],
                       "usage on the last event only": [event(f"b{separator}data: c", None), event("", last)]}
            for layout, events in layouts.items():
                with self.subTest(separator=separator, layout=layout):
                    self.stub.script[len(self.stub.seen):] = [{"pieces": [*events, b"data: [DONE]\n\n"]}]
                    self.assertEqual(self.ask(stream=True)[0], 200)
                    reply = self.last("reply")
                    self.assertEqual((reply["cost_usd"], reply["usage"]), (0.05, last))


class UsageOfAStream(Running):
    """What a stream cost is read in the same reading that goes on to the box: the usage that says the
    most, in whatever form the upstream wrote it and whether or not the box stayed, or read at all. A
    request holds $0.10, and 5,000 output tokens cost $5.00."""

    cap, most = 1000.0, {"prompt_tokens": 40, "completion_tokens": 5000}

    @staticmethod
    def says(usage) -> str:
        return "data: " + json.dumps({"choices": [], "usage": usage}) + "\n\n"

    def test_usage_above_the_hold_is_charged_in_full_and_closes_the_gateway_in_whatever_form_it_came(self):
        text, usage = event(content="words") + "\n\n", self.says(self.most)
        forms = {
            "in the last event before the end": [text, usage],
            "the word usage written with an escape": [text, usage.replace('"usage"', '"us\\u0061ge"')],
            "its JSON over two data lines": [text, usage.replace('"usage": ', '"usage":\ndata: ')],
            "with lines that end in CR LF": [(text + usage).replace("\n", "\r\n")],
            "after a byte order mark": ["﻿" + text, usage],
            "after a text with a control character written as it is": [event(content="red ESC[31m").replace("ESC", "\x1b") + "\n\n", usage],
            "after a text with a byte that is not UTF-8": [(event(content="cut X") + "\n\n").encode().replace(b"X", b"\xff"), usage],
            "after data that is JSON and no object": ['data: "the usage follows"\n\n', usage],
            "after data that is not JSON": ["data: the usage follows\n\n", usage],
            "before data that is not JSON": [usage, "data: {the usage came\n\n"],
            "before an empty usage": [usage, self.says({})],
            "before a usage of null": [usage, self.says(None)],
            "before a usage that is no object": [usage, self.says("none")],
            "before a usage that says less": [usage, self.says({"prompt_tokens": 40, "completion_tokens": 1})],
            "before events that carry none": [usage, text, text],
            # The event does not go on, since it is no JSON as the gateway reads it, but Python's own reader takes it.
            "in an event with a log probability of -Infinity": [text, usage.replace('"choices": []', '"logprob": -Infinity')],
            "in an event deeper than 64 levels": [text, usage.replace('"choices": []', '"more": ' + "[" * 65 + "]" * 65)],
        }
        for form, pieces in forms.items():
            with self.subTest(form=form):
                self.gateway.state.closed = ""  # open again for each form: the one before it closed the gateway
                whole = b"".join(piece if isinstance(piece, bytes) else piece.encode() for piece in [*pieces, DONE])
                self.stub.script[len(self.stub.seen):] = [{"pieces": [whole]}]
                self.assertEqual(self.ask(stream=True)[0], 200)
                reply = self.last("reply")
                self.assertEqual((reply["cost_usd"], reply.get("more_than_held"), reply["usage"]), (5.0, True, self.most))
                self.assertEqual(self.gateway.state.closed, "more_than_held")
                self.assertEqual(self.ask()[0], 403)

    def test_usage_in_a_reply_that_does_not_go_on_is_read_and_charged_as_of_a_reply_that_is_not_whole(self):
        # Events in an answer that is no stream to the gateway, JSON in UTF-16 and in UTF-32, JSON that Python's own
        # reader takes and the gateway does not, and a whole reply in a frame that it falls short of: the box gets
        # the gateway's error, what came is on record, and the reply costs what was held, or what its usage comes to
        # where that is more.
        events = event(content="words") + "\n\n" + self.says(self.most) + DONE
        body = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": "words"}}], "usage": self.most})
        forms = {
            "events under 203": ({"pieces": [events], "status": 203}, "upstream_not_json"),
            "events under text/plain": ({"pieces": [events], "content_type": "text/plain"}, "upstream_not_json"),
            "events where no stream was asked for": ({"stream": False, "body": events, "content_type": "text/event-stream"},
                                                     "upstream_not_json"),
            "JSON in UTF-16": ({"stream": False, "body": body.encode("utf-16")}, "upstream_not_json"),
            "JSON in UTF-32": ({"stream": False, "body": body.encode("utf-32")}, "upstream_not_json"),
            "JSON with a log probability of -Infinity": (
                {"stream": False, "body": body.replace('"choices": ', '"logprob": -Infinity, "choices": ')}, "upstream_not_json"),
            "JSON deeper than 64 levels": (
                {"stream": False, "body": body.replace('"choices": ', '"more": ' + "[" * 65 + "]" * 65 + ', "choices": ')},
                "upstream_not_json"),
            "JSON short of its Content-Length": ({"stream": False, "body": body, "length": len(body) + 100}, "upstream"),
            "JSON in a chunk short of its size": ({"stream": False, "body": body, "chunked": True, "length": len(body) + 100},
                                                  "upstream"),
        }
        for form, (how, code) in forms.items():
            with self.subTest(form=form):
                self.gateway.state.closed = ""  # open again for each form: the one before it closed the gateway
                response, got = self.answer(**how)
                self.assertEqual((response.status, json.loads(got)["error"]["code"]), (502, code))
                came = how.get("body") or "".join(how["pieces"])
                self.assertEqual(self.last("reply_bytes")["bytes"].encode("utf-8", "surrogateescape"),
                                 came if isinstance(came, bytes) else came.encode())
                reply = self.last("reply")
                self.assertEqual((reply["cost_usd"], reply.get("more_than_held"), reply["usage"]), (5.0, True, self.most))
                self.assertEqual(self.gateway.state.closed, "more_than_held")
        self.gateway.state.closed = ""
        less = {"prompt_tokens": 40, "completion_tokens": 50}
        self.answer(pieces=[event(content="words") + "\n\n" + self.says(less) + DONE], status=203)
        reply = self.last("reply")
        self.assertEqual((reply["cost_usd"], reply["usage"], reply.get("usage_counted")), (0.1, less, False))

    def test_a_box_that_hangs_up_on_a_stream_is_charged_what_the_reply_cost(self):
        # The box closes its connection when the first event has come. The gateway reads the reply to
        # its end all the same and settles it like any other: by its usage, 50 output tokens, and then,
        # for a reply whose usage says more than was held, in full, and it closes.
        text = event(content="words") + "\n\n"
        body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "hello"}], "stream": True}).encode()
        for count, (tokens, cost, over) in enumerate(((50, 0.05, None), (5000, 5.0, True)), 1):
            with self.subTest(tokens=tokens):
                usage = self.says({"prompt_tokens": 40, "completion_tokens": tokens})
                self.stub.script[len(self.stub.seen):] = [{"pieces": [text, 0.2, text, text, text, usage, DONE]}]
                with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=10) as connection:
                    connection.sendall(request(body))
                    got = b""
                    while text.encode() not in got:
                        got += connection.recv(65536)
                began = time.monotonic()
                while sum(line["event"] == "reply" for line in self.record()) < count and time.monotonic() - began < 5:
                    time.sleep(0.05)
                reply = self.last("reply")
                self.assertEqual((reply["cost_usd"], reply["held_usd"], reply.get("more_than_held"), reply.get("box_gone")),
                                 (cost, 0.1, over, True))
                self.assertTrue(reply["reply"].startswith(text) and DONE not in reply["reply"], "what went on, and no more")
                self.assertEqual(self.last("reply_bytes")["bytes"], text * 4 + usage + DONE, "the whole reply is on record")
        self.assertEqual(self.last("closed")["reason"], "more_than_held")
        self.assertEqual(self.ask()[0], 403)

    def not_reading(self) -> tuple[socket.socket, str]:
        """A box that has asked for a stream and reads nothing of it, its own buffer small, and the stream
        as the upstream sends it: 16 MiB of events, more than the kernel keeps for a reader that does not
        read, and then a usage of 5,000 output tokens. The upstream gives up on a reader that does not
        take a write within 2 seconds. The gateway writes the same events again byte for byte."""

        long = (event(content="words " * 174_762) + "\n\n") * 4
        self.stub.script[len(self.stub.seen):] = [{"pieces": [long] * 4 + [self.says(self.most) + DONE], "patience": 2}]
        box = socket.socket()
        self.addCleanup(box.close)
        box.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # before it connects
        box.settimeout(10)
        box.connect(("127.0.0.1", self.server.server_address[1]))
        box.sendall(request(json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "hello"}],
                                        "stream": True}).encode()))
        return box, long * 4 + self.says(self.most) + DONE

    def settled(self) -> dict:
        """The line of the one reply, once it is on record."""

        began = time.monotonic()
        while time.monotonic() - began < 10:
            replies = [line for line in self.record() if line["event"] == "reply"]
            if replies:
                return replies[0]
            time.sleep(0.1)
        self.fail("the reply is not on record after 10 seconds")

    def closed_within(self, seconds: float) -> str:
        began = time.monotonic()
        while not self.gateway.state.closed and time.monotonic() - began < seconds:
            time.sleep(0.02)
        return self.gateway.state.closed

    def test_a_box_that_stops_reading_a_stream_does_not_keep_the_upstream_waiting(self):
        # The gateway reads the reply at its own pace while the box reads nothing: the upstream is not
        # kept waiting, its usage comes, and the reply is charged in full. The box, which took no write
        # for as long as the gateway waits for one (here half a second), gets no more of the stream.
        with mock.patch.object(gateway, "BOX_WAIT", 0.5):
            _, whole = self.not_reading()
            self.assertEqual(self.closed_within(10), "more_than_held")
            reply = self.settled()
        self.assertEqual((reply["cost_usd"], reply["held_usd"], reply.get("more_than_held"), reply.get("box_gone")),
                         (5.0, 0.1, True, True))
        self.assertTrue(whole.startswith(reply["reply"]) and DONE not in reply["reply"], "what went on, and no more")
        self.assertTrue(self.last("reply_bytes")["bytes"] == whole, "the whole reply is on record")

    def test_a_box_that_reads_a_stream_slowly_gets_all_of_it(self):
        # The upstream sends an event of 8 MiB at once, and the box reads it at 3 MB a second, its own buffer
        # small. The gateway writes it to the box 4 KiB at a time, and the box takes each write within the
        # half second that the gateway waits here (5 seconds when it runs).
        whole = event(content="words " * 1_398_101) + "\n\n" + self.says(self.most) + DONE
        self.stub.script[len(self.stub.seen):] = [{"pieces": [whole]}]
        box = socket.socket()
        self.addCleanup(box.close)
        box.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # before it connects
        box.settimeout(10)
        with mock.patch.object(gateway, "BOX_WAIT", 0.5):
            box.connect(("127.0.0.1", self.server.server_address[1]))
            box.sendall(request(json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "hello"}],
                                            "stream": True}).encode()))
            got, began = bytearray(), time.monotonic()
            while piece := box.recv(65536):
                got += piece
                time.sleep(max(0.0, began + len(got) / 3_000_000 - time.monotonic()))
        self.assertTrue(bytes(got).partition(b"\r\n\r\n")[2].decode() == whole, "the box got the whole stream")
        reply = self.settled()
        self.assertEqual((reply["cost_usd"], reply.get("more_than_held"), reply.get("box_gone")), (5.0, True, None))
        self.assertTrue(reply["reply"] == whole, "and the record holds what went on to it")


def all_at_once(ask, count: int) -> list:
    """`count` requests sent at once; what each was answered."""

    answers = []
    threads = [threading.Thread(target=lambda: answers.append(ask())) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


class AtOnce(Running):
    # Two requests out at once at most; each reply takes 0.3 s and costs $0.05 of the $0.10 it holds.
    at_once, script = 2, [{"say": "slow", "tokens": 50, "wait": 0.3}] * 10

    def test_no_more_than_the_runs_number_are_out_at_once_and_the_rest_wait(self):
        answers = all_at_once(self.ask, 6)
        self.assertEqual([status for status, _ in answers], [200] * 6)
        self.assertEqual((len(self.stub.seen), self.stub.most_at_once), (6, 2))
        self.assertEqual(self.gateway.state.held, 0)


class AtOnceMoreThanHeld(Running):
    # Each request holds $0.10 and each reply reports 5,000 tokens: $5.00, $4.90 more than its hold.
    # With two out at once at most, the cap of $1 is passed by at most 2 x $4.90.
    at_once, cap, script = 2, 1.0, [{"say": "long", "tokens": 5000, "wait": 0.3}] * 10

    def test_the_cap_is_passed_by_no_more_than_the_replies_out_at_once_cost_beyond_their_holds(self):
        answers = all_at_once(self.ask, 6)
        self.assertLessEqual(len(self.stub.seen), 2)
        self.assertLessEqual(self.stub.most_at_once, 2)
        self.assertLessEqual(self.gateway.state.spent, self.cap + 2 * (5.0 - 0.1) + 1e-9)
        refused = [json.loads(text)["error"]["code"] for status, text in answers if status != 200]
        self.assertEqual(refused, ["more_than_held"] * (6 - len(self.stub.seen)))
        self.assertEqual(self.last("closed")["reason"], "more_than_held")


class AtOnceUsagePastAFloat(Running):
    # Two requests out at once, each answered after a second with usage past what a float holds.
    script = [{**whole_reply({"prompt_tokens": 12, "completion_tokens": 10 ** 400}), "wait": 1.0}] * 2

    def test_the_total_stays_a_number_the_record_holds_as_json(self):
        # Each reply is charged the most a float holds. The two together made the total infinite, and the
        # record wrote it as Infinity, which JSON does not have: a recording made from it was refused.
        answers = all_at_once(self.ask, 2)
        self.assertEqual(([status for status, _ in answers], len(self.stub.seen)), ([200, 200], 2))
        spent = [line["spent_usd"] for line in self.record() if line["event"] == "reply"]
        self.assertEqual(spent, [sys.float_info.max] * 2)
        self.assertNotIn("Infinity", self.record_path.read_text(encoding="utf-8"))


class Limits(Running):
    script = [{"say": "short", "tokens": 50}] * 20

    def test_the_output_limit_goes_upstream_in_both_fields_whatever_was_asked(self):
        for asked in ({"max_tokens": 100000}, {"max_completion_tokens": 100000.0}, {"max_completion_tokens": "100000"},
                      {"max_tokens": -1}, {"max_tokens": True}, {"max_tokens": 5, "max_completion_tokens": "100000"}, {}):
            with self.subTest(asked=asked):
                self.assertEqual(self.ask(**asked)[0], 200)
                sent = self.stub.seen[-1]["request"]
                self.assertEqual([(sent[name], type(sent[name])) for name in ("max_tokens", "max_completion_tokens")],
                                 [(100, int)] * 2)

    def test_one_completion_whatever_was_asked(self):
        for n in (5, "5", True, 2.0):
            with self.subTest(n=n):
                self.assertEqual(self.ask(n=n)[0], 200)
                self.assertEqual((self.stub.seen[-1]["request"]["n"], type(self.stub.seen[-1]["request"]["n"])), (1, int))

    def test_a_reasoning_budget_goes_no_higher_than_the_limit_and_is_held(self):
        for asked, sent, held in (({"max_tokens": 100000}, {"max_tokens": 100}, 0.2),
                                  ({"max_tokens": "100000", "effort": "high"}, {"max_tokens": 100, "effort": "high"}, 0.2),
                                  ({"max_tokens": 40, "budget": 9}, {"max_tokens": 40}, 0.14),
                                  ({"effort": "low"}, {"effort": "low"}, 0.1)):
            with self.subTest(asked=asked):
                self.assertEqual(self.ask(reasoning=asked)[0], 200)
                self.assertEqual(self.stub.seen[-1]["request"]["reasoning"], sent)
                self.assertEqual(self.last("reply")["held_usd"], held)

    def test_a_reply_that_costs_more_than_was_held_closes_the_gateway(self):
        # 5000 tokens at $1000 for a million where 100 were held: $5.00 against $0.10.
        self.stub.script[0] = {"say": "long", "tokens": 5000}
        self.assertEqual(self.ask()[0], 200, "it is paid for, so the box gets it")
        reply = self.last("reply")
        self.assertEqual((reply["cost_usd"], reply["held_usd"], reply["more_than_held"]), (5.0, 0.1, True))
        self.assertEqual([line["reason"] for line in self.record() if line["event"] == "closed"], ["more_than_held"])
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["error"]["code"]), (403, "more_than_held"))
        self.assertEqual(len(self.stub.seen), 1)


class TimeLimit(Running):
    # The reply reports 50 tokens, within the 100 the gateway holds for it.
    time_limit, script = 0.3, [{"say": "first", "tokens": 50}]

    def test_after_the_time_limit_it_stops_answering(self):
        self.assertEqual(self.ask()[0], 200)
        time.sleep(0.4)
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["error"]["code"]), (403, "time_limit"))
        self.assertEqual(len(self.stub.seen), 1)


class TimeLimitInFlight(Running):
    time_limit = 1.0

    def cut_at_the_limit(self, began, status):
        self.assertLess(time.monotonic() - began, 3, "the reply ends at the time limit, not when the upstream is done")
        reply = self.last("reply")
        self.assertEqual(reply["status"], status)
        self.assertIn("time limit", reply["cut"])
        self.assertEqual(reply["cost_usd"], reply["held_usd"])
        self.assertEqual(self.last("closed")["reason"], "time_limit")
        later, text = self.ask()
        self.assertEqual((later, json.loads(text)["error"]["code"]), (403, "time_limit"))
        self.assertEqual(len(self.stub.seen), 1)

    def test_a_stream_still_coming_at_the_time_limit_is_cut_off(self):
        # 100 pieces, 0.05 s apart: five seconds of stream against a limit of one.
        self.stub.script[0] = {"pieces": [event(content=f"piece {number}") + "\n\n" for number in range(100)] + [DONE]}
        began = time.monotonic()
        status, text = self.ask(stream=True)
        self.assertEqual(status, 200)
        self.assertTrue(0 < text.count("piece") < 100, "what came before the limit went on, and no more")
        self.assertNotIn("[DONE]", text)
        self.cut_at_the_limit(began, 200)

    def test_a_plain_reply_still_coming_at_the_time_limit_is_abandoned(self):
        self.stub.script[0] = {"say": "late", "wait": 5}
        began = time.monotonic()
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["error"]["code"]), (403, "time_limit"))
        self.cut_at_the_limit(began, 403)


class Stopping(unittest.TestCase):
    """The gateway as a program of its own, stopped with SIGTERM while requests are in progress."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        here = Path(self.folder.name)
        self.record_path = here / "gateway.jsonl"
        # The first request that reaches the stub is answered with a stream of 200 pieces, 0.05 s apart;
        # the second only after 10 s.
        pieces = [f'data: {{"choices": [{{"delta": {{"content": "piece {number}"}}}}]}}\n\n' for number in range(200)]
        self.stub = stub_upstream.Stub([{"pieces": pieces + ["data: [DONE]\n\n"]}, {"say": "late", "wait": 10}])
        self.upstream = stub_upstream.serve(self.stub, "127.0.0.1", 0)
        threading.Thread(target=self.upstream.serve_forever, args=(0.02,), daemon=True).start()
        self.process, self.connections = None, []

    def start(self, upstream: str) -> None:
        here = Path(self.folder.name)
        self.process = subprocess.Popen(
            [sys.executable, str(Path(gateway.__file__)), "--listen", "127.0.0.1:0", "--upstream", upstream,
             "--model", f"{MODEL}=1,1000", "--cap-usd", "10", "--time-limit", "60", "--max-output-tokens", "100",
             "--record", str(self.record_path), "--token-file", str(here / "token")],
            env={**os.environ, gateway.KEY_VARIABLE: HELD_UPSTREAM}, stdout=subprocess.PIPE, text=True)
        self.port = int(re.search(r"listening on [^ ]+:(\d+) ", self.process.stdout.readline()).group(1))
        self.token = (here / "token").read_text(encoding="utf-8").strip()

    def tearDown(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait()
            self.process.stdout.close()
        for connection in self.connections:
            connection.close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.folder.cleanup()

    def stopped_within(self, seconds: float) -> list[dict]:
        """Send SIGTERM; the gateway ends well within `seconds`. Its record."""

        began = time.monotonic()
        self.process.send_signal(signal.SIGTERM)
        self.assertEqual(self.process.wait(timeout=30), 0)
        self.assertLess(time.monotonic() - began, seconds)
        return [json.loads(line) for line in self.record_path.read_text(encoding="utf-8").splitlines()]

    def still_connecting(self, listener: socket.socket) -> None:
        """A request to an upstream that is stuck being reached, stopped there: it gets its lines,
        costs nothing, and the gateway ends well before its waits for a handler run out."""

        self.start(f"https://127.0.0.1:{listener.getsockname()[1]}/v1")
        asking = self.sent(request(chat("to an upstream that does not answer"), token=self.token))
        time.sleep(0.5)
        record = self.stopped_within(4)
        reply = next(line for line in record if line["event"] == "reply")
        self.assertEqual((reply["cut"], reply["cost_usd"]), ("the gateway was stopped before the request went upstream", 0))
        self.assertEqual(statuses(asking.recv(65536)), [503])
        last = record[-1]
        self.assertEqual((last["event"], last["held_usd"], last["unfinished"]), ("stopped", 0, 0))

    def test_a_request_in_the_upstreams_tls_handshake_gets_its_lines(self):
        # An upstream that takes the connection and never answers the handshake.
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(10)
            threading.Thread(target=lambda: self.connections.append(listener.accept()[0]), daemon=True).start()
            self.still_connecting(listener)

    def test_a_request_whose_connection_to_the_upstream_is_not_yet_set_up_gets_its_lines(self):
        # An upstream whose queue of connections is full: the kernel drops a new connection's first packet.
        with socket.create_server(("127.0.0.1", 0), backlog=0) as listener:
            self.connections.append(socket.create_connection(listener.getsockname()))
            self.still_connecting(listener)

    def sent(self, data: bytes) -> socket.socket:
        connection = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.connections.append(connection)
        connection.sendall(data)
        return connection

    def test_every_request_in_progress_gets_its_lines_and_its_cost(self):
        self.start(f"http://127.0.0.1:{self.upstream.server_address[1]}/v1")
        whole = chat("its body stops short")
        data = request(whole, token=self.token)
        half = data[:len(data) - len(whole) // 2]  # the whole head, and half of the body
        held_open = self.sent(half)
        streaming = self.sent(request(b'{"model": "%s", "messages": [{"role": "user", "content": "go"}], '
                                      b'"stream": true}' % MODEL.encode(), token=self.token))
        got = b""
        while b"piece 1" not in got:
            got += streaming.recv(65536)
        waiting = self.sent(request(chat("a plain reply"), token=self.token))
        idle = self.sent(b"")
        began = time.monotonic()
        while len(self.stub.seen) < 2 and time.monotonic() - began < 5:
            time.sleep(0.05)
        # Before the slow replies would have ended.
        record = self.stopped_within(9 - (time.monotonic() - began))
        sent = {line["number"]: line["bytes"].encode("utf-8", "surrogateescape")
                for line in record if line["event"] == "request_bytes"}
        ended = {line["number"]: line for line in record if line["event"] in ("refused", "reply")}
        self.assertEqual(sorted(sent), sorted(ended), "every request whose bytes came has a line of what came of it")
        short = next(number for number, data in sent.items() if data == half)
        self.assertEqual((ended[short]["event"], ended[short]["status"], ended[short]["code"]), ("refused", 503, "stopped"))
        replies = [line for line in record if line["event"] == "reply"]
        self.assertEqual(len(replies), 2)
        for reply in replies:
            self.assertIn("stopped", reply["cut"])
            self.assertEqual(reply["cost_usd"], reply["held_usd"], "a reply cut off costs what was held for it")
        stream = next(line for line in record if line["event"] == "reply_bytes" and "piece 1" in line["bytes"])
        self.assertNotIn("[DONE]", stream["bytes"])
        self.assertEqual(next(line for line in record if line["event"] == "closed")["reason"], "stopped")
        last = record[-1]
        self.assertEqual((last["event"], last["held_usd"], last["unfinished"]), ("stopped", 0, 0))
        self.assertAlmostEqual(last["spent_usd"], sum(reply["cost_usd"] for reply in replies), places=6)
        # What the box was answered, where it was still there to read it.
        self.assertIn(b"HTTP/1.1 503 ", held_open.recv(65536))
        self.assertIn(b"HTTP/1.1 503 ", waiting.recv(65536))
        self.assertEqual(idle.recv(65536), b"", "a connection with nothing on it is closed, and nothing is written")


class StoppingWithConnectionsNotYetTaken(Running):
    def test_a_request_on_a_connection_the_server_had_not_yet_taken_is_on_record(self):
        # The connection's handler begins half a second after its thread starts, as a busy machine may
        # make it: the stop waits for it all the same, and its lines come before the last one.
        handler, begin = self.server.RequestHandlerClass, self.server.RequestHandlerClass.setup

        def late(this):
            time.sleep(0.5)
            begin(this)

        self.server.shutdown()  # the server takes no more connections; the kernel still does
        sent = request(chat("it came as the gateway stopped"), "Connection: close")
        with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=10) as connection, \
                mock.patch.object(handler, "setup", late):
            connection.sendall(sent)
            gateway.stop(self.server, self.gateway)
            answer = connection.recv(65536)
        self.assertEqual(statuses(answer), [403])
        record = self.record()
        self.assertEqual(next(line for line in record if line["event"] == "request_bytes")["bytes"].encode(), sent)
        self.assertEqual([(line["event"], line.get("code")) for line in record if line["event"] in ("refused", "stopped")],
                         [("refused", "stopped"), ("stopped", None)])
        self.assertEqual(record[-1]["unfinished"], 0)
        self.assertEqual(self.stub.seen, [])


class Start(unittest.TestCase):
    def test_it_does_not_start_without_a_cap_and_a_time_limit(self):
        base = ["gateway.py", "--listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1", "--model", "m=1,1",
                "--record", "r", "--token-file", "t"]
        for missing in (["--cap-usd", "1"], ["--time-limit", "60"]):
            with self.subTest(given=missing), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                sys.argv = base + missing
                gateway.main()

    def refused_at_start(self, *given):
        argv = ["gateway.py", "--listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1", "--model", "m=1,1",
                "--record", "r", "--token-file", "t", "--cap-usd", "1", "--time-limit", "60", *given]
        printed = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(printed), self.assertRaises(SystemExit) as ended:
            gateway.main()
        self.assertEqual(ended.exception.code, 2)
        return printed.getvalue()

    def test_a_cap_or_a_time_limit_that_would_never_be_reached_is_refused(self):
        for given in (["--cap-usd", "nan"], ["--cap-usd", "inf"], ["--cap-usd", "0"], ["--time-limit", "nan"],
                      ["--time-limit", "inf"], ["--time-limit", "-5"], ["--model", "n=nan,1"], ["--max-output-tokens", "0"]):
            with self.subTest(given=given):
                self.refused_at_start(*given)

    def test_a_price_of_nothing_is_refused(self):
        for model in ("m=0,1", "m=1,0", "m=0,0", "m=-1,1"):
            with self.subTest(model=model):
                self.assertIn("above nothing", self.refused_at_start("--model", model))

    def test_the_operators_fields_cannot_undo_a_limit(self):
        for fields in ({"max_tokens": 10000, "n": 4}, {"max_completion_tokens": 10000}, {"model": "another"},
                       {"stream": True}, {"plugins": [{"id": "web"}]}, ["not", "an", "object"],
                       {"max_output_tokens": 10000}, {"thinking": {"type": "enabled", "budget_tokens": 10000}},
                       {"reasoning": {"max_tokens": 10000}}, {"verbosity": "high"},
                       {"generationConfig": {"maxOutputTokens": 10000}}, {"provider": {"max_price": {"completion": 99}}},
                       {"options": [{"num_predict": 10000}]}):
            with self.subTest(fields=fields):
                self.assertIn("--add", self.refused_at_start("--add", json.dumps(fields)))

    def test_the_operators_fields_that_say_where_a_request_may_go_are_taken(self):
        fields = {"provider": {"only": ["one-host"], "allow_fallbacks": False}}
        self.assertEqual(gateway.operator_fields(json.dumps(fields)), fields)

    def test_a_key_that_is_short_or_holds_white_space_a_quote_or_a_backslash_is_refused(self):
        # The key is looked for in replies as it was given, and its first half counts as the key: with a
        # line end after it, it would be found in no reply, and half of a short key could stand in any.
        # In the JSON that the gateway writes, a quote or a backslash would stand escaped, and the key
        # would not be found there as it was given.
        for key in ("", "fifteen-letters", HELD_UPSTREAM + "\n", " " + HELD_UPSTREAM, HELD_UPSTREAM + " ",
                    "held by the gateway only", HELD_UPSTREAM + "\r\n", "held-by-the-gateway-önly",
                    'held-by-the-"gateway"-only', "held-by-the-gateway\\only"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as folder, \
                    mock.patch.object(sys, "argv", ["gateway.py", "--listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1",
                                                    "--model", "m=1,1", "--record", f"{folder}/record", "--token-file",
                                                    f"{folder}/token", "--cap-usd", "1", "--time-limit", "60"]), \
                    mock.patch.dict(os.environ, {gateway.KEY_VARIABLE: key}), \
                    mock.patch.object(gateway, "serve", side_effect=AssertionError("the gateway started")), \
                    contextlib.redirect_stderr(io.StringIO()) as printed:
                self.assertEqual(gateway.main(), 2)
                self.assertIn(gateway.KEY_VARIABLE, printed.getvalue())
                self.assertNotIn(key.strip() or "no key", printed.getvalue(), "what it prints does not hold the key")
                self.assertEqual(os.listdir(folder), [], "and it wrote no token")


if __name__ == "__main__":
    unittest.main()
