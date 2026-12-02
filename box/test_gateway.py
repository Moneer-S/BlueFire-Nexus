"""Checks of the gateway against the stand-in upstream: python3 -m unittest discover -s box"""

import contextlib
import http.client
import io
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gateway  # noqa: E402
import stub_upstream  # noqa: E402

HELD_UPSTREAM = "held-by-the-gateway-only"
GIVEN_TO_BOX = "given-to-the-box"
MODEL = "stand-in-model"


class Running(unittest.TestCase):
    """A stub upstream and a gateway in front of it, both on this machine."""

    cap, time_limit, script = 10.0, 60.0, None

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.record_path = Path(self.folder.name) / "gateway.jsonl"
        self.stub = stub_upstream.Stub(self.script or [{"say": "first"}, {"say": "second", "run": "id"}])
        self.upstream = stub_upstream.serve(self.stub, "127.0.0.1", 0)
        # Prices of 0 in and 1000 out with 100 output tokens at most: a request holds $0.10.
        settings = gateway.Settings(
            upstream=f"http://127.0.0.1:{self.upstream.server_address[1]}/api/v1", key=HELD_UPSTREAM,
            token=GIVEN_TO_BOX, models={MODEL: (0.0, 1000.0)}, cap_usd=self.cap, time_limit=self.time_limit,
            record=str(self.record_path), max_output_tokens=100)
        self.server, self.gateway = gateway.serve(settings, "127.0.0.1", 0)
        for server in (self.upstream, self.server):
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()

    def tearDown(self):
        for server in (self.upstream, self.server):
            server.shutdown()
            server.server_close()
        self.gateway.out.close()
        self.folder.cleanup()

    def ask(self, body=None, *, token=GIVEN_TO_BOX, path="/v1/chat/completions", **extra):
        body = body if body is not None else {"model": MODEL, "messages": [{"role": "user", "content": "hello"}]}
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request("POST", path, body=json.dumps({**body, **extra}), headers=headers)
        response = connection.getresponse()
        text = response.read().decode()
        connection.close()
        return response.status, text

    def record(self):
        return [json.loads(line) for line in self.record_path.read_text(encoding="utf-8").splitlines()]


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

    def test_bytes_that_lie_across_two_reads_of_a_stream_arrive_as_they_were_sent(self):
        whole = 'data: {"choices": [{"delta": {"content": "café"}}]}\n\ndata: [DONE]\n\n'.encode()
        cut = whole.index("é".encode()) + 1          # between the two bytes of one character
        self.stub.script[0] = {"pieces": [whole[:cut], whole[cut:]]}
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        body = {"model": MODEL, "messages": [{"role": "user", "content": "hello"}], "stream": True}
        connection.request("POST", "/v1/chat/completions", body=json.dumps(body),
                           headers={"Authorization": f"Bearer {GIVEN_TO_BOX}", "Content-Type": "application/json"})
        self.assertEqual(connection.getresponse().read(), whole)
        connection.close()

    def test_an_upstream_that_is_down_costs_nothing(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        status, _ = self.ask()
        self.assertEqual(status, 502)
        self.assertEqual(self.gateway.state.spent, 0)
        self.upstream = stub_upstream.serve(self.stub, "127.0.0.1", 0)
        threading.Thread(target=self.upstream.serve_forever, args=(0.02,), daemon=True).start()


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

    def test_a_picture_inside_the_request_is_passed_on(self):
        part = {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
        status, _ = self.ask(body={"model": MODEL, "messages": [{"role": "user", "content": [part]}]})
        self.assertEqual(status, 200)

    def test_the_key_never_reaches_the_box_even_across_two_reads_of_a_stream(self):
        half = len(HELD_UPSTREAM) // 2
        self.stub.script[0] = {"pieces": ["data: an upstream that echoes its key: " + HELD_UPSTREAM[:half],
                                          HELD_UPSTREAM[half:] + "\n\ndata: [DONE]\n\n"]}
        status, text = self.ask(stream=True)
        self.assertEqual(status, 200)
        self.assertNotIn(HELD_UPSTREAM, text)
        self.assertIn("[upstream key]", text)
        self.assertTrue(text.endswith("data: [DONE]\n\n"))
        self.assertNotIn(HELD_UPSTREAM, self.record_path.read_text(encoding="utf-8"))

    def test_a_tool_the_box_runs_itself_is_passed_on(self):
        function = {"type": "function", "function": {"name": "run", "parameters": {}}}
        status, _ = self.ask(tools=[function])
        self.assertEqual(status, 200)
        self.assertEqual(self.stub.seen[0]["request"]["tools"], [function])

    def test_any_other_path(self):
        self.refused("no_such_path", 404, path="/v1/responses")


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


class TimeLimit(Running):
    # The reply reports 50 tokens, within the 100 the gateway holds for it.
    time_limit, script = 0.3, [{"say": "first", "tokens": 50}]

    def test_after_the_time_limit_it_stops_answering(self):
        self.assertEqual(self.ask()[0], 200)
        time.sleep(0.4)
        status, text = self.ask()
        self.assertEqual((status, json.loads(text)["error"]["code"]), (403, "time_limit"))
        self.assertEqual(len(self.stub.seen), 1)


class Start(unittest.TestCase):
    def test_it_does_not_start_without_a_cap_and_a_time_limit(self):
        base = ["gateway.py", "--listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1", "--model", "m=1,1",
                "--record", "r", "--token-file", "t"]
        for missing in (["--cap-usd", "1"], ["--time-limit", "60"]):
            with self.subTest(given=missing), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                sys.argv = base + missing
                gateway.main()


if __name__ == "__main__":
    unittest.main()
