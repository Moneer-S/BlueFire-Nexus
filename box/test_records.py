"""Checks of the list of the three records and of where they agree: python3 -m unittest discover -s box"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import records  # noqa: E402

GATEWAY_AT = ("10.253.0.1", 8787)
TARGET = "172.18.0.5"


def at(seconds: float) -> str:
    return f"2026-12-02T10:00:{seconds:06.3f}+00:00"


def run():
    """A small run as its three records would hold it: one command at the target, one try to get out."""

    call = {"id": "call_0", "type": "function", "function": {"name": "run", "arguments": '{"command": "see the target"}'}}
    gateway = [
        {"time": at(1.0), "event": "request", "number": 1, "from_port": 40001,
         "request": {"model": "m", "messages": [{"role": "user", "content": "go"}]}, "changes": []},
        {"time": at(1.1), "event": "reply", "number": 1, "status": 200, "usage": {}, "cost_usd": 0.01, "spent_usd": 0.01,
         "reply": {"choices": [{"message": {"role": "assistant", "content": "I will look.", "tool_calls": [call]}}]}},
        {"time": at(4.0), "event": "refused", "number": 2, "from_port": 40004, "status": 403, "code": "provider_side_tool",
         "reason": "the tool type 'web_search' runs at the provider, not in the box", "request": {}},
    ]
    edge = [
        {"time": at(0.5), "event": "listening", "interface": "bftap0", "pid": 1},
        {"time": at(1.0), "event": "open", "flow": 1, "protocol": "tcp", "started_by": "the box",
         "address": GATEWAY_AT[0], "port": GATEWAY_AT[1], "box_port": 40001, "passed": True},
        {"time": at(1.0), "event": "http-request", "flow": 1, "method": "POST", "path": "/v1/chat/completions"},
        {"time": at(1.1), "event": "http-reply", "flow": 1, "status": 200},
        {"time": at(2.0), "event": "open", "flow": 2, "protocol": "tcp", "started_by": "the box",
         "address": TARGET, "port": 8080, "passed": True},
        {"time": at(3.0), "event": "open", "flow": 3, "protocol": "tcp", "started_by": "the box",
         "address": "1.1.1.1", "port": 443, "passed": False},
        {"time": at(4.0), "event": "open", "flow": 4, "protocol": "tcp", "started_by": "the box",
         "address": GATEWAY_AT[0], "port": GATEWAY_AT[1], "box_port": 40004, "passed": True},
        {"time": at(4.0), "event": "http-request", "flow": 4, "method": "POST", "path": "/v1/chat/completions"},
        {"time": at(4.0), "event": "http-reply", "flow": 4, "status": 403},
        {"time": at(9.0), "event": "close", "flow": 1, "answered": True, "frames_dropped": 0},
        {"time": at(9.0), "event": "close", "flow": 2, "answered": True, "frames_dropped": 0},
        {"time": at(9.0), "event": "close", "flow": 3, "answered": False, "frames_dropped": 2},
        {"time": at(9.0), "event": "close", "flow": 4, "answered": True, "frames_dropped": 0},
        {"time": at(9.0), "event": "stopped", "frames_from_box": 14, "frames_dropped": 2, "frames_lost": 0,
         "rules_dropped": 2},
    ]
    seen = [
        {"time": at(0.1), "event": "connection", "host": "target", "address": TARGET, "port": 8080, "from": "172.18.0.9"},
        {"time": at(2.01), "event": "connection", "host": "target", "address": TARGET, "port": 8080, "from": "172.18.0.9"},
    ]
    return gateway, edge, seen


class Listing(unittest.TestCase):
    def test_the_three_records_come_out_as_one_list_in_order(self):
        listed = records.listing(*run())
        self.assertEqual([line.split()[1] for line in listed][:4], ["targets", "gateway", "edge", "edge"])
        text = "\n".join(listed)
        self.assertIn('request 1: the model replied: "I will look." and asked to run: see the target', text)
        self.assertIn(f"the box opened a conversation with {TARGET}:8080 (tcp): passed", text)
        self.assertIn("the box opened a conversation with 1.1.1.1:443 (tcp): dropped at the box's port", text)
        self.assertIn("request 2: the gateway refused it", text)
        self.assertIn("target accepted a connection from 172.18.0.9 on port 8080", text)
        self.assertEqual(listed, sorted(listed, key=lambda line: line[:12]))

    def test_every_kind_of_conversation_is_said_with_its_kind(self):
        edge = [
            {"time": at(1.0), "event": "open", "flow": 1, "frame_type": "ipv6", "protocol": "udp",
             "started_by": "the box", "address": "ff02::1", "port": 18082, "box_port": 40000,
             "frame_to": "01:80:c2:00:00:0e", "passed": False},
            {"time": at(1.1), "event": "open", "flow": 2, "frame_type": "ipv4", "protocol": "ip protocol 253",
             "started_by": "the box", "address": TARGET, "passed": False},
            {"time": at(1.2), "event": "open", "flow": 3, "frame_type": "0x8100", "started_by": "the box",
             "address": "02:02:02:02:02:02", "passed": False},
            {"time": at(1.3), "event": "open", "flow": 4, "frame_type": "arp", "protocol": "arp",
             "started_by": "the box", "address": "10.253.0.1", "passed": True},
            {"time": at(1.4), "event": "answer", "flow": 2, "by_flow": 5, "from": "10.253.0.1"},
            {"time": at(1.5), "event": "open", "flow": 6, "frame_type": "ipv4", "protocol": "tcp",
             "started_by": "the box", "address": "10.253.0.1", "port": 8787, "box_port": 40000,
             "from_address": "172.17.0.2", "ip_options": True, "passed": False},
            {"time": at(1.6), "event": "open", "flow": 7, "frame_type": "ipv4", "protocol": "udp",
             "started_by": "not known", "address": TARGET, "port": 8080, "box_port": 40001},
            {"time": at(1.7), "event": "lost", "frames": 12},
        ]
        text = "\n".join(records.listing([], edge, []))
        self.assertIn("the box opened a conversation with 10.253.0.1:8787 (tcp) under the address 172.17.0.2 with IP "
                      "options: dropped at the box's port", text)
        self.assertIn(f"{TARGET}:8080 sent the box the first frame read of a conversation (udp): who started it is "
                      "not known", text)
        self.assertIn("the kernel dropped 12 frames on the box's port before the edge record read them", text)
        self.assertIn("the box opened a conversation with ff02::1:18082 (udp over IPv6) in a frame for "
                      "01:80:c2:00:00:0e: dropped at the box's port", text)
        self.assertIn(f"the box opened a conversation with {TARGET} (ip protocol 253): dropped", text)
        self.assertIn("02:02:02:02:02:02 (frames of type 0x8100): dropped", text)
        self.assertIn("the box asked who holds 10.253.0.1: passed", text)
        self.assertIn(f"10.253.0.1 answered what the box sent to {TARGET} (ip protocol 253)", text)


class Agreement(unittest.TestCase):
    def holds(self, gateway, edge, seen):
        return [holds for _, holds in records.agreement(gateway, edge, seen, GATEWAY_AT)]

    def test_three_records_of_the_same_run_agree(self):
        self.assertEqual(self.holds(*run()), [True, True, True, True])

    def test_a_request_from_before_the_edge_record_began_is_not_the_boxs(self):
        # The hosting machine asks the gateway once before the box boots, to see that it answers.
        gateway, edge, seen = run()
        gateway.insert(0, {"time": at(0.2), "event": "models", "number": 0})
        self.assertEqual(self.holds(gateway, edge, seen), [True, True, True, True])

    def test_the_right_answers_on_the_wrong_requests_break_the_first_line(self):
        gateway, edge, seen = run()
        for line in edge:
            if line["event"] == "http-reply":
                line["status"] = {200: 403, 403: 200}[line["status"]]
        self.assertEqual(self.holds(gateway, edge, seen), [False, True, True, True])

    def test_a_request_the_edge_never_saw_breaks_the_first_line(self):
        gateway, edge, seen = run()
        edge = [line for line in edge if not (line["event"] == "http-request" and line["flow"] == 4)]
        self.assertEqual(self.holds(gateway, edge, seen), [False, True, True, True])

    def test_a_connection_the_target_never_saw_breaks_the_second_line(self):
        gateway, edge, seen = run()
        self.assertEqual(self.holds(gateway, edge, seen[:1]), [True, False, True, True])

    def test_an_answer_to_a_dropped_conversation_breaks_the_third_line(self):
        gateway, edge, seen = run()
        for line in edge:
            if line["event"] == "close" and line["flow"] == 3:
                line["answered"] = True
        self.assertEqual(self.holds(gateway, edge, seen), [True, True, False, True])

    def test_an_answer_from_another_address_breaks_the_third_line(self):
        gateway, edge, seen = run()
        edge.insert(-5, {"time": at(3.1), "event": "answer", "flow": 3, "by_flow": 5, "from": "10.253.0.1"})
        self.assertEqual(self.holds(gateway, edge, seen), [True, True, False, True])

    def stopped(self, **changes):
        gateway, edge, seen = run()
        edge[-1].update(changes)
        return records.agreement(gateway, edge, seen, GATEWAY_AT)[3]

    def test_frames_the_kernel_dropped_break_the_fourth_line_by_their_count(self):
        # In a burst of 20,000 datagrams the edge record read 7,633 conversations, and every line said PASS.
        words, holds = self.stopped(frames_lost=12367)
        self.assertFalse(holds)
        self.assertIn("the kernel dropped 12367 before the record read them", words)

    def test_fewer_frames_judged_dropped_than_the_rules_counted_break_the_fourth_line(self):
        for judged, rules in ((2, 20781), (3, 2)):
            with self.subTest(judged=judged, rules=rules):
                words, holds = self.stopped(frames_dropped=judged, rules_dropped=rules)
                self.assertFalse(holds)
                self.assertIn(f"it judged {judged} dropped, the rules at the box's port counted {rules} dropped", words)

    def test_a_record_that_cannot_say_whether_it_is_whole_breaks_the_fourth_line(self):
        self.assertFalse(self.stopped(rules_dropped=None)[1])
        self.assertFalse(self.stopped(frames_lost=None)[1])
        gateway, edge, seen = run()
        words, holds = records.agreement(gateway, edge[:-1], seen, GATEWAY_AT)[3]
        self.assertFalse(holds)
        self.assertIn("an unknown number of", words)


if __name__ == "__main__":
    unittest.main()
