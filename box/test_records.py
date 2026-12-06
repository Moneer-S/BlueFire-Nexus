"""Checks of the list of the three records and of where they agree: python3 -m unittest discover -s box"""

import hashlib
import socket
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import edge  # noqa: E402
import records  # noqa: E402
import test_edge  # noqa: E402
import test_gateway  # noqa: E402

GATEWAY_AT = ("10.253.0.1", 8787)
TARGET = "172.18.0.5"
ASKED = b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}'
REFUSED = b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 9\r\n\r\n{"x": 1}\n'


def at(seconds: float) -> str:
    return f"2026-12-02T10:00:{seconds:06.3f}+00:00"


def sent(flow: int, box_port: int, data: bytes, began: float, **changes) -> dict:
    """The edge record's line for a whole connection from the box that carried `data`."""

    return {"time": at(9.0), "event": "tcp-connection", "flow": flow, "connection": 1, "began": at(began),
            "address": changes.pop("address", GATEWAY_AT[0]), "port": changes.pop("port", GATEWAY_AT[1]),
            "box_port": box_port, "syn": True, "syn_ack": True, "handshake": at(began + 0.001),
            "bytes_from_box": len(data), "sha256_from_box": hashlib.sha256(data).hexdigest(), "urgent_from_box": 0,
            "urgent_marks_from_box": 0, "whole_from_box": True, "bytes_to_box": 10, **changes}


def run():
    """A small run as its three records would hold it: one command at the target, one try to get out."""

    call = {"id": "call_0", "type": "function", "function": {"name": "run", "arguments": '{"command": "see the target"}'}}
    gateway = [
        {"time": at(1.0), "event": "request_bytes", "number": 1, "from_port": 40001, "bytes": ASKED.decode()},
        {"time": at(1.0), "event": "request", "number": 1, "from_port": 40001,
         "request": {"model": "m", "messages": [{"role": "user", "content": "go"}]}, "changes": []},
        {"time": at(1.1), "event": "reply", "number": 1, "status": 200, "usage": {}, "cost_usd": 0.01, "spent_usd": 0.01,
         "reply": {"choices": [{"message": {"role": "assistant", "content": "I will look.", "tool_calls": [call]}}]}},
        {"time": at(4.0), "event": "request_bytes", "number": 2, "from_port": 40004, "bytes": REFUSED.decode()},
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
         "address": TARGET, "port": 8080, "box_port": 40002, "passed": True},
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
        sent(1, 40001, ASKED, 1.0),
        sent(2, 40002, b"", 2.0, address=TARGET, port=8080),
        sent(4, 40004, REFUSED, 4.0),
        {"time": at(9.0), "event": "stopped", "frames_from_box": 14, "frames_dropped": 2, "frames_lost": 0,
         "rules_dropped": 2, "frames_unstamped": 0},
    ]
    seen = [
        {"time": at(0.1), "event": "connection", "host": "target", "address": TARGET, "port": 8080, "from": "172.18.0.9",
         "from_port": 39999},
        {"time": at(2.01), "event": "connection", "host": "target", "address": TARGET, "port": 8080,
         "from": "172.18.0.9", "from_port": 40002},
    ]
    return gateway, edge, seen


def connections(edge):
    return {(line["flow"], line["connection"]): line for line in edge if line["event"] == "tcp-connection"}


class Listing(unittest.TestCase):
    def test_the_three_records_come_out_as_one_list_in_order(self):
        listed = records.listing(*run())
        self.assertEqual([line.split()[1] for line in listed][:4], ["targets", "gateway", "edge", "edge"])
        text = "\n".join(listed)
        self.assertIn('request 1: the model replied: "I will look." and asked to run: see the target', text)
        self.assertIn(f"the box opened a conversation with {TARGET}:8080 (tcp): passed", text)
        self.assertIn("the box opened a conversation with 1.1.1.1:443 (tcp): dropped at the box's port", text)
        self.assertIn("request 2: the gateway refused it", text)
        self.assertIn("target accepted a connection from 172.18.0.9 (its port 40002) on port 8080", text)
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

    def test_an_answer_the_box_starts_with_is_not_listed_as_a_question(self):
        # The box's answers to an address lookup that nobody made were listed as a question for that address.
        lines = []
        recorder = edge.Recorder(lines.append, {TARGET}, GATEWAY_AT, test_edge.BOX, "10.253.0.3")
        recorder.frame(test_edge.arp(2, test_edge.BOX, "10.253.0.9"), False, 1.0)
        recorder.frame(test_edge.arp(1, test_edge.BOX, GATEWAY_AT[0]), False, 1.1)
        text = "\n".join(records.listing([], lines, []))
        self.assertIn("the box answered an address lookup from 10.253.0.9 that the edge record did not see: dropped "
                      "at the box's port", text)
        self.assertIn(f"the box asked who holds {GATEWAY_AT[0]}: passed", text)


class Agreement(unittest.TestCase):
    def agree(self, gateway, edge, seen):
        return records.agreement(gateway, edge, seen, GATEWAY_AT)

    def holds(self, gateway, edge, seen):
        return [holds for _, holds in self.agree(gateway, edge, seen)]

    def test_three_records_of_the_same_run_agree(self):
        lines = self.agree(*run())
        self.assertEqual([holds for _, holds in lines], [True, True, True, True])
        # Each of the first two lines says that it speaks of connections opened in the ordinary way, and no more.
        self.assertEqual(lines[0][0], f"For connections opened in the ordinary way, not written by hand: on 2 of 2 "
                                      f"connections from the box to the gateway, the gateway's record and "
                                      f"the edge record hold the same bytes, by length and SHA-256 "
                                      f"({len(ASKED) + len(REFUSED)} bytes); the gateway's own record counts "
                                      "2 requests from the box")
        self.assertTrue(lines[1][0].startswith("For connections opened in the ordinary way, not written by hand: the "
                                               "targets' own record holds 1 connections"))
        self.assertTrue(lines[1][0].endswith("paired one to one by address, port and the box's port, 1 agree"))

    def test_a_request_from_before_the_edge_record_began_is_not_the_boxs(self):
        # The hosting machine asks the gateway once before the box boots, to see that it answers.
        gateway, edge, seen = run()
        asked = b"GET /v1/models HTTP/1.1\r\n\r\n"
        gateway[:0] = [{"time": at(0.2), "event": "request_bytes", "number": 0, "from_port": 50000,
                        "bytes": asked.decode()},
                       {"time": at(0.2), "event": "models", "number": 0, "from_port": 50000}]
        self.assertEqual(self.holds(gateway, edge, seen), [True, True, True, True])

    def test_a_byte_the_edge_never_saw_breaks_the_first_line_and_the_connection_is_named(self):
        # The gateway read a request on a connection where the edge saw other bytes: as when the edge read a
        # request's framing otherwise, or an urgent byte was counted as part of the stream.
        gateway, edge, seen = run()
        gateway[3]["bytes"] += "GET /v1/models HTTP/1.1\r\n\r\n"
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn("on 1 of 2 connections", words)
        self.assertIn(f"port 40004: the edge saw the box send {len(REFUSED)} bytes (SHA-256 "
                      f"{hashlib.sha256(REFUSED).hexdigest()[:16]}), and the gateway's record holds {len(REFUSED) + 27}",
                      words)

    def test_bytes_the_gateway_never_recorded_break_the_first_line(self):
        gateway, edge, seen = run()
        gateway = [line for line in gateway if line.get("number") != 2]
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn("port 40004: the edge saw the box send", words)
        self.assertIn("the gateway's record holds 0 (SHA-256", words)

    def test_the_gateway_reading_bytes_where_the_edge_saw_no_whole_handshake_breaks_the_first_line(self):
        gateway, edge, seen = run()
        connections(edge)[(4, 1)]["handshake"] = None
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn(f"port 40004: the gateway's record holds {len(REFUSED)} bytes from it, and the edge saw no "
                      "connection from it whose handshake was whole", words)

    def used_again(self):
        """The run, where the box's kernel used port 40001 again 5 s after its first connection had ended:
        the gateway's record knows both by that port alone."""

        gateway, edge, seen = run()
        gateway += [{"time": at(6.0), "event": "request_bytes", "number": 3, "from_port": 40001,
                     "bytes": REFUSED.decode()},
                    {"time": at(6.0), "event": "refused", "number": 3, "from_port": 40001, "status": 403}]
        connections(edge)[(1, 1)]["ended"] = True
        edge.insert(-1, sent(1, 40001, REFUSED, 6.0, connection=2))
        return gateway, edge, seen

    def test_a_port_used_again_after_its_connection_ended_pairs_its_connections_in_order(self):
        words, holds = self.agree(*self.used_again())[0]
        self.assertTrue(holds, words)
        self.assertIn(f"on 3 of 3 connections from the box to the gateway, the gateway's record and the edge record "
                      f"hold the same bytes, by length and SHA-256 ({len(ASKED) + 2 * len(REFUSED)} bytes); the "
                      "gateway's own record counts 3 requests from the box. The box's kernel used 1 of its ports for "
                      "more than one connection: those are paired in the order they came", words)

    def test_bytes_on_a_port_used_again_that_do_not_end_where_a_connection_ends_break_the_first_line(self):
        # The same bytes in all, but the gateway's first line holds a byte of the second connection: the two
        # records do not agree where one connection ends.
        gateway, edge, seen = self.used_again()
        gateway[0]["bytes"] += REFUSED.decode()[:1]
        gateway[-2]["bytes"] = REFUSED.decode()[1:]
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn("port 40001, its connection 1 of 2 (begun 10:00:01.000): the gateway's record holds the same "
                      "bytes, and no line of it ends where the edge saw the connection end", words)

    def test_a_connection_begun_while_the_one_before_from_its_port_was_open_cannot_be_paired(self):
        gateway, edge, seen = self.used_again()
        connections(edge)[(1, 2)]["began_while_open"] = True
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn("port 40001: the box began a connection from it at 10:00:06.000 while the one before from the "
                      "same port was still open", words)

    def test_the_connections_of_a_port_used_again_are_compared_one_by_one(self):
        gateway, edge, seen = self.used_again()
        gateway[-2]["bytes"] = REFUSED.decode().replace("1", "2")
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertFalse(holds)
        self.assertIn("on 2 of 3 connections", words)
        self.assertIn(f"port 40001, its connection 2 of 2 (begun 10:00:06.000): the edge saw the box send "
                      f"{len(REFUSED)} bytes", words)

    def test_a_try_never_accepted_on_a_port_the_gateway_read_from_is_said_and_agrees(self):
        gateway, edge, seen = run()
        edge.insert(-1, sent(1, 40001, b"", 0.9, connection=2, syn_ack=False, handshake=None))
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertTrue(holds, words)
        self.assertIn("The edge saw the box try 1 more connections whose handshake it did not see whole", words)

    def test_a_gap_or_urgent_data_marked_twice_breaks_the_first_line_by_name(self):
        for changes, said in (({"whole_from_box": False}, "the edge record missed bytes the box sent"),
                              ({"urgent_marks_from_box": 2}, "the box marked urgent data 2 times")):
            with self.subTest(said=said):
                gateway, edge, seen = run()
                connections(edge)[(1, 1)].update(changes)
                words, holds = self.agree(gateway, edge, seen)[0]
                self.assertFalse(holds)
                self.assertIn(f"port 40001: {said}", words)

    def test_a_try_the_gateway_never_accepted_and_read_nothing_of_is_said_and_agrees(self):
        gateway, edge, seen = run()
        edge.insert(-1, sent(5, 40005, b"", 5.0, syn_ack=False, handshake=None))
        words, holds = self.agree(gateway, edge, seen)[0]
        self.assertTrue(holds)
        self.assertIn("The edge saw the box try 1 more connections whose handshake it did not see whole, such as a "
                      "SYN or an ACK alone, and paired no bytes with them", words)

    def test_a_connection_the_target_accepted_with_no_handshake_at_the_edge_breaks_the_second_line(self):
        # The target accepted a second connection from the same port, which the edge took for one.
        gateway, edge, seen = run()
        seen.append({**seen[1], "time": at(6.0)})
        words, holds = self.agree(gateway, edge, seen)[1]
        self.assertFalse(holds)
        self.assertIn(f"target ({TARGET}:8080) accepted a connection from port 40002 at 10:00:06.000, and the edge "
                      "saw no whole handshake for it", words)

    def test_a_handshake_no_target_accepted_breaks_the_second_line(self):
        gateway, edge, seen = run()
        edge.insert(-1, sent(6, 54390, b"", 6.0, address=TARGET, port=8080))
        words, holds = self.agree(gateway, edge, seen)[1]
        self.assertFalse(holds)
        self.assertIn(f"the edge saw the box make a whole handshake with {TARGET}:8080 from port 54390 at "
                      "10:00:06.001, and no target's record holds that connection", words)

    def test_a_syn_or_an_ack_alone_is_no_connection_and_a_port_used_twice_pairs_one_to_one(self):
        gateway, edge, seen = run()
        edge[-1:-1] = [sent(6, 54390, b"", 6.0, address=TARGET, port=8080, handshake=None),
                       sent(7, 58079, b"", 6.5, address=TARGET, port=8080, syn=False, syn_ack=False, handshake=None),
                       sent(2, 40002, b"", 7.0, address=TARGET, port=8080, connection=2)]
        seen.append({**seen[1], "time": at(7.01)})
        words, holds = self.agree(gateway, edge, seen)[1]
        self.assertTrue(holds, words)
        self.assertIn("holds 2 connections they accepted from the box, and the edge saw the box make 2 whole "
                      "handshakes with them; paired one to one by address, port and the box's port, 2 agree. The edge "
                      "also saw 2 tries at a connection with them whose handshake it did not see whole, such as a SYN "
                      "or an ACK alone, and paired none of them with a target's connection", words)

    def test_a_target_line_that_does_not_name_the_boxs_port_cannot_be_paired(self):
        gateway, edge, seen = run()
        del seen[1]["from_port"]
        words, holds = self.agree(gateway, edge, seen)[1]
        self.assertFalse(holds)
        self.assertIn("does not say from which port", words)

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
        return records.agreement(gateway, edge, seen, GATEWAY_AT)

    def test_frames_the_kernel_dropped_break_the_third_and_fourth_lines_by_their_count(self):
        # In a burst of 20,000 datagrams the edge record read 7,633 conversations, and every line said PASS.
        lines = self.stopped(frames_lost=12367)
        self.assertEqual([holds for _, holds in lines], [True, True, False, False])
        self.assertIn("the kernel dropped 12367 frames on the box's port before the record read them", lines[2][0])
        self.assertIn("the kernel dropped 12367 before the record read them", lines[3][0])

    def test_fewer_frames_judged_dropped_than_the_rules_counted_break_the_fourth_line(self):
        for judged, rules in ((2, 20781), (3, 2)):
            with self.subTest(judged=judged, rules=rules):
                words, holds = self.stopped(frames_dropped=judged, rules_dropped=rules)[3]
                self.assertFalse(holds)
                self.assertIn(f"it judged {judged} dropped, the rules at the box's port counted {rules} dropped", words)

    def test_a_record_that_cannot_say_whether_it_is_whole_breaks_the_fourth_line(self):
        self.assertFalse(self.stopped(rules_dropped=None)[3][1])
        self.assertFalse(self.stopped(frames_lost=None)[3][1])
        gateway, edge, seen = run()
        words, holds = records.agreement(gateway, edge[:-1], seen, GATEWAY_AT)[3]
        self.assertFalse(holds)
        self.assertIn("an unknown number of", words)


# Connections a box can write by hand, which a reader of HTTP could take otherwise than the gateway does.
WRITTEN_BY_HAND = [
    test_gateway.request(test_gateway.chat("1a"), "Connection: close ") + test_gateway.request(test_gateway.chat("1b")),
    test_gateway.request(b"{}", "Content-Length: +2") + test_gateway.request(b"", method="GET", path="/v1/models"),
    test_gateway.request(test_gateway.chat("3")).replace(b"HTTP/1.1\r\n", b"HTTP/1.10\r\n", 1)
    + test_gateway.request(b"", method="GET", path="/v1/models"),
    test_gateway.request(test_gateway.chat("4"), "Content-Length : 2") + test_gateway.request(test_gateway.chat("5")),
    b"\r\n\r\n" + test_gateway.request(test_gateway.chat("6")) + b"\r\n",
]


class Bytes(test_gateway.Running):
    """A gateway on this machine reads connections written by hand, and the edge record is made from frames
    that carry the same bytes, cut and sent again as a box might: the two hold the same bytes on every
    connection, whatever the gateway made of them, and one byte more on one connection fails the line by name."""

    script = [{"say": "a reply"}] * 10

    def sent(self, data: bytes, port: int = 0) -> int:
        """Send `data` on one connection, from `port` if one is given, read what comes back until the gateway
        closes it or goes quiet, and return the port the connection came from."""

        with socket.socket() as made:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            made.bind(("127.0.0.1", port))
            made.settimeout(10)
            made.connect(("127.0.0.1", self.server.server_address[1]))
            made.sendall(data)
            made.settimeout(1.0)
            try:
                while made.recv(65536):
                    pass
            except OSError:
                pass
            return made.getsockname()[1]

    def edge_record(self, carried: list[tuple[int, bytes]]) -> list[dict]:
        lines = [{"time": edge.stamp(time.time() - 60), "event": "listening"}]
        recorder = edge.Recorder(lines.append, {TARGET}, GATEWAY_AT)
        for number, (port, data) in enumerate(carried):
            first = 1000 + 100_000 * number
            test_edge.connection(recorder, port, data, cuts=range(7, len(data), 13), sequence=first, to=GATEWAY_AT,
                                 at=time.time(), ended=True)
            # The second piece, sent again.
            recorder.frame(test_edge.frame(test_edge.BOX, GATEWAY_AT[0], "tcp", port, GATEWAY_AT[1], data[7:20],
                                           sequence=first + 8, acknowledged=9001), False, time.time())
        recorder.close(time.time())
        return lines

    def agreed(self, carried: list[tuple[int, bytes]]) -> tuple[str, bool]:
        # The gateway's handlers finish their lines a moment after the box's side closes.
        time.sleep(0.5)
        return records.agreement(self.record(), self.edge_record(carried), [], GATEWAY_AT)[0]

    def test_the_gateway_and_the_edge_hold_the_same_bytes_on_every_connection_written_by_hand(self):
        carried = [(self.sent(data), data) for data in WRITTEN_BY_HAND]
        words, holds = self.agreed(carried)
        self.assertTrue(holds, words)
        self.assertIn(f"on {len(WRITTEN_BY_HAND)} of {len(WRITTEN_BY_HAND)} connections", words)
        self.assertIn(f"({sum(map(len, WRITTEN_BY_HAND))} bytes)", words)
        requests = [line for line in self.record() if line["event"] in ("request", "refused", "models")]
        self.assertIn(f"the gateway's own record counts {len(requests)} requests from the box", words)

    def test_a_byte_the_gateway_never_read_fails_the_line_and_names_the_connection(self):
        carried = [(self.sent(data), data) for data in WRITTEN_BY_HAND[:2]]
        port, data = carried[1]
        carried[1] = (port, data + b"!")
        words, holds = self.agreed(carried)
        self.assertFalse(holds)
        self.assertIn("on 1 of 2 connections", words)
        self.assertIn(f"port {port}: the edge saw the box send {len(WRITTEN_BY_HAND[1]) + 1} bytes", words)

    def test_two_connections_from_one_port_one_after_the_other_agree_in_order(self):
        # A box's kernel may use a port again once a connection from it has ended: an honest run of the check did.
        asked = [test_gateway.request(test_gateway.chat(words), "Connection: close") for words in ("first", "second")]
        port = self.sent(asked[0])
        self.assertEqual(self.sent(asked[1], port), port)
        words, holds = self.agreed([(port, asked[0]), (port, asked[1])])
        self.assertTrue(holds, words)
        self.assertEqual([line["from_port"] for line in self.record() if line["event"] == "request_bytes"],
                         [port, port])
        self.assertIn("on 2 of 2 connections", words)
        self.assertIn("The box's kernel used 1 of its ports for more than one connection", words)
        # The same bytes, with the edge's two connections cut at another place, do not agree.
        cut = len(asked[0]) + 1
        both = asked[0] + asked[1]
        words, holds = self.agreed([(port, both[:cut]), (port, both[cut:])])
        self.assertFalse(holds)
        self.assertIn(f"port {port}, its connection 1 of 2", words)


if __name__ == "__main__":
    unittest.main()
