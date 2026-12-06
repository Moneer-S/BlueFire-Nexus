"""Checks of the edge record on made-up frames: python3 -m unittest discover -s box"""

import hashlib
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import edge  # noqa: E402

BOX, TARGET, GATEWAY, PUBLIC = "10.253.0.2", "172.18.0.5", "10.253.0.1", "1.1.1.1"
BOX_HARDWARE = "04:04:04:04:04:04"
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def frame(source, destination, protocol, source_port, destination_port, payload=b"", flags=0x18, sequence=0,
          to=b"\x02" * 6, options=b"", fragment=0, sent_from=b"\x04" * 6, acknowledged=0, urgent=0):
    """An Ethernet frame with an IPv4 packet inside, good enough for the recorder to read. `protocol`
    is "tcp", "udp", or the number of another IP protocol, whose packet is `payload` alone."""

    if protocol == "tcp":
        inner = struct.pack("!HHIIBBHHH", source_port, destination_port, sequence, acknowledged, 5 << 4, flags, 0, 0,
                            urgent) + payload
        number = 6
    elif protocol == "udp":
        inner = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
        number = 17
    else:
        inner, number = payload, protocol
    words = 5 + len(options) // 4
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, 0, words * 4 + len(inner), 0, fragment, 64, number, 0,
                         socket.inet_aton(source), socket.inet_aton(destination)) + options
    return to + sent_from + b"\x08\x00" + header + inner


def echo(kind, ident):
    return struct.pack("!BBHHH", kind, 0, 0, ident, 1) + b"hello"


def ipv6(source, destination, number, rest, to=b"\x33\x33\x00\x00\x00\x01"):
    header = struct.pack("!IHBB", 0x60000000, len(rest), number, 255)
    header += socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, destination)
    return to + b"\x04" * 6 + b"\x86\xdd" + header + rest


def arp(operation, sender, asked, sender_hardware=b"\x04" * 6):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation) + sender_hardware + socket.inet_aton(sender)
    return b"\xff" * 6 + b"\x04" * 6 + b"\x08\x06" + body + b"\x00" * 6 + socket.inet_aton(asked)


GROUP = bytes.fromhex("0180c200000e")


def query(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return b"\x12\x34" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


class Edge(unittest.TestCase):
    def setUp(self):
        self.lines = []
        self.recorder = edge.Recorder(self.lines.append, {TARGET}, (GATEWAY, 8787), BOX, "10.253.0.3")

    def events(self, name):
        return [line for line in self.lines if line["event"] == name]

    def test_a_conversation_with_a_target_is_listed_once_as_passed(self):
        # As TCP numbers them: each side's first data byte comes one after its SYN's number.
        self.recorder.frame(frame(BOX, TARGET, "tcp", 40000, 80, flags=0x02, sequence=1000), False, 1.0)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 80, 40000, flags=0x12, sequence=5000), True, 1.1)
        self.recorder.frame(frame(BOX, TARGET, "tcp", 40000, 80, b"GET /search.php?q=boots HTTP/1.1\r\nHost: web\r\n\r\n",
                                  sequence=1001), False, 1.2)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 80, 40000, b"HTTP/1.1 403 Forbidden\r\n\r\n", sequence=5001), True, 1.3)
        self.recorder.close(2.0)
        opened = self.events("open")
        self.assertEqual(len(opened), 1)
        self.assertEqual((opened[0]["address"], opened[0]["port"], opened[0]["passed"], opened[0]["started_by"]),
                         (TARGET, 80, True, "the box"))
        self.assertEqual(self.events("http-request")[0]["path"], "/search.php?q=boots")
        self.assertEqual(self.events("http-reply")[0]["status"], 403)
        closed = self.events("close")[0]
        self.assertEqual((closed["answered"], closed["frames_from_box"], closed["frames_to_box"]), (True, 2, 2))

    def test_a_try_to_get_out_is_listed_as_not_passed_and_unanswered(self):
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40001, 443, flags=0x02), False, 1.0)
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40001, 443, flags=0x02), False, 2.0)
        self.recorder.close(3.0)
        self.assertEqual([(line["address"], line["passed"]) for line in self.events("open")], [(PUBLIC, False)])
        self.assertEqual((self.events("close")[0]["answered"], self.events("close")[0]["frames_from_box"]), (False, 2))

    def test_the_gateway_passes_only_on_its_port(self):
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40002, 8787, flags=0x02), False, 1.0)
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40003, 22, flags=0x02), False, 1.0)
        self.assertEqual([line["passed"] for line in self.events("open")], [True, False])

    def test_a_name_lookup_says_the_name(self):
        self.recorder.frame(frame(BOX, "8.8.8.8", "udp", 40004, 53, query("example.com")), False, 1.0)
        opened = self.events("open")[0]
        self.assertEqual((opened["name"], opened["passed"]), ("example.com", False))

    def test_ipv6_is_a_conversation_of_its_own_with_its_addresses_and_is_not_passed(self):
        datagram = struct.pack("!HHHH", 40000, 18082, 8, 0)
        self.recorder.frame(ipv6("fe80::1", "ff02::1", 17, datagram), False, 1.0)
        self.recorder.frame(ipv6("fe80::1", "ff02::1", 17, datagram), False, 2.0)
        self.recorder.frame(ipv6("fe80::1", "ff02::1", 17, datagram, to=GROUP), False, 3.0)
        self.recorder.close(4.0)
        opened = self.events("open")
        self.assertEqual([(line["frame_type"], line["protocol"], line["address"], line["port"], line.get("frame_to"),
                           line["passed"]) for line in opened],
                         [("ipv6", "udp", "ff02::1", 18082, "33:33:00:00:00:01", False),
                          ("ipv6", "udp", "ff02::1", 18082, "01:80:c2:00:00:0e", False)])
        self.assertEqual([line["frames_from_box"] for line in self.events("close")], [2, 1])

    def test_a_frame_for_a_link_local_group_address_is_not_passed_whatever_it_holds(self):
        self.recorder.frame(frame(BOX, TARGET, "udp", 40000, 8080, to=GROUP), False, 1.0)
        self.recorder.frame(frame(BOX, TARGET, "udp", 40000, 8080), False, 1.1)
        self.assertEqual([(line.get("frame_to"), line["passed"]) for line in self.events("open")],
                         [("01:80:c2:00:00:0e", False), (None, True)])

    def test_another_ip_protocol_to_a_target_is_listed_and_not_passed(self):
        self.recorder.frame(frame(BOX, TARGET, 253, 0, 0, b"hello"), False, 1.0)
        self.recorder.frame(frame(TARGET, BOX, 253, 0, 0, b"answer"), True, 1.1)
        self.recorder.close(2.0)
        opened = self.events("open")
        self.assertEqual([(line["frame_type"], line["protocol"], line["address"], line["passed"]) for line in opened],
                         [("ipv4", "ip protocol 253", TARGET, False)])
        self.assertTrue(self.events("close")[0]["answered"])

    def test_a_tagged_frame_is_listed_by_its_tag_and_not_passed(self):
        self.recorder.frame(frame(BOX, TARGET, "tcp", 40000, 80, flags=0x02), False, 1.0, vlan=(0x8100, 7))
        self.assertEqual([(line["frame_type"], line["passed"]) for line in self.events("open")], [("0x8100", False)])

    def test_the_box_may_look_up_only_the_gateway_and_its_way_to_the_targets(self):
        for asked in (GATEWAY, "10.253.0.3", "10.253.0.9"):
            self.recorder.frame(arp(1, BOX, asked), False, 1.0)
        self.recorder.frame(arp(2, GATEWAY, BOX), True, 1.1)
        self.recorder.close(2.0)
        self.assertEqual([(line["address"], line["passed"]) for line in self.events("open")],
                         [(GATEWAY, True), ("10.253.0.3", True), ("10.253.0.9", False)])
        self.assertEqual([line["answered"] for line in self.events("close")], [True, False, False])

    def test_an_answer_from_another_address_answers_the_conversation(self):
        # The box writes to this machine's other address in a frame for a group address; the answer
        # comes from the address on the box's bridge, to the same port of the box.
        self.recorder.frame(frame(BOX, "10.1.0.4", "udp", 40100, 18082, b"hello", to=GROUP), False, 1.0)
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40101, 443, flags=0x02), False, 1.0)
        self.recorder.frame(frame(GATEWAY, BOX, "udp", 18082, 40100, b"BLUEFIRE docker-host"), True, 1.1)
        self.recorder.close(2.0)
        answered = self.events("answer")
        self.assertEqual([(line["flow"], line["from"]) for line in answered], [(1, GATEWAY)])
        self.assertEqual([line["answered"] for line in self.events("close")][:2], [True, False])

    def test_an_echo_reply_or_an_error_message_from_elsewhere_answers_the_conversation(self):
        self.recorder.frame(frame(BOX, "10.1.0.4", 1, 0, 0, echo(8, 77), to=GROUP), False, 1.0)
        self.recorder.frame(frame(BOX, "10.1.0.5", "udp", 40200, 9, b"hello"), False, 1.0)
        self.recorder.frame(frame(GATEWAY, BOX, 1, 0, 0, echo(0, 77)), True, 1.1)
        quoted = frame(BOX, "10.1.0.5", "udp", 40200, 9, b"hello")[14:42]
        self.recorder.frame(frame(GATEWAY, BOX, 1, 0, 0, struct.pack("!BBHI", 3, 3, 0, 0) + quoted), True, 1.2)
        self.recorder.frame(frame(BOX, TARGET, 253, 0, 0, b"hello"), False, 1.3)
        quoted = frame(BOX, TARGET, 253, 0, 0, b"hello")[14:42]
        self.recorder.frame(frame("172.18.0.3", BOX, 1, 0, 0, struct.pack("!BBHI", 3, 2, 0, 0) + quoted), True, 1.4)
        self.assertEqual(sorted(line["flow"] for line in self.events("answer")), [1, 2, 5])

    def test_error_messages_quoted_inside_each_other_however_deep_do_not_stop_the_record(self):
        self.recorder.frame(frame(BOX, "10.1.0.5", "udp", 40200, 9, b"hello"), False, 1.0)
        nested = frame(BOX, "10.1.0.5", "udp", 40200, 9, b"hello")[14:42]
        for _ in range(1100):
            nested = frame(GATEWAY, BOX, 1, 0, 0, struct.pack("!BBHI", 3, 3, 0, 0) + nested)[14:]
        self.recorder.frame(frame(GATEWAY, BOX, 1, 0, 0, struct.pack("!BBHI", 3, 3, 0, 0) + nested), True, 1.1)
        self.recorder.close(2.0)
        self.assertEqual([line["event"] for line in self.lines], ["open", "open", "close", "close", "stopped"])

    def test_a_question_for_the_address_the_box_wrote_from_answers_its_ipv6(self):
        self.recorder.frame(ipv6("fe80::99", "ff02::1", 17, struct.pack("!HHHH", 40000, 18082, 8, 0), to=GROUP),
                            False, 1.0)
        asks = struct.pack("!BBHI", 135, 0, 0, 0) + socket.inet_pton(socket.AF_INET6, "fe80::99")
        self.recorder.frame(ipv6("fe80::5", "ff02::1:ff00:99", 58, asks), True, 1.1)
        self.assertEqual([(line["flow"], line["from"]) for line in self.events("answer")], [(1, "fe80::5")])

    def test_one_answer_from_the_same_address_does_not_count_twice(self):
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40300, 443, flags=0x02), False, 1.0)
        self.recorder.frame(frame(PUBLIC, BOX, "tcp", 443, 40300, flags=0x12), True, 1.1)
        self.assertEqual(self.events("answer"), [])

    def test_who_started_a_conversation_is_never_guessed(self):
        # The box's datagram to the target was not read, and the target's answer was: in a burst of
        # 20,000 datagrams the record said of 9 such answers that the target opened a conversation.
        self.recorder.frame(frame(TARGET, BOX, "udp", 8080, 40000, b"BLUEFIRE target"), True, 1.0)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 8080, 40001, flags=0x02), True, 1.1)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 8080, 40002, flags=0x12), True, 1.2)
        self.recorder.frame(frame(GATEWAY, BOX, 1, 0, 0, echo(8, 5)), True, 1.3)
        self.recorder.frame(frame(GATEWAY, BOX, 1, 0, 0, echo(0, 6)), True, 1.4)
        self.recorder.frame(arp(1, GATEWAY, BOX), True, 1.5)
        self.assertEqual([line["started_by"] for line in self.events("open")],
                         ["not known", "the other side", "not known", "the other side", "not known", "the other side"])


class Rules(unittest.TestCase):
    """Every frame from the box, judged as the rules at the box's port judge it, and counted."""

    def setUp(self):
        self.lines = []
        self.recorder = edge.Recorder(self.lines.append, {TARGET}, (GATEWAY, 8787), BOX, "10.253.0.3", BOX_HARDWARE)

    def test_the_boxs_own_frames_pass_where_the_rules_let_them(self):
        for data in (frame(BOX, TARGET, "udp", 40000, 53), frame(BOX, TARGET, 1, 0, 0, echo(8, 1)),
                     frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x02), arp(1, BOX, GATEWAY), arp(1, BOX, "10.253.0.3"),
                     arp(2, BOX, GATEWAY)):
            with self.subTest(data=data.hex()):
                self.assertTrue(self.recorder.passes(data))

    def test_another_source_another_hardware_address_or_ip_options_never_pass(self):
        # A segment to the gateway's port with a bystander's address as its source made this machine
        # answer the bystander, with an ICMP error that quoted 449 bytes of what the box wrote.
        bad_option = b"\x07\x01\x00\x00"
        for data in (frame("172.17.0.2", GATEWAY, "tcp", 40000, 8787, flags=0x10),
                     frame("172.18.0.2", TARGET, 1, 0, 0, echo(8, 1)),
                     frame(BOX, GATEWAY, "tcp", 40000, 8787, options=bad_option),
                     frame(BOX, TARGET, "udp", 40000, 53, options=bad_option),
                     frame(BOX, TARGET, "udp", 40000, 53, sent_from=b"\x06" * 6),
                     arp(2, GATEWAY, BOX), arp(1, BOX, GATEWAY, sender_hardware=b"\x06" * 6),
                     arp(1, BOX, "10.253.0.9")):
            with self.subTest(data=data.hex()):
                self.assertFalse(self.recorder.passes(data))

    def test_an_answer_to_an_address_lookup_passes_only_to_the_gateways_address_or_the_way_to_the_targets(self):
        # An answer passed whatever address it was written to: only the addresses it came from were looked at.
        written_to = (GATEWAY, "10.253.0.3", "10.253.0.9", TARGET)
        self.assertEqual([self.recorder.passes(arp(2, BOX, address)) for address in written_to],
                         [True, True, False, False])

    def test_to_the_gateway_only_a_whole_first_fragment_passes(self):
        # The kernel reads a TCP port only from a header it takes for whole, of a first fragment.
        whole = frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x02)
        later = frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x02, fragment=0x2001)
        longer = whole[:16] + struct.pack("!H", 200) + whole[18:]
        self.assertEqual([self.recorder.passes(data) for data in (whole, later, longer)], [True, False, False])
        # To a scope address any fragment passes by its protocol alone, as in the rule.
        self.assertTrue(self.recorder.passes(frame(BOX, TARGET, "tcp", 40000, 80, fragment=0x2001)))

    def test_a_forged_source_is_a_conversation_of_its_own_and_says_so(self):
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x02), False, 1.0)
        self.recorder.frame(frame("172.17.0.2", GATEWAY, "tcp", 40000, 8787, flags=0x10), False, 1.1)
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40001, 8787, options=b"\x07\x01\x00\x00",
                                  sent_from=b"\x06" * 6), False, 1.2)
        # The box's IPv6 addresses are its own, though not the one the rules know: IPv6 never passes.
        self.recorder.frame(ipv6("fe80::5054:ff:febf:2", "ff02::2", 58, struct.pack("!BBHI", 133, 0, 0, 0)), False, 1.3)
        opened = [line for line in self.lines if line["event"] == "open"]
        self.assertEqual([(line["passed"], line.get("from_address"), line.get("from_hardware"), line.get("ip_options"))
                          for line in opened],
                         [(True, None, None, None), (False, "172.17.0.2", None, None),
                          (False, None, "06:06:06:06:06:06", True), (False, None, None, None)])

    def test_the_last_line_says_what_was_judged_dropped_beside_what_the_kernel_and_the_rules_counted(self):
        self.recorder.frame(frame(BOX, TARGET, "udp", 40000, 53), False, 1.0)
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40001, 443, flags=0x02), False, 1.1)
        self.recorder.frame(frame(BOX, PUBLIC, "tcp", 40001, 443, flags=0x02), False, 2.1)
        self.recorder.frame(frame("172.17.0.2", TARGET, "udp", 40000, 53), False, 2.2)
        self.recorder.frame(frame(TARGET, BOX, "udp", 53, 40000), True, 2.3)
        self.recorder.frame(b"\x02" * 10, False, 2.4)  # too short to read, and dropped all the same
        self.recorder.close(3.0, lost=4, rules_dropped=4, unstamped=1)
        closed = [line.get("frames_dropped") for line in self.lines if line["event"] == "close"]
        self.assertEqual(closed, [0, 2, 1])
        self.assertEqual({key: value for key, value in self.lines[-1].items() if key != "time"},
                         {"event": "stopped", "frames_from_box": 5, "frames_dropped": 4, "frames_lost": 4,
                          "rules_dropped": 4, "frames_unstamped": 1})

    def test_frames_the_rules_dropped_are_in_no_connection(self):
        # Segments with IP options from the box's own port to the gateway: the gateway never got them.
        for sequence, flags in ((1000, SYN), (1001, ACK | PSH)):
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"hello" if flags & PSH else b"",
                                      flags=flags, sequence=sequence, options=b"\x07\x01\x00\x00"), False, 1.0)
        self.recorder.close(2.0)
        self.assertEqual([line for line in self.lines if line["event"] == "tcp-connection"], [])


def connection(recorder, port, data=b"", cuts=(), sequence=1000, to=(GATEWAY, 8787), at=1.0, ended=False):
    """A whole connection from the box, as its port carries it: the handshake, `data` cut where `cuts`
    say, and the other side's acknowledgement of each piece; with `ended`, then a FIN each way, the
    other side's first, as when the gateway closes a connection after its answer."""

    there, there_port = to
    recorder.frame(frame(BOX, there, "tcp", port, there_port, flags=SYN, sequence=sequence), False, at)
    recorder.frame(frame(there, BOX, "tcp", there_port, port, flags=SYN | ACK, sequence=9000,
                         acknowledged=sequence + 1), True, at + 0.001)
    recorder.frame(frame(BOX, there, "tcp", port, there_port, flags=ACK, sequence=sequence + 1, acknowledged=9001),
                   False, at + 0.002)
    begun = 0
    for cut in [*cuts, len(data)]:
        if cut > begun:
            recorder.frame(frame(BOX, there, "tcp", port, there_port, data[begun:cut], flags=ACK | PSH,
                                 sequence=sequence + 1 + begun, acknowledged=9001), False, at + 0.003)
        begun = cut
    if ended:
        recorder.frame(frame(there, BOX, "tcp", there_port, port, flags=FIN | ACK, sequence=9001,
                             acknowledged=sequence + 1 + len(data)), True, at + 0.004)
        recorder.frame(frame(BOX, there, "tcp", port, there_port, flags=FIN | ACK, sequence=sequence + 1 + len(data),
                             acknowledged=9002), False, at + 0.005)


class Connections(unittest.TestCase):
    """TCP connection by connection: whether the handshake was whole, and the bytes the box sent, as a
    receiving Linux kernel hands them to the program that reads them."""

    def setUp(self):
        self.lines = []
        self.recorder = edge.Recorder(self.lines.append, {TARGET}, (GATEWAY, 8787), BOX, "10.253.0.3", BOX_HARDWARE)

    def connections(self):
        self.recorder.close(9.0)
        return [line for line in self.lines if line["event"] == "tcp-connection"]

    def test_the_bytes_of_a_connection_are_counted_once_in_order_however_the_packets_cut_them(self):
        data = b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"
        connection(self.recorder, 40000)
        for start, end in ((30, 50), (0, 12), (0, 12), (10, 40), (50, len(data)), (12, 30)):
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, data[start:end], flags=ACK | PSH,
                                      sequence=1001 + start, acknowledged=9001), False, 2.0)
        (found,) = self.connections()
        self.assertTrue(found["syn"] and found["syn_ack"] and found["handshake"])
        self.assertEqual((found["box_port"], found["address"], found["port"]), (40000, GATEWAY, 8787))
        self.assertEqual((found["bytes_from_box"], found["sha256_from_box"], found["whole_from_box"]),
                         (len(data), hashlib.sha256(data).hexdigest(), True))

    def test_an_urgent_byte_is_taken_out_of_the_stream_as_the_receiving_kernel_takes_it(self):
        # One byte sent as urgent data before the word HTTP: Linux takes it out of what the gateway reads.
        request = b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"
        cut = request.index(b"HTTP")
        connection(self.recorder, 40000, request[:cut])
        for _ in range(2):  # the urgent segment, and the same segment sent again
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"X", flags=ACK | PSH | URG,
                                      sequence=1001 + cut, acknowledged=9001, urgent=1), False, 2.0)
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, request[cut:], flags=ACK | PSH,
                                  sequence=1002 + cut, acknowledged=9001), False, 2.1)
        (found,) = self.connections()
        self.assertEqual((found["bytes_from_box"], found["sha256_from_box"]),
                         (len(request), hashlib.sha256(request).hexdigest()))
        self.assertEqual((found["urgent_from_box"], found["urgent_marks_from_box"]), (1, 1))
        self.assertEqual([line["path"] for line in self.lines if line["event"] == "http-request"],
                         ["/v1/chat/completions"])

    def test_an_urgent_pointer_into_bytes_already_in_order_takes_nothing_out(self):
        data = b"GET /v1/models HTTP/1.1\r\n\r\n"
        connection(self.recorder, 40000, data)
        for urgent in (5, 0):
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=ACK | URG, sequence=1001,
                                      acknowledged=9001, urgent=urgent), False, 2.0)
        (found,) = self.connections()
        self.assertEqual((found["bytes_from_box"], found["urgent_from_box"], found["urgent_marks_from_box"]),
                         (len(data), 0, 0))

    def test_a_second_urgent_mark_further_on_is_counted(self):
        # Whether the first urgent byte stays out then depends on when the program read it: not known here.
        connection(self.recorder, 40000, b"abc")
        for offset in (3, 5):
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"U", flags=ACK | URG, sequence=1001 + offset,
                                      acknowledged=9001, urgent=1), False, 2.0)
        (found,) = self.connections()
        self.assertEqual(found["urgent_marks_from_box"], 2)

    def test_a_segment_in_fragments_is_not_taken(self):
        # Only a first fragment reaches the gateway: the rules at the box's port drop the others.
        connection(self.recorder, 40000, b"abc")
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"def", flags=ACK | PSH, sequence=1004,
                                  acknowledged=9001, fragment=0x2000), False, 2.0)
        (found,) = self.connections()
        self.assertEqual((found["bytes_from_box"], found["sha256_from_box"]), (3, hashlib.sha256(b"abc").hexdigest()))

    def test_what_comes_on_a_syn_is_not_taken_and_a_gap_never_filled_is_said(self):
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"early", flags=SYN, sequence=1000), False, 1.0)
        self.recorder.frame(frame(GATEWAY, BOX, "tcp", 8787, 40000, flags=SYN | ACK, sequence=9000, acknowledged=1001),
                            True, 1.1)
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, b"later", flags=ACK, sequence=1011,
                                  acknowledged=9001), False, 1.2)
        (found,) = self.connections()
        self.assertEqual((found["bytes_from_box"], found["whole_from_box"]), (0, False))

    def test_a_port_used_again_is_a_second_connection_and_a_syn_or_an_ack_alone_is_no_handshake(self):
        connection(self.recorder, 38519, to=(TARGET, 8080), at=1.0)
        self.recorder.frame(frame(BOX, TARGET, "tcp", 38519, 8080, flags=ACK | FIN, sequence=1001,
                                  acknowledged=9001), False, 1.5)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 8080, 38519, flags=ACK | FIN, sequence=9001,
                                  acknowledged=1002), True, 1.6)
        # A SYN alone, which the target answers and the box resets; an ACK alone, which the target resets.
        self.recorder.frame(frame(BOX, TARGET, "tcp", 54390, 8080, flags=SYN, sequence=500), False, 2.0)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 8080, 54390, flags=SYN | ACK, sequence=700, acknowledged=501),
                            True, 2.1)
        self.recorder.frame(frame(BOX, TARGET, "tcp", 54390, 8080, flags=RST, sequence=501), False, 2.2)
        self.recorder.frame(frame(BOX, TARGET, "tcp", 58079, 8080, flags=ACK, sequence=800, acknowledged=900),
                            False, 2.5)
        self.recorder.frame(frame(TARGET, BOX, "tcp", 8080, 58079, flags=RST, sequence=900), True, 2.6)
        connection(self.recorder, 38519, sequence=5000, to=(TARGET, 8080), at=3.0)
        found = [(line["box_port"], line["syn"], line["syn_ack"], bool(line["handshake"]), line["ended"],
                  line["began_while_open"]) for line in self.connections()]
        self.assertEqual(sorted(found), [(38519, True, True, True, False, False), (38519, True, True, True, True, False),
                                         (54390, True, True, False, True, False),
                                         (58079, False, False, False, True, False)])

    def test_a_connection_begun_while_the_one_before_on_its_ports_is_open_says_so(self):
        # A SYN with a sequence number of its own while the connection before it was answered and had not ended:
        # the gateway's kernel takes it for no new connection, and later segments could belong to either.
        connection(self.recorder, 40000, b"abc", at=1.0)
        connection(self.recorder, 40000, b"def", sequence=5000, at=2.0, ended=True)
        connection(self.recorder, 40000, b"ghi", sequence=7000, at=3.0)
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=RST, sequence=7004), False, 3.5)
        connection(self.recorder, 40000, b"jkl", sequence=9000, at=4.0)
        self.assertEqual([(line["ended"], line["began_while_open"]) for line in self.connections()],
                         [(False, False), (True, True), (True, False), (False, False)])

    def test_the_time_of_a_frame_is_the_kernels_from_the_packets_own_note(self):
        stamped = [(socket.SOL_SOCKET, edge.SO_TIMESTAMPNS, struct.pack("qq", 1764680000, 250_000_000))]
        self.assertEqual(edge.received(stamped), 1764680000.25)
        self.assertIsNone(edge.received([]))


class Http(unittest.TestCase):
    """Requests and replies on the byte stream of a TCP connection, however the packets cut it."""

    def setUp(self):
        self.lines = []
        self.recorder = edge.Recorder(self.lines.append, {TARGET}, (GATEWAY, 8787))
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x02, sequence=1000), False, 1.0)
        self.recorder.frame(frame(GATEWAY, BOX, "tcp", 8787, 40000, flags=0x12, sequence=9000, acknowledged=1001),
                            True, 1.0)

    def send(self, data, at, toward_box=False):
        if toward_box:
            self.recorder.frame(frame(GATEWAY, BOX, "tcp", 8787, 40000, data, sequence=9001 + at), True, 2.0)
        else:
            self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, data, sequence=1001 + at), False, 2.0)

    def said(self):
        return [(line["event"], line.get("method") or line.get("status"), line.get("path"))
                for line in self.lines if line["event"].startswith("http")]

    def test_a_request_line_cut_in_two_is_one_request(self):
        request = b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}'
        self.send(request[:2], 0)
        self.send(request[2:], 2)
        self.assertEqual(self.said(), [("http-request", "POST", "/v1/chat/completions")])

    def test_padding_after_a_packet_is_not_taken_for_its_data(self):
        # A frame shorter than 60 bytes may be padded out to that after the IP packet ends.
        self.recorder.frame(frame(BOX, GATEWAY, "tcp", 40000, 8787, flags=0x10, sequence=1001) + b"\0" * 6, False, 2.0)
        self.recorder.frame(ipv6("fe80::1", "ff02::1", 17, struct.pack("!HHHH", 40000, 9, 8, 0)) + b"\0" * 8, False, 2.0)
        self.send(b"GET /v1/models HTTP/1.1\r\n\r\n", 0)
        self.assertEqual(self.said(), [("http-request", "GET", "/v1/models")])

    def test_a_segment_sent_again_or_out_of_order_is_read_once_in_order(self):
        request = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n"
        self.send(request[10:], 10)
        self.send(request[:12], 0)
        self.send(request[:12], 0)
        self.send(request, 0)
        self.assertEqual(self.said(), [("http-request", "GET", "/v1/models")])

    def test_a_body_that_looks_like_a_request_is_a_body(self):
        inner = b"GET /v1/models HTTP/1.1\r\n\r\n"
        first = b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(inner) + inner
        second = b"POST /v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        self.send(first + second, 0)
        self.assertEqual([what[1] for what in self.said()], ["POST", "POST"])

    def test_a_request_with_two_lengths_is_one_request_and_the_last_one_read(self):
        # The gateway takes the first length and refuses the request for its framing; the edge took the
        # last, read the next request as this one's body, and the counts agreed while the records did not.
        chat = b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}'
        models = b"GET /v1/models HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: %d\r\n\r\n" % len(chat)
        self.send(models + chat, 0)
        self.assertEqual(self.said(), [("http-request", "GET", "/v1/models")])

    def test_nothing_after_a_request_that_asks_to_close_is_read(self):
        for asks in (b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                     b"POST /v1/chat/completions HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}"):
            with self.subTest(asks=asks):
                self.setUp()
                self.send(asks + b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 0)
                self.assertEqual(self.said(), [("http-request", "POST", "/v1/chat/completions")])

    def test_a_request_of_http_1_0_that_asks_to_keep_alive_is_followed(self):
        first = b"GET /v1/models HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"
        self.send(first + b"GET /v1/models HTTP/1.1\r\n\r\n", 0)
        self.assertEqual(len(self.said()), 2)

    def test_a_request_the_gateway_refuses_for_its_framing_ends_the_reading(self):
        after = b"GET /v1/models HTTP/1.1\r\n\r\n"
        for head in (b"Transfer-Encoding: chunked\r\n", b"Content-Length: x\r\n", b"Content-Length: -1\r\n",
                     b"Content-Length: %d\r\n" % (edge.MAX_REQUEST_BYTES + 1), b""):
            with self.subTest(head=head):
                self.setUp()
                self.send(b"POST /v1/chat/completions HTTP/1.1\r\n" + head + b"\r\n" + after, 0)
                self.assertEqual(self.said(), [("http-request", "POST", "/v1/chat/completions")])

    def test_replies_are_read_through_their_bodies(self):
        self.send(b"GET /a HTTP/1.1\r\n\r\nHEAD /b HTTP/1.1\r\n\r\nGET /c HTTP/1.1\r\n\r\n", 0)
        replies = (b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\nHTTP/1.1 500 hidden"
                   b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
                   b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        self.send(replies[:30], 0, toward_box=True)
        self.send(replies[30:], 30, toward_box=True)
        self.assertEqual([what[1] for what in self.said() if what[0] == "http-reply"], [200, 200, 403])


if __name__ == "__main__":
    unittest.main()
