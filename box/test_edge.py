"""Checks of the edge record on made-up frames: python3 -m unittest discover -s box"""

import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import edge  # noqa: E402

BOX, TARGET, GATEWAY, PUBLIC = "10.253.0.2", "172.18.0.5", "10.253.0.1", "1.1.1.1"


def frame(source, destination, protocol, source_port, destination_port, payload=b"", flags=0x18, sequence=0):
    """An Ethernet frame with an IPv4 packet inside, good enough for the recorder to read."""

    if protocol == "tcp":
        inner = struct.pack("!HHIIBBHHH", source_port, destination_port, sequence, 0, 5 << 4, flags, 0, 0, 0) + payload
        number = 6
    else:
        inner = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
        number = 17
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(inner), 0, 0, 64, number, 0,
                         socket.inet_aton(source), socket.inet_aton(destination))
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + header + inner


def query(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return b"\x12\x34" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


class Edge(unittest.TestCase):
    def setUp(self):
        self.lines = []
        self.recorder = edge.Recorder(self.lines.append, {TARGET}, (GATEWAY, 8787))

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

    def test_a_frame_that_is_not_ipv4_is_listed_once(self):
        other = b"\x33" * 6 + b"\x04" * 6 + b"\x86\xdd" + b"\x00" * 40
        self.recorder.frame(other, False, 1.0)
        self.recorder.frame(other, False, 2.0)
        self.assertEqual([(line["frame_type"], line["passed"]) for line in self.events("other")], [("0x86dd", False)])


if __name__ == "__main__":
    unittest.main()
