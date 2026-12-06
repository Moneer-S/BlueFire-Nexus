#!/usr/bin/env python3
"""The edge record: what crossed the box's one port.

It listens on the box's tap device and writes one line for every conversation
that crossed it, of any kind: when, with which address and port, what kind of
frame and which protocol, who started it, and for one the box started whether
the rules on the port let it pass. Every frame belongs to one conversation: a
frame that is not IPv4, a frame for a link-local group address and IPv4 of
another protocol than TCP, UDP and ICMP each have theirs too. It sees a frame
as it leaves the box, before the rules decide, so what was dropped is on
record too. It judges every frame from the box as the rules at the box's port
do, and counts what it judged dropped. A conversation whose first frame it
read went toward the box is started by the other side only when that frame
starts something (a TCP SYN, an echo request, an address lookup); otherwise
who started it is not known.

It asks the kernel for a receive buffer large enough for a burst, and reads
the kernel's own count of the frames that it dropped because the buffer was
full. Its last line says how many frames came from the box, how many of them
it judged dropped, how many the kernel dropped before it read them, and how
many the rules counted as dropped (with --rules-counter): a record that missed
frames says so.

When something comes back to the box from another address than the one it
wrote to (an answer to the same port of the box, an echo reply to the same
request, an error message about it, or a question for the address it came
from), it writes that the conversation was answered. For a name lookup it
notes the name.

TCP is followed connection by connection: a SYN from the box with a sequence
number of its own begins a new one, also on a port that held one before, and a
segment that comes before any SYN is a try at a connection of its own. Of the
frames from the box only those the rules let pass count, since nothing else
reached the other side. For each connection the record notes whether the
handshake was whole (the box's SYN, the other side's SYN-ACK to it, and the
box's ACK of that), whether it ended (a FIN each way, or a reset), and whether
it began while the one before it on the same ports was answered and had not
ended. It puts the bytes the box sent back in sequence order,
each byte once, as a receiving Linux kernel reads them: nothing sent on a SYN,
and without the byte that urgent data takes out of the stream. Their number and
their SHA-256 are on the connection's line, with how many bytes were urgent
data and whether a gap was never filled. On the same bytes it notes each HTTP
request line and each reply's status, for a person to read.

Each frame has the time the kernel took it in (the packet socket's own stamp),
not the time this program read it. When it stops it writes, for every
conversation, how much went each way and whether anything answered, and a line
for every TCP connection.

    sudo edge.py --interface bftap0 --scope scope.txt --gateway 10.253.0.1:8787 \\
        --box 10.253.0.2 --box-hardware 52:54:00:bf:00:02 --way 10.253.0.3 \\
        --rules-counter netdev bluefire_box bftap0 --out edge.jsonl

It needs root to open the device, and it stops on SIGTERM or SIGINT.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time

PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
FRAME_TYPES = {0x0800: "ipv4", 0x0806: "arp", 0x86DD: "ipv6"}
GROUP = bytes.fromhex("0180c20000")  # and a last byte from 00 to 0f: the link-local group addresses
ERRORS = {3, 4, 5, 11, 12}  # ICMP messages that quote the packet they are about
OUTGOING = 4  # the kernel's mark on a frame this machine sends out of the device: toward the box
SOL_PACKET, PACKET_AUXDATA, PACKET_STATISTICS, VLAN_VALID, VLAN_TPID_VALID = 263, 8, 6, 1 << 4, 1 << 6
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)  # the kernel's receive time of each frame, in nanoseconds
BUFFER = 256 << 20  # bytes asked for the receive buffer: a burst of tens of thousands of frames fits
SEQUENCE = 1 << 32
FIN, SYN, RST, ACK, URG = 0x01, 0x02, 0x04, 0x10, 0x20
HEAD_MOST, HELD_MOST = 1 << 16, 1 << 20
MAX_REQUEST_BYTES = 16 * 1024 * 1024  # the most a request's body may hold at the gateway (gateway.py)


def stamp(when: float) -> str:
    return datetime.datetime.fromtimestamp(when, datetime.timezone.utc).isoformat(timespec="milliseconds")


def hardware(data: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in data)


def looked_up(payload: bytes) -> str | None:
    """The name a DNS query asks for."""

    try:
        if len(payload) < 17 or payload[2] & 0x80:
            return None
        labels, at = [], 12
        while payload[at]:
            labels.append(payload[at + 1:at + 1 + payload[at]].decode("ascii"))
            at += 1 + payload[at]
        return ".".join(labels) or None
    except (IndexError, UnicodeDecodeError):
        return None


def transport(seen: dict, number: int, rest: bytes, quoting: bool = True) -> None:
    """What the part after the IP header tells: ports, TCP's sequence and payload, an echo's
    identifier, the packet an ICMP error is about, the address a neighbour solicitation asks for.
    Of a packet that an ICMP error quotes only its own fields are read (`quoting` is then
    false): never a packet that it quotes in turn, however deep such quotes go."""

    if number in (6, 17) and len(rest) >= 4:
        seen["source_port"], seen["destination_port"] = struct.unpack("!HH", rest[:4])
        # A segment whose header says it is shorter than a header, or longer than the segment, is one no
        # kernel takes: its flags and data are not read.
        if number == 6 and len(rest) >= 20 and 20 <= (rest[12] >> 4) * 4 <= len(rest):
            seen["sequence"], seen["acknowledged"] = struct.unpack("!II", rest[4:12])
            seen["flags"], seen["urgent"] = rest[13], struct.unpack("!H", rest[18:20])[0]
            seen["payload"] = rest[(rest[12] >> 4) * 4:]
        elif number == 17:
            seen["payload"] = rest[8:]
    elif number in (1, 58) and len(rest) >= 8:
        kind = rest[0]
        if kind in ((8, 0) if number == 1 else (128, 129)):
            seen["echo"], seen["reply"] = struct.unpack("!H", rest[4:6])[0], kind in (0, 129)
        elif number == 1 and kind in ERRORS and len(rest) >= 28 and quoting:
            inner = rest[8:]
            quoted = {"number": inner[9], "source": socket.inet_ntoa(inner[12:16]),
                      "destination": socket.inet_ntoa(inner[16:20])}
            transport(quoted, inner[9], inner[(inner[0] & 0x0F) * 4:], quoting=False)
            seen["quoted"] = quoted
        elif number == 58 and kind == 135 and len(rest) >= 24:
            seen["asks_for"] = socket.inet_ntop(socket.AF_INET6, rest[8:24])


def protocol_name(number: int) -> str:
    return PROTOCOLS.get(number, f"ip protocol {number}")


def parse(data: bytes) -> dict | None:
    """What a frame tells: its kind, its two hardware addresses, and what is inside as far as it goes."""

    if len(data) < 14:
        return None
    kind = struct.unpack("!H", data[12:14])[0]
    seen = {"frame_type": FRAME_TYPES.get(kind, f"0x{kind:04x}"), "to_hardware": hardware(data[0:6]),
            "from_hardware": hardware(data[6:12])}
    body = data[14:]
    # A short frame may be padded after its packet ends: the packet's own length says where.
    if kind == 0x0800 and len(body) >= 20:
        body = body[:max(20, struct.unpack("!H", body[2:4])[0])]
        number = body[9]
        seen.update(number=number, protocol=protocol_name(number), header_words=body[0] & 0x0F,
                    source=socket.inet_ntoa(body[12:16]), destination=socket.inet_ntoa(body[16:20]))
        # Only a first fragment holds the transport header, and a packet in fragments is no segment of a
        # connection until a receiving kernel puts it together.
        fragment = struct.unpack("!H", body[6:8])[0]
        if fragment & 0x3FFF:
            seen["fragment"] = True
        if not fragment & 0x1FFF:
            transport(seen, number, body[(body[0] & 0x0F) * 4:])
    elif kind == 0x86DD and len(body) >= 40:
        body = body[:40 + struct.unpack("!H", body[4:6])[0]]
        number = body[6]
        seen.update(number=number, protocol=protocol_name(number),
                    source=socket.inet_ntop(socket.AF_INET6, body[8:24]),
                    destination=socket.inet_ntop(socket.AF_INET6, body[24:40]))
        transport(seen, number, body[40:])
    elif kind == 0x0806 and len(body) >= 28:
        seen.update(protocol="arp", operation=struct.unpack("!H", body[6:8])[0], sender_hardware=hardware(body[8:14]),
                    source=socket.inet_ntoa(body[14:18]), destination=socket.inet_ntoa(body[24:28]))
    return seen


def before(first: int, second: int) -> bool:
    """Whether one sequence number comes before another, as TCP counts them around 2**32."""

    return (first - second) % SEQUENCE >= SEQUENCE // 2


class Stream:
    """One way of a TCP connection, put back in sequence order: each byte once, however the
    packets cut it, whatever order they came in and however often one was sent again. The bytes
    that come out in order are counted and hashed.

    Urgent data is taken out as a receiving Linux kernel takes it out for a program that does not
    ask for it in line (the gateway does not): an urgent pointer of a segment marks the byte before
    the place it points to (tcp_stdurg 0, the kernel's default), unless that byte came in order
    already, and the byte at the mark is not in the stream the program reads. A later mark that
    points further on replaces it, and whether the earlier byte was then taken out depends on
    whether the program had read up to it: that cannot be told from outside, so a stream with more
    than one mark is not one whose bytes can be compared (`marks`)."""

    def __init__(self, start: int | None = None) -> None:
        self.next: int | None = start
        self.held: dict[int, bytes] = {}
        self.size, self.digest, self.gap = 0, hashlib.sha256(), False
        self.mark: int | None = None  # the byte urgent data takes out, until it has come in order
        self.last: int | None = None  # the last mark, which a pointer must go beyond to set a new one
        self.marks = self.urgent = 0

    def add(self, sequence: int, payload: bytes, urgent: int | None = None) -> bytes:
        """Returns the bytes that are now in order. `urgent` is the urgent pointer of a segment that has
        the URG flag."""

        if urgent is not None and self.next is not None:
            pointer = (sequence + max(urgent - 1, 0)) % SEQUENCE
            if not before(pointer, self.next) and (self.last is None or before(self.last, pointer)):
                self.mark = self.last = pointer
                self.marks += 1
        if not payload:
            return b""
        if self.next is None:
            self.next = sequence
        if len(payload) > len(self.held.get(sequence, b"")):
            self.held[sequence] = payload
        began, out = self.next, []
        moved = True
        while moved:
            moved = False
            for start, piece in list(self.held.items()):
                behind = (self.next - start) % SEQUENCE
                if behind >= SEQUENCE // 2:
                    continue  # it begins after the next byte that is due
                del self.held[start]
                if behind < len(piece):
                    out.append(piece[behind:])
                    self.next = (self.next + len(piece) - behind) % SEQUENCE
                    moved = True
        if sum(len(piece) for piece in self.held.values()) > HELD_MOST:
            self.held, self.gap = {}, True  # a gap that is never filled: what lies beyond it is not read
        data = b"".join(out)
        if self.mark is not None and (at := (self.mark - began) % SEQUENCE) < len(data):
            data, self.mark = data[:at] + data[at + 1:], None
            self.urgent += 1
        self.size += len(data)
        self.digest.update(data)
        return data

    def whole(self) -> bool:
        """Whether every byte up to the last one seen came in order: no gap was left open."""

        return not self.gap and not self.held


def framed(method: str, version: str, fields: dict[str, list[str]]) -> tuple[int | None, bool]:
    """How the gateway frames a request: the length of its body, or None when it refuses the
    request for its framing and closes the connection (more than one Content-Length, any
    Transfer-Encoding, a length that is not a number from 0 to the most a body may hold, a POST
    without one); and whether the request asks to close the connection after its answer, as
    `Connection: close` does, and HTTP/1.0 without `Connection: keep-alive`. The first
    Content-Length is the one that counts, as for the gateway's HTTP library."""

    asked = (fields.get("connection") or [""])[0].lower()
    closing = asked == "close" or (version == "HTTP/1.0" and asked != "keep-alive")
    lengths = fields.get("content-length", [])
    if len(lengths) > 1 or "transfer-encoding" in fields or (not lengths and method == "POST"):
        return None, True
    try:
        length = int(lengths[0]) if lengths else 0
    except ValueError:
        return None, True
    return (length, closing) if 0 <= length <= MAX_REQUEST_BYTES else (None, True)


class Messages:
    """HTTP/1 messages in one way of a connection's byte stream: the start line of each, with
    the bodies skipped as the headers say. Anything that is not HTTP ends the reading.

    Requests are read much as the gateway reads them (see `framed`): after a request that asks
    to close the connection, or one that the gateway refuses for its framing, the reading stops.
    These lines are for a person to read. Whether the edge and the gateway saw the same thing is
    judged on the bytes of each connection, never on this reading."""

    def __init__(self, replies: bool) -> None:
        self.replies, self.buffer, self.state, self.left, self.after = replies, b"", "head", 0, "head"

    def feed(self, data: bytes, methods: list[str]) -> list[tuple]:
        self.buffer += data
        found: list[tuple] = []
        while True:
            if self.state == "rest":  # a body that ends with the connection, or not HTTP at all
                self.buffer = b""
                return found
            if self.state == "body":
                taken = min(self.left, len(self.buffer))
                self.buffer, self.left = self.buffer[taken:], self.left - taken
                if self.left:
                    return found
                self.state = self.after
                continue
            if self.state in ("chunk", "trailer"):
                end = self.buffer.find(b"\r\n")
                if end < 0:
                    if len(self.buffer) > HEAD_MOST:
                        self.state = "rest"
                    return found
                line, self.buffer = self.buffer[:end], self.buffer[end + 2:]
                if self.state == "trailer":
                    self.state = "trailer" if line else "head"
                    continue
                try:
                    size = int(line.split(b";")[0].strip(), 16)
                except ValueError:
                    self.state = "rest"
                    continue
                self.state, self.left, self.after = ("body", size + 2, "chunk") if size else ("trailer", 0, "head")
                continue
            self.buffer = self.buffer.lstrip(b"\r\n")
            end = self.buffer.find(b"\r\n\r\n")
            if end < 0:
                if len(self.buffer) > HEAD_MOST:
                    self.state = "rest"
                return found
            head, self.buffer = self.buffer[:end].decode("latin-1"), self.buffer[end + 4:]
            lines = head.split("\r\n")
            words = lines[0].split(" ")
            fields: dict[str, list[str]] = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                fields.setdefault(name.strip().lower(), []).append(value.strip())
            if not self.replies:
                if len(words) != 3 or not words[2].startswith("HTTP/1."):
                    self.state = "rest"
                    continue
                methods.append(words[0])
                found.append(("http-request", words[0], words[1]))
                length, closing = framed(words[0], words[2], fields)
                if length is None:
                    self.state = "rest"  # refused for its framing: the gateway answers it and closes
                elif length > 0:
                    self.state, self.left, self.after = "body", length, "rest" if closing else "head"
                elif closing:
                    self.state = "rest"
                continue
            chunked = (fields.get("transfer-encoding") or [""])[0].lower().endswith("chunked")
            try:
                length = int((fields.get("content-length") or ["0"])[0] or "0")
            except ValueError:
                self.state = "rest"
                continue
            if len(words) < 2 or not words[0].startswith("HTTP/1.") or not words[1].isdigit():
                self.state = "rest"
                continue
            status = int(words[1])
            found.append(("http-reply", status))
            if status < 200:
                continue  # an interim answer: the final one is still to come
            method = methods.pop(0) if methods else ""
            if status in (204, 304) or method == "HEAD":
                continue
            if not chunked and "content-length" not in fields:
                self.state = "rest"
                continue
            if chunked:
                self.state = "chunk"
            elif length > 0:
                self.state, self.left, self.after = "body", length, "head"


def starts(seen: dict) -> bool:
    """Whether a frame starts a conversation by what it is: a TCP SYN without an ACK, an echo
    request, a question for an address (ARP, or an IPv6 neighbour solicitation)."""

    if seen.get("protocol") == "tcp":
        return bool(seen.get("flags", 0) & 0x02) and not seen.get("flags", 0) & 0x10
    if "echo" in seen:
        return not seen.get("reply")
    return seen.get("operation") == 1 or "asks_for" in seen


class Recorder:
    """Turns the frames on the box's port into the lines of the edge record."""

    def __init__(self, write, scope: set[str], gateway: tuple[str, int], box: str | None = None,
                 way: str | None = None, box_hardware: str | None = None):
        self.write, self.scope, self.gateway, self.box, self.way = write, scope, gateway, box, way
        self.box_hardware = bytes.fromhex(box_hardware.replace(":", "")) if box_hardware else None
        self.flows: dict[tuple, dict] = {}
        self.from_box = self.dropped = 0

    def passes(self, data: bytes) -> bool:
        """Whether the rules at the box's port let a frame from the box pass: the same tests, in the
        same order and on the same bytes, as `port_rules` in box.py. The frame must come from the
        box's own hardware address and, for IPv4 and its address lookups, from the box's own
        address; an IP header must carry no options; a frame for a link-local group address, a
        tagged frame and a frame of any other type than IPv4 and ARP never pass. Then IPv4 passes
        to an address on the scope list by TCP, UDP or ICMP, or to the gateway's address and port by
        TCP; and ARP passes when it asks for the gateway's address or the box's way to the targets,
        or answers one of those two for the box."""

        if self.box_hardware is not None and data[6:12] != self.box_hardware:
            return False
        if data[0:5] == GROUP and data[5] < 0x10:
            return False
        kind, body = data[12:14], data[14:]
        box = socket.inet_aton(self.box) if self.box else None
        if kind == b"\x08\x06":
            if len(body) < 28 or (self.box_hardware is not None and body[8:14] != self.box_hardware):
                return False
            if box is not None and body[14:18] != box:
                return False
            # A question or an answer, and either only for the gateway's address or the box's way to the targets.
            return (body[6:8] in (b"\x00\x01", b"\x00\x02")
                    and socket.inet_ntoa(body[24:28]) in (self.gateway[0], self.way))
        if kind != b"\x08\x00" or len(body) < 20 or body[0] & 0x0F != 5 or (box is not None and body[12:16] != box):
            return False
        destination = socket.inet_ntoa(body[16:20])
        if destination in self.scope:
            return body[9] in (1, 6, 17)
        if destination != self.gateway[0] or body[9] != 6:
            return False
        # The kernel reads a TCP port only from a packet whose header it takes for whole: version 4,
        # a length that the frame holds, and the first fragment of it.
        total, fragment = struct.unpack("!HH", body[2:4] + body[6:8])
        if body[0] >> 4 != 4 or not 20 <= total <= len(body) or fragment & 0x1FFF or len(body) < 24:
            return False
        return struct.unpack("!H", body[22:24])[0] == self.gateway[1]

    def frame(self, data: bytes, toward_box: bool, when: float, vlan: tuple[int, int] | None = None) -> None:
        if vlan is not None and len(data) >= 12:
            # The kernel took the tag off before the frame got here: put it back where it was.
            data = data[:12] + struct.pack("!HH", *vlan) + data[12:]
        passed = None
        if not toward_box:
            # Every frame from the box is judged on its own, also one that cannot be read further.
            passed = len(data) >= 14 and self.passes(data)
            self.from_box += 1
            self.dropped += not passed
        seen = parse(data)
        if seen is None:
            return
        there, here = ("source", "destination") if toward_box else ("destination", "source")
        address = seen.get(there, seen["from_hardware" if toward_box else "to_hardware"])
        there_port, here_port = seen.get(f"{there}_port"), seen.get(f"{here}_port", seen.get("echo"))
        # A frame for a group of stations (not for all of them) is a conversation of its own.
        to = seen["to_hardware"] if data[0] & 1 and seen["to_hardware"] != "ff:ff:ff:ff:ff:ff" else None
        key = (seen["frame_type"], seen.get("protocol"), address, there_port, here_port, to, seen.get(here))
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = {"flow": len(self.flows) + 1, "out": [0, 0], "in": [0, 0], "answered": False,
                                      "by_box": not toward_box, "frame_type": seen["frame_type"],
                                      "protocol": seen.get("protocol"), "address": address, "port": there_port,
                                      "box_port": here_port, "box_address": seen.get(here), "dropped": 0}
            line = {"time": stamp(when), "event": "open", "flow": flow["flow"], "frame_type": seen["frame_type"]}
            if "protocol" in seen:
                line["protocol"] = seen["protocol"]
            # Who started a conversation is never guessed: a frame toward the box that is the first one
            # read of its conversation may be the answer to one from the box that was not read.
            started = "the box" if not toward_box else "the other side" if starts(seen) else "not known"
            line.update({"started_by": started, "address": address})
            if there_port is not None:
                line["port"], line["box_port"] = there_port, seen.get(f"{here}_port")
            if "echo" in seen:
                line["echo"] = seen["echo"]
            if "operation" in seen:
                line["operation"] = seen["operation"]
            if to:
                line["frame_to"] = to
            if not toward_box:
                line["passed"] = passed
                # What the frame tells that the rules at the box's port look at, where it is not the box's own.
                if self.box and seen["frame_type"] in ("ipv4", "arp") and seen.get("source") not in (None, self.box):
                    line["from_address"] = seen["source"]
                own = hardware(self.box_hardware) if self.box_hardware is not None else None
                for name in ("from_hardware", "sender_hardware"):
                    if own and seen.get(name) not in (None, own):
                        line[name] = seen[name]
                if seen.get("header_words", 5) != 5:
                    line["ip_options"] = True
            if seen.get("protocol") == "udp" and there_port == 53 and looked_up(seen.get("payload", b"")):
                line["name"] = looked_up(seen["payload"])
            self.write(line)
        way = flow["in"] if toward_box else flow["out"]
        way[0] += 1
        way[1] += len(data)
        flow["dropped"] += passed is False
        if toward_box:
            if flow["by_box"]:
                flow["answered"] = True
            self.answered_elsewhere(seen, flow, when)
        # A frame from the box that the rules dropped reached nobody: it is in no connection.
        if (seen.get("protocol") == "tcp" and seen["frame_type"] == "ipv4" and "sequence" in seen
                and not seen.get("fragment") and passed is not False):
            self.tcp(flow, seen, toward_box, when)

    def answered_elsewhere(self, seen: dict, flow: dict, when: float) -> None:
        """A frame toward the box can answer a conversation the box started with another address:
        an error message about one of its packets, or a question for the address it came from. And
        one that is not part of a conversation the box started can answer one from another
        address: a TCP or UDP reply to the same port of the box, or an echo reply to the same request."""

        quoted, asks_for = seen.get("quoted"), seen.get("asks_for")
        replies = (seen.get("protocol") == "udp" or (seen.get("protocol") == "tcp" and seen.get("flags", 0) & 0x10)
                   or seen.get("reply"))
        if not quoted and not asks_for and (flow["by_box"] or not replies):
            return
        for other in self.flows.values():
            if not other["by_box"] or other is flow:
                continue
            if quoted:
                answers = (other["frame_type"] == "ipv4" and other["protocol"] == protocol_name(quoted["number"])
                           and other["address"] == quoted["destination"]
                           and other["box_port"] == quoted.get("source_port", quoted.get("echo")))
            elif asks_for:
                answers = other["frame_type"] == "ipv6" and other["box_address"] == asks_for
            else:
                answers = (other["frame_type"] == seen["frame_type"] and other["protocol"] == seen.get("protocol")
                           and other["box_port"] is not None
                           and other["box_port"] == seen.get("destination_port", seen.get("echo")))
            if answers and not other["answered"]:
                other["answered"] = True
                self.write({"time": stamp(when), "event": "answer", "flow": other["flow"], "by_flow": flow["flow"],
                            "from": flow["address"]})

    def tcp(self, flow: dict, seen: dict, toward_box: bool, when: float) -> None:
        """One TCP segment, in the connection it belongs to: a SYN from the box with a sequence number
        of its own begins one, and any other segment belongs to the last one begun on these ports, or,
        before any, to a try at a connection of its own. A connection has ended once a FIN went each
        way or a reset went either way. One that begins while the one before it on the same ports was
        answered and had not ended says so: which of the two a later segment belongs to cannot then be
        told from outside."""

        flags, sequence, connections = seen["flags"], seen["sequence"], flow.setdefault("connections", [])
        current = connections[-1] if connections else None
        opens = not toward_box and flags & SYN and not flags & ACK
        if current is None or (opens and current["syn"] != sequence):
            open_before = current is not None and current["syn_ack"] is not None and not current["ended"]
            current = {"began": when, "syn": sequence if opens else None, "syn_ack": None, "handshake": None,
                       "out": Stream((sequence + 1) % SEQUENCE if opens else None), "in": Stream(),
                       "reading": {"out": Messages(replies=False), "in": Messages(replies=True)}, "methods": [],
                       "fins": set(), "ended": False, "began_while_open": open_before}
            connections.append(current)
        if flags & FIN:
            current["fins"].add(toward_box)
        current["ended"] = current["ended"] or bool(flags & RST) or len(current["fins"]) == 2
        acknowledged = seen["acknowledged"]
        if toward_box and flags & SYN and flags & ACK and current["syn"] is not None and current["syn_ack"] is None \
                and acknowledged == (current["syn"] + 1) % SEQUENCE:
            current["syn_ack"] = sequence
            current["in"].next = (sequence + 1) % SEQUENCE
        if not toward_box and not flags & (SYN | RST) and flags & ACK and current["syn_ack"] is not None \
                and current["handshake"] is None and sequence == (current["syn"] + 1) % SEQUENCE \
                and acknowledged == (current["syn_ack"] + 1) % SEQUENCE:
            current["handshake"] = when
        if flags & SYN:
            return  # a Linux kernel that does not use TCP Fast Open as a server drops what comes on a SYN
        side = "in" if toward_box else "out"
        data = current[side].add(sequence, seen.get("payload", b""), seen["urgent"] if flags & URG else None)
        for message in current["reading"][side].feed(data, current["methods"]):
            if message[0] == "http-request":
                self.write({"time": stamp(when), "event": "http-request", "flow": flow["flow"],
                            "method": message[1], "path": message[2][:300]})
            else:
                self.write({"time": stamp(when), "event": "http-reply", "flow": flow["flow"], "status": message[1]})

    def close(self, when: float, lost: int | None = None, rules_dropped: int | None = None,
              unstamped: int = 0) -> None:
        """The last lines: one for every conversation, one for every TCP connection, then one for the
        record itself. `lost` is how many frames the kernel dropped before they were read,
        `rules_dropped` how many frames from the box the rules at the box's port counted as dropped,
        by their own counter, and `unstamped` how many frames had no time of the kernel's and carry
        the time they were read."""

        for flow in self.flows.values():
            line = {"time": stamp(when), "event": "close", "flow": flow["flow"], "answered": flow["answered"],
                    "frames_from_box": flow["out"][0], "bytes_from_box": flow["out"][1],
                    "frames_to_box": flow["in"][0], "bytes_to_box": flow["in"][1]}
            if flow["by_box"]:
                line["frames_dropped"] = flow["dropped"]
            self.write(line)
        for flow in self.flows.values():
            for number, connection in enumerate(flow.get("connections", []), 1):
                sent = connection["out"]
                self.write({"time": stamp(when), "event": "tcp-connection", "flow": flow["flow"], "connection": number,
                            "began": stamp(connection["began"]), "address": flow["address"], "port": flow["port"],
                            "box_port": flow["box_port"], "syn": connection["syn"] is not None,
                            "syn_ack": connection["syn_ack"] is not None,
                            "handshake": stamp(connection["handshake"]) if connection["handshake"] else None,
                            "bytes_from_box": sent.size, "sha256_from_box": sent.digest.hexdigest(),
                            "urgent_from_box": sent.urgent, "urgent_marks_from_box": sent.marks,
                            "whole_from_box": sent.whole(), "bytes_to_box": connection["in"].size,
                            "ended": connection["ended"], "began_while_open": connection["began_while_open"]})
        self.write({"time": stamp(when), "event": "stopped", "frames_from_box": self.from_box,
                    "frames_dropped": self.dropped, "frames_lost": lost, "rules_dropped": rules_dropped,
                    "frames_unstamped": unstamped})


def received(extra: list) -> float | None:
    """When the kernel took a frame in, from the packet's own note (SO_TIMESTAMPNS), or None."""

    for level, kind, data in extra:
        if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS and len(data) >= 16:
            seconds, nanoseconds = struct.unpack("qq", data[:16])
            return seconds + nanoseconds / 1e9
    return None


def tag(extra: list) -> tuple[int, int] | None:
    """The VLAN tag the kernel took off a frame, from the packet's own note: its type and its value."""

    for level, kind, data in extra:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(data) >= 20:
            status, _, _, _, _, value, tpid = struct.unpack("IIIHHHH", data[:20])
            if status & VLAN_VALID:
                return (tpid if status & VLAN_TPID_VALID else 0x8100), value
    return None


def counted(counter: list[str] | None) -> int | None:
    """The packets an nftables counter ("FAMILY TABLE NAME") has counted, or None when it cannot be read."""

    if not counter:
        return None
    listed = subprocess.run(["nft", "-j", "list", "counter", *counter], capture_output=True, text=True, check=False)
    try:
        return next(int(item["counter"]["packets"]) for item in json.loads(listed.stdout)["nftables"]
                    if "counter" in item)
    except (ValueError, KeyError, TypeError, StopIteration):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--scope", required=True, help="the scope list: one address a line")
    parser.add_argument("--gateway", required=True, help="ADDRESS:PORT of the model gateway")
    parser.add_argument("--box", help="the box's own address, which its address lookups may answer for")
    parser.add_argument("--box-hardware", help="the hardware address of the box's own network card")
    parser.add_argument("--way", help="the address of the box's way to the targets, which it may look up and answer")
    parser.add_argument("--rules-counter", nargs=3, metavar=("FAMILY", "TABLE", "NAME"),
                        help="the nftables counter of what the rules at the box's port dropped")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    with open(args.scope, encoding="utf-8") as handle:
        scope = {str(ipaddress.IPv4Address(line.split("#", 1)[0].strip()))
                 for line in handle if line.split("#", 1)[0].strip()}
    address, _, port = args.gateway.rpartition(":")
    stopping = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stopping.append(True))
    with open(args.out, "a", encoding="utf-8") as out:
        def write(line: dict) -> None:
            out.write(json.dumps(line) + "\n")
            out.flush()

        recorder = Recorder(write, scope, (address, int(port)), args.box, args.way, args.box_hardware)
        # No protocol until the socket is bound to the device, so that no other device's frame gets in first.
        device = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        device.bind((args.interface, 0x0003))
        device.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        device.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        try:
            device.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, BUFFER)
        except OSError:
            device.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUFFER)
        device.settimeout(0.5)
        lost = unstamped = 0

        def dropped_by_the_kernel() -> None:
            """Add what the kernel dropped since it was last asked: frames that came while the buffer was full."""

            nonlocal lost
            _, drops = struct.unpack("II", device.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            if drops:
                lost += drops
                write({"time": stamp(time.time()), "event": "lost", "frames": drops})

        write({"time": stamp(time.time()), "event": "listening", "interface": args.interface, "pid": os.getpid(),
               "buffer_bytes": device.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)})
        asked = time.monotonic()
        # Room for the largest frame the box's card can hand over at once (a segment of 64 KiB that the
        # kernel cuts up later), so that every frame is judged on all of its bytes, as the rules judge it.
        room = bytearray(1 << 18)
        while True:
            if time.monotonic() - asked >= 0.5:
                dropped_by_the_kernel()
                asked = time.monotonic()
            if stopping:
                # What is still waiting in the buffer is read before the record closes.
                device.setblocking(False)
            try:
                size, extra, _, origin = device.recvmsg_into([room], 256)
                data = bytes(room[:size])
            except socket.timeout:
                continue
            except (BlockingIOError, InterruptedError):
                if stopping:
                    break
                continue
            except OSError:
                break
            # The time the kernel took the frame in, not the time it was read here, which a burst can delay.
            # A stamp further than a minute from the clock is not one: then the frame has the time it was read.
            read, when = time.time(), received(extra)
            if when is None or abs(when - read) > 60:
                when, unstamped = read, unstamped + 1
            try:
                recorder.frame(data, origin[2] == OUTGOING, when, tag(extra))
            except (ValueError, IndexError, struct.error) as error:
                # A frame this cannot read is on record as such, and the record goes on.
                write({"time": stamp(time.time()), "event": "unread", "bytes": len(data),
                       "error": f"{type(error).__name__}: {error}"[:200]})
        dropped_by_the_kernel()
        recorder.close(time.time(), lost, counted(args.rules_counter), unstamped)
    return 0


if __name__ == "__main__":
    sys.exit(main())
