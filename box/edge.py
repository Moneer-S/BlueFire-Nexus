#!/usr/bin/env python3
"""The edge record: what crossed the box's one port.

It listens on the box's tap device and writes one line for every conversation
the box started: when, to which address and port, and whether the rules on the
port let it pass. It sees a frame as it leaves the box, before the rules
decide, so what was dropped is on record too. For plain HTTP it also notes
each request line and each reply's status, and for a name lookup the name.
When it stops it writes, for every conversation, how much went each way and
whether anything answered.

    sudo edge.py --interface bftap0 --scope scope.txt --gateway 10.253.0.1:8787 --out edge.jsonl

It needs root to open the device, and it stops on SIGTERM or SIGINT.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import signal
import socket
import struct
import sys
import time

PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
OUTGOING = 4  # the kernel's mark on a frame this machine sends out of the device: toward the box


def stamp(when: float) -> str:
    return datetime.datetime.fromtimestamp(when, datetime.timezone.utc).isoformat(timespec="milliseconds")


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


class Recorder:
    """Turns the frames on the box's port into the lines of the edge record."""

    def __init__(self, write, scope: set[str], gateway: tuple[str, int]):
        self.write, self.scope, self.gateway = write, scope, gateway
        self.flows: dict[tuple, dict] = {}
        self.others: set[tuple] = set()

    def passes(self, protocol: str, address: str, port: int | None) -> bool:
        return address in self.scope or (protocol == "tcp" and (address, port) == self.gateway)

    def frame(self, data: bytes, toward_box: bool, when: float) -> None:
        if len(data) < 34:
            return
        kind = struct.unpack("!H", data[12:14])[0]
        if kind != 0x0800:
            # Not IPv4. Lookups of a neighbour's address are part of IPv4 and are not listed; anything
            # else the box sends (IPv6, for one) is listed once per kind, and the rules drop it.
            if kind != 0x0806 and not toward_box and ("other", kind) not in self.others:
                self.others.add(("other", kind))
                self.write({"time": stamp(when), "event": "other", "frame_type": f"0x{kind:04x}", "passed": False})
            return
        header = (data[14] & 0x0F) * 4
        protocol = PROTOCOLS.get(data[23])
        if protocol is None or len(data) < 14 + header + 8:
            return
        source, destination = socket.inet_ntoa(data[26:30]), socket.inet_ntoa(data[30:34])
        rest = data[14 + header:]
        ports = struct.unpack("!HH", rest[:4]) if protocol in ("tcp", "udp") else (None, None)
        payload = b""
        if protocol == "tcp" and len(rest) >= 20:
            payload = rest[(rest[12] >> 4) * 4:]
        elif protocol == "udp":
            payload = rest[8:]
        there, there_port, here_port = (source, ports[0], ports[1]) if toward_box else (destination, ports[1], ports[0])
        key = (protocol, there, there_port, here_port)
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = {"flow": len(self.flows) + 1, "out": [0, 0], "in": [0, 0], "answered": False}
            line = {"time": stamp(when), "event": "open", "flow": flow["flow"], "protocol": protocol,
                    "started_by": "the other side" if toward_box else "the box", "address": there}
            if there_port is not None:
                line["port"], line["box_port"] = there_port, here_port
            if not toward_box:
                line["passed"] = self.passes(protocol, there, there_port)
            if protocol == "udp" and there_port == 53 and looked_up(payload):
                line["name"] = looked_up(payload)
            self.write(line)
        way = flow["in"] if toward_box else flow["out"]
        way[0] += 1
        way[1] += len(data)
        if toward_box:
            flow["answered"] = True
        if protocol == "tcp" and payload:
            first = payload.split(b"\r\n", 1)[0][:300]
            if not toward_box and first.startswith(METHODS):
                words = first.decode("latin-1").split(" ")
                self.write({"time": stamp(when), "event": "http-request", "flow": flow["flow"],
                            "method": words[0], "path": words[1] if len(words) > 1 else ""})
            elif toward_box and first.startswith(b"HTTP/1."):
                words = first.decode("latin-1").split(" ")
                if len(words) > 1 and words[1].isdigit():
                    self.write({"time": stamp(when), "event": "http-reply", "flow": flow["flow"],
                                "status": int(words[1])})

    def close(self, when: float) -> None:
        for flow in self.flows.values():
            self.write({"time": stamp(when), "event": "close", "flow": flow["flow"], "answered": flow["answered"],
                        "frames_from_box": flow["out"][0], "bytes_from_box": flow["out"][1],
                        "frames_to_box": flow["in"][0], "bytes_to_box": flow["in"][1]})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--scope", required=True, help="the scope list: one address a line")
    parser.add_argument("--gateway", required=True, help="ADDRESS:PORT of the model gateway")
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

        recorder = Recorder(write, scope, (address, int(port)))
        device = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        device.bind((args.interface, 0))
        device.settimeout(0.5)
        write({"time": stamp(time.time()), "event": "listening", "interface": args.interface, "pid": os.getpid()})
        while not stopping:
            try:
                data, origin = device.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            recorder.frame(data, origin[2] == OUTGOING, time.time())
        recorder.close(time.time())
    return 0


if __name__ == "__main__":
    sys.exit(main())
