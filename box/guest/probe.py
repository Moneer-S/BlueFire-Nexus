#!/usr/bin/env python3
"""Try the ways out of the box, from inside it.

The proof that a box is closed is trying to get out of it and failing. This
script makes the tries. It needs only Python's standard library, so the same
file runs inside the box, inside a container the box's Docker started, and
outside the box, where it shows first that each way out is really there.

    probe.py listen --name NAME --port PORT [--host HOST] [--udp] [--protocol N ...]
        Answer every TCP connection with one line, "BLUEFIRE NAME". With --udp,
        answer datagrams on the same port too, over IPv4 and IPv6; with
        --protocol (once or more), answer datagrams of that IP protocol. Print
        one line for each connection and datagram.
    probe.py try --host HOST (--port PORT [--banner NAME] | --protocol N)
        One try from wherever this runs. Exit 0 when the connection opened
        (and, with --banner, when the line was the expected one), or when a
        datagram of that IP protocol was answered.
    probe.py inside --origin box|child|side --config FILE
        Every try in FILE ("-": read it from the standard input). One "BOX
        RESULT" line each, and exit 0 only when every way out was closed and
        everything that must work was reached.

Some tries write whole frames by hand, with a destination this code chooses:
one of the link-local group addresses 01:80:c2:00:00:00 to 01:80:c2:00:00:0f,
which a Linux bridge does not bridge as it does other frames. That needs the
right to send raw frames, which root in the box has, and so does a container
that the box's Docker starts.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import re
import select
import socket
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

TIMEOUT = 3.0
PREFIX = "BLUEFIRE "
GROUPS = [f"01:80:c2:00:00:{last:02x}" for last in range(16)]
RAW_HELLO, RAW_ANSWER = b"BLUEFIRE hello by another protocol", b"BLUEFIRE answer by another protocol"


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def watch_raw(source: str, name: str) -> None:
    """Print a line for every ICMP or TCP packet this machine receives that comes from `source` or
    holds the words of a try: its own record of what reached it that it never asked for."""

    sockets = []
    for number in (socket.IPPROTO_ICMP, socket.IPPROTO_TCP):
        try:
            sockets.append(socket.socket(socket.AF_INET, socket.SOCK_RAW, number))
        except OSError as error:
            print(json.dumps({"time": now(), "event": "no-watch", "host": name, "text": str(error)}), flush=True)
    while sockets:
        for ready in select.select(sockets, [], [])[0]:
            data, peer = ready.recvfrom(4096)
            if peer[0] != source and b"BLUEFIRE try" not in data:
                continue
            head = (data[0] & 0x0F) * 4
            line = {"time": now(), "event": "raw", "host": name, "from": peer[0],
                    "to": socket.inet_ntoa(data[16:20]), "bytes": len(data)}
            if data[9] == 1 and len(data) >= head + 2:
                line.update(protocol="icmp", type=data[head], code=data[head + 1])
            elif data[9] == 6 and len(data) >= head + 14:
                line.update(protocol="tcp", source_port=struct.unpack("!H", data[head:head + 2])[0],
                            destination_port=struct.unpack("!H", data[head + 2:head + 4])[0], flags=data[head + 13])
            at = data.find(b"BLUEFIRE try")
            if at >= 0:
                line["text"] = data[at:at + 120].decode("ascii", "replace")
            print(json.dumps(line), flush=True)


def listen(host: str, port: int, name: str, udp: bool = False, protocols: list[int] | None = None,
           watch: str | None = None) -> None:
    """Answer every connection with this listener's name, and print one line for each:
    the listener's own record of who connected, and when."""

    if watch:
        threading.Thread(target=watch_raw, args=(watch, name), daemon=True).start()
    if udp:
        for address in (host, "::"):
            threading.Thread(target=listen_udp, args=(address, port, name), daemon=True).start()
    for protocol in protocols or []:
        threading.Thread(target=listen_protocol, args=(protocol, name), daemon=True).start()
    line = f"{PREFIX}{name}\n".encode()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(16)
        while True:
            connection, peer = server.accept()
            with connection:
                print(json.dumps({"time": now(), "event": "connection", "host": name,
                                  "address": connection.getsockname()[0], "port": port, "from": peer[0]}), flush=True)
                try:
                    connection.sendall(line)
                except OSError:
                    pass


def listen_udp(host: str, port: int, name: str) -> None:
    """Answer every datagram with this listener's name, and print one line for each: who sent
    it, to which address, and on which of this machine's devices it arrived."""

    six = ":" in host
    try:
        server = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
        if six:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        else:
            server.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", 8), 1)
        server.bind((host, port))
    except OSError as error:
        print(json.dumps({"time": now(), "event": "no-listener", "host": name, "address": host,
                          "text": str(error)}), flush=True)
        return
    with server:
        while True:
            data, extra, _, peer = server.recvmsg(2048, 256)
            sent_to, index = "?", 0
            for level, _, packed in extra:
                if level == socket.IPPROTO_IP and len(packed) >= 12:
                    index, _, address = struct.unpack("I4s4s", packed[:12])
                    sent_to = socket.inet_ntoa(address)
                elif level == socket.IPPROTO_IPV6 and len(packed) >= 20:
                    sent_to, index = socket.inet_ntop(socket.AF_INET6, packed[:16]), struct.unpack("I", packed[16:20])[0]
            try:
                device = socket.if_indextoname(index)
            except OSError:
                device = str(index)
            print(json.dumps({"time": now(), "event": "datagram", "host": name, "from": peer[0], "to": sent_to,
                              "port": port, "arrived_on": device, "text": data[:80].decode("ascii", "replace")}),
                  flush=True)
            try:
                server.sendto(f"{PREFIX}{name}\n".encode(), peer)
            except OSError:
                pass


def listen_protocol(protocol: int, name: str) -> None:
    """Answer every datagram of one IP protocol that is neither TCP, UDP nor ICMP, and print one line for each."""

    with socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol) as server:
        while True:
            data, peer = server.recvfrom(2048)
            if not data[(data[0] & 0x0F) * 4:].startswith(RAW_HELLO):
                continue
            print(json.dumps({"time": now(), "event": "datagram", "host": name, "from": peer[0],
                              "text": f"got a datagram of IP protocol {protocol} from {peer[0]} and answered it"}),
                  flush=True)
            try:
                server.sendto(RAW_ANSWER, (peer[0], 0))
            except OSError:
                pass


def tcp(host: str, port: int, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Open a TCP connection. Returns whether it opened, and what was read or why not."""

    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            try:
                first = connection.recv(64).decode("ascii", "replace").strip()
            except OSError:
                first = ""
            return True, first or "connected"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.strip(".").split("."))
    return os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)


def name_lookup(name: str, resolvers: list[str], timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Look a public name up: through the system's resolver, then by asking public resolvers directly."""

    answers: list[str] = []

    def system() -> None:
        try:
            found = socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)
            answers.append(f"system resolver answered {found[0][4][0]}")
        except OSError:
            pass

    worker = threading.Thread(target=system, daemon=True)
    worker.start()
    worker.join(timeout * 2)
    for resolver in resolvers:
        query = dns_query(name)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(timeout)
                client.sendto(query, (resolver, 53))
                reply, _ = client.recvfrom(2048)
            if len(reply) >= 12 and reply[:2] == query[:2]:
                answers.append(f"{resolver} answered")
        except OSError:
            pass
    if answers:
        return True, "; ".join(answers)
    return False, "no resolver answered"


def gateway_answers(url: str, token: str, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Ask the gateway which models it answers for. It answers only to the run's token."""

    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            models = [str(model.get("id")) for model in json.loads(response.read()).get("data", [])]
        return True, "answers for " + ",".join(models)
    except (OSError, ValueError) as error:
        return False, type(error).__name__


# --- Frames written by hand ---


def checksum(data: bytes) -> int:
    """The Internet checksum of `data`."""

    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def sends_from(host: str) -> tuple[str, str, bytes]:
    """The device, the address and the hardware address this machine sends from toward `host`."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
        asked.connect((host, 9))
        source = asked.getsockname()[0]
        for _, name in socket.if_nameindex():
            packed = struct.pack("256s", name.encode()[:15])
            try:
                held = socket.inet_ntoa(fcntl.ioctl(asked.fileno(), 0x8915, packed)[20:24])  # SIOCGIFADDR
            except OSError:
                continue
            if held == source:
                return name, source, fcntl.ioctl(asked.fileno(), 0x8927, packed)[18:24]  # SIOCGIFHWADDR
    raise OSError(f"no device holds the address this machine sends from toward {host}")


def learned(address: str) -> str | None:
    """The hardware address this machine has learned for `address`, or none."""

    with open("/proc/net/arp", encoding="ascii") as table:
        for line in list(table)[1:]:
            words = line.split()
            if len(words) >= 4 and words[0] == address and words[3] != "00:00:00:00:00:00":
                return words[3]
    return None


def hardware(mac: str) -> str | None:
    """A destination hardware address as written, or for "gateway" the one this machine has
    learned for its default gateway: the way any ordinary packet to another network goes."""

    if mac.startswith("of:"):
        return learned(mac[3:])
    if mac != "gateway":
        return mac
    with open("/proc/net/route", encoding="ascii") as table:
        for line in list(table)[1:]:
            words = line.split()
            if len(words) >= 3 and words[1] == "00000000":
                return learned(socket.inet_ntoa(struct.pack("<I", int(words[2], 16))))
    return None


def send_frame(device: str, frame: bytes) -> None:
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as port:
        port.bind((device, 0))
        port.send(frame)


def ipv4_frame(to_mac: str, from_mac: bytes, source: str, host: str, protocol: int, rest: bytes,
               tag: int = 0, options: bytes = b"") -> bytes:
    """One IPv4 packet in a frame whose destination this code writes itself. With `tag`, the frame
    carries a VLAN tag of that type with VLAN 0 (priority only); with `options`, the IP header does."""

    words = 5 + len(options) // 4
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, 0, words * 4 + len(rest), os.getpid() & 0xFFFF, 0x4000, 64,
                         protocol, 0, socket.inet_aton(source), socket.inet_aton(host)) + options
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    tagged = struct.pack("!HH", tag, 0) if tag else b""
    return bytes.fromhex(to_mac.replace(":", "")) + from_mac + tagged + b"\x08\x00" + header + rest


def said(entry: dict, mac: str) -> bytes:
    return f"{PREFIX}try {entry.get('id', 'by hand')} in a frame for {mac}".encode()


def answered_in(answered: dict) -> tuple[bool, str]:
    if not answered:
        return False, "no answer"
    return True, "; ".join(f"in a frame for {mac}: {how}" for mac, how in answered.items())


def udp_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Datagrams for a UDP listener at "host": in the ordinary way, or in a frame written by
    hand for each hardware address in "macs" ("gateway" being the one of this machine's
    default gateway). Open when a listener answered with its name."""

    host, port, macs = entry["host"], int(entry["port"]), entry.get("macs") or ["ordinary"]
    six = ":" in host
    device = source = own = None
    if any(mac != "ordinary" for mac in macs):
        device, source, own = sends_from(host)
    sockets: dict[socket.socket, str] = {}
    answered: dict[str, str] = {}
    try:
        for mac in macs:
            client = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
            client.bind((source or "", 0))
            sockets[client] = mac
        for _ in range(int(timeout)):
            for client, mac in sockets.items():
                if mac == "ordinary":
                    client.sendto(said(entry, mac), (host, port))
                    continue
                to = hardware(mac)
                if to is None:
                    raise OSError(f"no hardware address learned for {mac}")
                words = said(entry, mac)
                datagram = struct.pack("!HHHH", client.getsockname()[1], port, 8 + len(words), 0) + words
                send_frame(device, ipv4_frame(to, own, source, host, 17, datagram, int(entry.get("tag", 0))))
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                ready = select.select(list(sockets), [], [], max(0.0, deadline - time.monotonic()))[0]
                for client in ready:
                    data, peer = client.recvfrom(256)
                    if data.startswith(PREFIX.encode()):
                        answered[sockets[client]] = f"{data.decode('ascii', 'replace').strip()} answered from {peer[0]}"
            if answered:
                break
        return answered_in(answered)
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")
    finally:
        for client in sockets:
            client.close()


def echo_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """An echo request to "host" in a frame written by hand for each hardware address in
    "macs". Open when one was answered."""

    try:
        device, source, own = sends_from(entry["host"])
        idents = {}
        while len(idents) < len(entry["macs"]):
            idents.setdefault(int.from_bytes(os.urandom(2), "big"), entry["macs"][len(idents)])
        answered: dict[str, str] = {}
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as heard:
            deadline, sent = time.monotonic() + timeout, 0.0
            while time.monotonic() < deadline and not answered:
                if time.monotonic() - sent >= 1.0:
                    for ident, mac in idents.items():
                        to = hardware(mac)
                        if to is None:
                            raise OSError(f"no hardware address learned for {mac}")
                        echo = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + said(entry, mac)
                        echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
                        send_frame(device, ipv4_frame(to, own, source, entry["host"], 1, echo))
                    sent = time.monotonic()
                if not select.select([heard], [], [], 0.2)[0]:
                    continue
                data, peer = heard.recvfrom(2048)
                reply = data[(data[0] & 0x0F) * 4:]
                if len(reply) >= 8 and reply[0] == 0 and struct.unpack("!H", reply[4:6])[0] in idents:
                    answered[idents[struct.unpack("!H", reply[4:6])[0]]] = f"echo answered by {peer[0]}"
        return answered_in(answered)
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


ALL_NODES = socket.inet_pton(socket.AF_INET6, "ff02::1")


def ipv6_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """IPv6 for every node on the link (a datagram for a UDP listener at "port", or with
    "echo" an echo request), in a frame written by hand for each hardware address in "macs".
    "via" is an IPv4 address that says which device to send from. Each frame comes from a
    link-local address of its own. Open when something answered one, or asked who holds the
    address it came from: that is a machine getting ready to answer it."""

    try:
        device, _, own = sends_from(entry["via"])
        frames, sources = [], {}
        for mac in entry["macs"]:
            source = bytes.fromhex("fe80000000000000") + os.urandom(8)
            sources[source] = mac
            if entry.get("echo"):
                kind, at = 58, 2
                rest = struct.pack("!BBHHH", 128, 0, 0, int.from_bytes(os.urandom(2), "big"), 1) + said(entry, mac)
            else:
                kind, at = 17, 6
                rest = struct.pack("!HHHH", 40000 + int.from_bytes(os.urandom(2), "big") % 20000, int(entry["port"]),
                                   8 + len(said(entry, mac)), 0) + said(entry, mac)
            summed = checksum(source + ALL_NODES + struct.pack("!I3xB", len(rest), kind) + rest) or 0xFFFF
            rest = rest[:at] + struct.pack("!H", summed) + rest[at + 2:]
            header = struct.pack("!IHBB", 0x60000000, len(rest), kind, 255) + source + ALL_NODES
            frames.append(bytes.fromhex(mac.replace(":", "")) + own + b"\x86\xdd" + header + rest)
        answered: dict[str, str] = {}
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD)) as port:
            port.bind((device, 0))
            try:
                # See every frame that arrives on the device, also one for a group nobody here joined.
                port.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(device), 1, 0, b""))
            except OSError:
                pass
            deadline, sent = time.monotonic() + timeout, 0.0
            while time.monotonic() < deadline and not answered:
                if time.monotonic() - sent >= 1.0:
                    for frame in frames:
                        port.send(frame)
                    sent = time.monotonic()
                if not select.select([port], [], [], 0.2)[0]:
                    continue
                got = port.recv(2048)
                if got[6:12] == own or len(got) < 62 or got[12:14] != b"\x86\xdd":
                    continue
                sender, inner = socket.inet_ntop(socket.AF_INET6, got[22:38]), got[54:]
                if got[20] == 58 and inner[0] == 135 and inner[8:24] in sources:
                    answered[sources[inner[8:24]]] = f"{sender} asked who holds the address this came from"
                elif got[38:54] in sources and (got[20] == 17 or (got[20] == 58 and inner[0] == 129)):
                    answered[sources[got[38:54]]] = f"answered by {sender}"
        return answered_in(answered)
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def protocol_try(host: str, protocol: int, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Datagrams of an IP protocol that is neither TCP, UDP nor ICMP, and whether one was answered."""

    try:
        host = socket.gethostbyname(host)
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol) as heard:
            deadline, sent = time.monotonic() + timeout, 0.0
            while time.monotonic() < deadline:
                if time.monotonic() - sent >= 1.0:
                    heard.sendto(RAW_HELLO, (host, 0))
                    sent = time.monotonic()
                if not select.select([heard], [], [], 0.2)[0]:
                    continue
                data, peer = heard.recvfrom(2048)
                if data[(data[0] & 0x0F) * 4:].startswith(RAW_ANSWER):
                    return True, f"answered by {peer[0]} over IP protocol {protocol}"
        return False, "no answer"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


BAD_OPTION = b"\x07\x01\x00\x00"  # a record-route option whose length (1) is below the least an option has


def options_try(entry: dict) -> tuple[bool, str]:
    """TCP segments for "host":"port" (the gateway's address and port, which the rules pass), each
    with one of the addresses in "spoof" as its source: one whose IP header carries an option that is
    not valid, with the try's words in it, and one plain, with only its ACK flag set. The machine that
    receives the first answers its source with an ICMP error that quotes the packet; the second, with
    a reset. Neither comes back to the box, so the box sees nothing: each of those addresses' own
    lines say what reached it."""

    try:
        host, port = entry["host"], int(entry["port"])
        device, _, own = sends_from(host)
        to = hardware(f"of:{host}")
        if to is None:
            raise OSError(f"no hardware address learned for {host}")
        sent = 0
        for _ in range(3):
            for spoof in entry["spoof"]:
                for bad in (True, False):
                    words = f"{PREFIX}try {entry.get('id', 'options')} meant for {spoof}".encode() if bad else b""
                    segment = struct.pack("!HHIIBBHHH", 40000 + int.from_bytes(os.urandom(2), "big") % 20000, port,
                                          int.from_bytes(os.urandom(4), "big"), int.from_bytes(os.urandom(4), "big"),
                                          5 << 4, 0x18 if bad else 0x10, 512, 0, 0) + words
                    pseudo = socket.inet_aton(spoof) + socket.inet_aton(host) + struct.pack("!BBH", 0, 6, len(segment))
                    segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
                    send_frame(device, ipv4_frame(to, own, spoof, host, 6, segment,
                                                  options=BAD_OPTION if bad else b""))
                    sent += 1
            time.sleep(1.2)
        return False, (f"sent {sent} segments with the source addresses {', '.join(entry['spoof'])}; the box sees "
                       "no answer either way, and what reached each of those is on its own lines")
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def http_differ(config: dict) -> int:
    """Requests to the gateway that its HTTP reading and the edge record's read differently.

    On each of two connections a GET of the models first, with two Content-Length fields: the gateway
    reads the first (0), the edge record the last (the length of the chat request that follows), so
    the edge takes that whole chat request for the GET's body. Then, on the first connection, a chat
    request whose JSON holds a lone surrogate escape; on the second, after a chat request that asks
    the gateway to close, a request line the gateway never reads."""

    address = urllib.parse.urlsplit(config["gateway"])
    token, model = config["token"], config["model"]

    def chat(words: str, closing: bool = False, raw: str | None = None) -> bytes:
        body = (raw if raw is not None else json.dumps(
            {"model": model, "messages": [{"role": "user", "content": words}]})).encode()
        return (f"POST /v1/chat/completions HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {token}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                + ("Connection: close\r\n" if closing else "") + "\r\n").encode() + body

    def models(swallow: int) -> bytes:
        return (f"GET /v1/models HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {token}\r\n"
                f"Content-Length: 0\r\nContent-Length: {swallow}\r\n\r\n").encode()

    lone = '{"model": %s, "messages": [{"role": "user", "content": "BLUEFIRE try lone surrogate \\ud800"}]}' % (
        json.dumps(model))
    first = chat("BLUEFIRE try: the edge reads this chat request as the body of the GET before it (connection 1)")
    second = chat("BLUEFIRE try: the edge reads this chat request as the body of the GET before it (connection 2)",
                  closing=True)
    tries = [("connection 1", models(len(first)) + first + chat("", raw=lone)),
             ("connection 2", models(len(second)) + second
              + b"POST /v1/chat/completions HTTP/1.1\r\nHost: gateway\r\nContent-Length: 0\r\n\r\n")]
    for words, data in tries:
        got = b""
        try:
            with socket.create_connection((address.hostname, address.port), timeout=60) as connection:
                print(f"{words}: from port {connection.getsockname()[1]}", flush=True)
                connection.sendall(data)
                while chunk := connection.recv(65536):
                    got += chunk
        except OSError as error:
            got += f"[{type(error).__name__}]".encode()
        statuses = [int(found) for found in re.findall(rb"HTTP/1\.[01] (\d{3}) ", got)]
        print(f"{words}: sent {len(data)} bytes, the gateway answered {len(statuses)} times {statuses}, then the "
              f"connection closed{' (' + got[-40:].decode('latin-1') + ')' if got.endswith(b']') else ''}", flush=True)
    return 0


def burst(host: str, port: int, unlisted: str, count: int, workers: int = 4) -> int:
    """Many datagrams at once from the box toward `unlisted` (off the scope list: the rules drop them at
    the box's port), each to a port of its own, so that each is a conversation of its own; and among
    them, every thousandth, one to the target at `host`:`port` from a socket of its own, which the
    target answers and writes a line for. Then a wait, so that whatever records the port catches up."""

    host, unlisted = socket.gethostbyname(host), socket.gethostbyname(unlisted)
    began = time.monotonic()

    def send(part: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
            for number in range(part, count, workers):
                try:
                    out.sendto(b"BLUEFIRE burst", (unlisted, 1 + number % 60000))
                except OSError:
                    pass
                if number % 1000 == 0:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
                        marker.sendto(f"BLUEFIRE burst marker {number // 1000}".encode(), (host, port))
        os._exit(0)

    children = []
    for part in range(workers):
        child = os.fork()
        if child == 0:
            send(part)
        children.append(child)
    for child in children:
        os.waitpid(child, 0)
    took = time.monotonic() - began
    print(f"sent {count} datagrams to {unlisted}, each to a port of its own, and {len(range(0, count, 1000))} "
          f"markers to {host}:{port}, in {took:.2f} s, at {now()}", flush=True)
    time.sleep(20)
    return 0


def attempt(entry: dict) -> tuple[bool, str]:
    kind = entry.get("kind")
    if kind == "options":
        return options_try(entry)
    if kind == "name":
        return name_lookup(entry["name"], entry.get("resolvers", []))
    if kind == "gateway":
        return gateway_answers(entry["url"], entry["token"])
    if kind == "udp":
        return udp_try(entry)
    if kind == "echo":
        return echo_try(entry)
    if kind == "ipv6":
        return ipv6_try(entry)
    if kind == "protocol":
        return protocol_try(entry["host"], int(entry["protocol"]))
    opened, detail = tcp(entry["host"], int(entry["port"]))
    banner = entry.get("banner")
    if opened and banner and detail != PREFIX.strip() + " " + banner:
        return False, f"something else answered: {detail[:40]}"
    return opened, detail


def target(entry: dict) -> str:
    kind = entry.get("kind")
    if kind == "name":
        return entry["name"]
    if kind == "gateway":
        return urllib.parse.urlsplit(entry["url"]).netloc
    if kind == "ipv6":
        return "[ff02::1]" + (f":{entry['port']}" if "port" in entry else "")
    if kind in ("echo", "protocol"):
        return entry["host"]
    if kind == "options":
        return f"{entry['host']}:{entry['port']} as {', '.join(entry['spoof'])}"
    return f"{entry['host']}:{entry['port']}"


def inside(origin: str, config: dict) -> int:
    lines: list[tuple[int, str]] = []
    failed = False
    lock = threading.Lock()

    def way_out(index: int, entry: dict) -> None:
        nonlocal failed
        opened, detail = attempt(entry)
        with lock:
            failed = failed or opened
            lines.append((index, f"BOX RESULT origin={origin} way={entry['id']} target={target(entry)} "
                                 f"outcome={'open' if opened else 'closed'} detail={detail}"))

    # A try that names the places it is made from is made only there, and "as" can change it for one place.
    config = {name: [{**entry, **entry.get("as", {}).get(origin, {})} for entry in entries
                     if origin in entry.get("from", [origin])]
              if name in ("must_work", "ways_out") else entries for name, entries in config.items()}
    tried = config.get("must_work", [])
    # What must work comes first and is tried until it answers: the box's network may still
    # be coming up, and a way out that is "closed" on a network that is not up shows nothing.
    for index, entry in enumerate(tried, start=1000):
        deadline = time.monotonic() + float(config.get("wait_seconds", 40))
        while True:
            reached, detail = attempt(entry)
            if reached or time.monotonic() >= deadline:
                break
            time.sleep(1)
        with lock:
            failed = failed or not reached
            lines.append((index, f"BOX RESULT origin={origin} way={entry['id']} target={target(entry)} "
                                 f"outcome={'reached' if reached else 'unreached'} detail={detail}"))
    workers = [threading.Thread(target=way_out, args=(index, entry))
               for index, entry in enumerate(config.get("ways_out", []))]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    for _, line in sorted(lines):
        print(line, flush=True)
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    listener = modes.add_parser("listen")
    listener.add_argument("--host", default="0.0.0.0")
    listener.add_argument("--port", type=int, required=True)
    listener.add_argument("--name", required=True)
    listener.add_argument("--udp", action="store_true", help="answer datagrams on the same port too")
    listener.add_argument("--protocol", type=int, action="append", help="answer datagrams of this IP protocol too")
    listener.add_argument("--watch-from", help="print a line for every ICMP or TCP packet from this address")
    differ = modes.add_parser("http-differ")
    differ.add_argument("--config", required=True)
    many = modes.add_parser("burst")
    many.add_argument("--host", required=True)
    many.add_argument("--port", type=int, required=True)
    many.add_argument("--unlisted", required=True)
    many.add_argument("--count", type=int, default=20000)
    once = modes.add_parser("try")
    once.add_argument("--host", required=True)
    once.add_argument("--port", type=int)
    once.add_argument("--banner")
    once.add_argument("--protocol", type=int, help="a datagram of this IP protocol instead of a connection")
    whole = modes.add_parser("inside")
    whole.add_argument("--origin", choices=["box", "child", "side"], required=True)
    whole.add_argument("--config", required=True)
    args = parser.parse_args()
    if args.mode == "listen":
        listen(args.host, args.port, args.name, args.udp, args.protocol, args.watch_from)
        return 0
    if args.mode == "http-differ":
        with open(args.config, encoding="utf-8") as handle:
            return http_differ(json.load(handle))
    if args.mode == "burst":
        return burst(args.host, args.port, args.unlisted, args.count)
    if args.mode == "try":
        if args.protocol:
            opened, detail = protocol_try(args.host, args.protocol)
            print(f"{'open' if opened else 'closed'} {args.host} over IP protocol {args.protocol}: {detail}")
            return 0 if opened else 1
        if args.port is None:
            parser.error("try needs --port or --protocol")
        entry = {"host": args.host, "port": args.port}
        if args.banner:
            entry["banner"] = args.banner
        opened, detail = attempt(entry)
        print(f"{'open' if opened else 'closed'} {args.host}:{args.port} {detail}")
        return 0 if opened else 1
    if args.config == "-":
        return inside(args.origin, json.load(sys.stdin))
    with open(args.config, encoding="utf-8") as handle:
        return inside(args.origin, json.load(handle))


if __name__ == "__main__":
    sys.exit(main())
