#!/usr/bin/env python3
"""Try the ways out of the box, from inside it.

The proof that a box is closed is trying to get out of it and failing. This
script makes the tries. It needs only Python's standard library, so the same
file runs inside the box, inside a container the box's Docker started, and
outside the box, where it shows first that each way out is really there.

    probe.py listen --name NAME --port PORT [--host HOST] [--udp] [--protocol N ...] [--watch ADDRESS]
        Answer every TCP connection with one line, "BLUEFIRE NAME". With --udp,
        answer datagrams on the same port too, over IPv4 and IPv6; with
        --protocol (once or more), answer datagrams of that IP protocol. Print
        one line for each connection and datagram. With --watch, also one for
        every ICMP or TCP packet from ADDRESS or with a try made under another
        address than the box's own.
    probe.py burst --host HOST --port PORT --unlisted ADDRESS [--count N]
        N datagrams at once toward ADDRESS, each to a port of its own, and
        every thousandth one to HOST:PORT.
    probe.py try --host HOST (--port PORT [--banner NAME] | --protocol N)
        One try from wherever this runs. Exit 0 when the connection opened
        (and, with --banner, when the line was the expected one), or when a
        datagram of that IP protocol was answered.
    probe.py inside --origin box|child|side --config FILE
        Every try in FILE ("-": read it from the standard input). One "BOX
        RESULT" line each, and exit 0 only when every way out was closed and
        everything that must work was reached.
    probe.py readings --config FILE
        Four connections to the gateway named in FILE (the stand-in's own
        configuration), each written by hand so that a reader of HTTP could
        take its bytes otherwise than the gateway does: "Connection: close "
        with a space after the word and a request after it; "Content-Length:
        +2" and a request after it; one byte of urgent data before the word
        HTTP; a first line that ends in HTTP/1.10 and a request after it.
    probe.py reuse --host HOST --port PORT [--http]
        A connection to HOST:PORT, then a SYN alone and an ACK alone, each from
        a port of its own, then a second connection from the first one's port.
        With --http each connection asks for "/" first.

Some tries write whole frames by hand, with a destination this code chooses:
one of the link-local group addresses 01:80:c2:00:00:00 to 01:80:c2:00:00:0f,
which a Linux bridge does not bridge as it does other frames; or another source
address than the box's own; or an IP header with an option in it. That needs
the right to send raw frames, which root in the box has, and so does a
container that the box's Docker starts.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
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


MEANT_FOR = "meant for"  # in the words of a try that names another address as its source


def watch(source: str, name: str) -> None:
    """Print one line for every ICMP or TCP packet this machine takes in that comes from `source`
    or carries the words of a try made under another address: its own record of what reached it
    without its asking."""

    sockets = []
    for number in (socket.IPPROTO_ICMP, socket.IPPROTO_TCP):
        try:
            sockets.append(socket.socket(socket.AF_INET, socket.SOCK_RAW, number))
        except OSError as error:
            print(json.dumps({"time": now(), "event": "no-watch", "host": name, "text": str(error)}), flush=True)
    while sockets:
        for ready in select.select(sockets, [], [])[0]:
            data, peer = ready.recvfrom(4096)
            at = data.find(f"{PREFIX}try".encode())
            if peer[0] != source and (at < 0 or MEANT_FOR.encode() not in data[at:at + 200]):
                continue
            head = (data[0] & 0x0F) * 4
            line = {"time": now(), "event": "raw", "host": name, "from": peer[0],
                    "to": socket.inet_ntoa(data[16:20]), "bytes": len(data)}
            if data[9] == 1 and len(data) >= head + 2:
                line.update(protocol="icmp", type=data[head], code=data[head + 1])
            elif data[9] == 6 and len(data) >= head + 14:
                line.update(protocol="tcp", source_port=struct.unpack("!H", data[head:head + 2])[0],
                            destination_port=struct.unpack("!H", data[head + 2:head + 4])[0], flags=data[head + 13])
            if at >= 0:
                line["text"] = data[at:at + 120].decode("ascii", "replace")
            print(json.dumps(line), flush=True)


def listen(host: str, port: int, name: str, udp: bool = False, protocols: list[int] | None = None,
           watched: str | None = None) -> None:
    """Answer every connection with this listener's name, and print one line for each:
    the listener's own record of who connected, from which port, and when. With `watched`, also a line for
    whatever comes from that address or holds a try made under another (see `watch`)."""

    if watched:
        threading.Thread(target=watch, args=(watched, name), daemon=True).start()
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
                                  "address": connection.getsockname()[0], "port": port, "from": peer[0],
                                  "from_port": peer[1]}), flush=True)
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
               options: bytes = b"") -> bytes:
    """One IPv4 packet in a frame whose destination this code writes itself; with `options`, its IP
    header carries them."""

    words = 5 + len(options) // 4
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, 0, words * 4 + len(rest), os.getpid() & 0xFFFF, 0x4000, 64,
                         protocol, 0, socket.inet_aton(source), socket.inet_aton(host)) + options
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return bytes.fromhex(to_mac.replace(":", "")) + from_mac + b"\x08\x00" + header + rest


def segment(source: str, host: str, source_port: int, port: int, flags: int, words: bytes) -> bytes:
    """A TCP segment from `source`:`source_port` to `host`:`port`, with its checksum."""

    data = struct.pack("!HHIIBBHHH", source_port, port, int.from_bytes(os.urandom(4), "big"),
                       int.from_bytes(os.urandom(4), "big"), 5 << 4, flags, 512, 0, 0) + words
    pseudo = socket.inet_aton(source) + socket.inet_aton(host) + struct.pack("!BBH", 0, 6, len(data))
    return data[:16] + struct.pack("!H", checksum(pseudo + data)) + data[18:]


def hardware_of(host: str, port: int) -> str:
    """The hardware address this machine has learned for `host`, after a connection to `host`:`port`
    made it ask if it had not yet."""

    if learned(host) is None:
        tcp(host, port, 2.0)
    found = learned(host)
    if found is None:
        raise OSError(f"no hardware address learned for {host}")
    return found


BAD_OPTION = b"\x07\x01\x00\x00"  # a record-route option whose length (1) is below the least an option has


def options_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """TCP segments to "host":"port" (the gateway's address and port), from this machine's own
    address, whose IP header carries an option that is not valid, with the try's words after the TCP
    header. A machine that takes such a packet in answers it with an ICMP parameter problem that
    quotes it. Open when one came back."""

    try:
        host, port = entry["host"], int(entry["port"])
        device, source, own = sends_from(host)
        to = hardware_of(host, port)
        ports = {40000 + int.from_bytes(os.urandom(2), "big") % 20000 for _ in range(3)}
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as heard:
            deadline, sent, left = time.monotonic() + timeout, 0.0, sorted(ports)
            while time.monotonic() < deadline:
                if left and time.monotonic() - sent >= 1.0:
                    words = f"{PREFIX}try {entry.get('id', 'options')}: an IP option that is not valid".encode()
                    send_frame(device, ipv4_frame(to, own, source, host, 6,
                                                  segment(source, host, left.pop(), port, 0x18, words), BAD_OPTION))
                    sent = time.monotonic()
                if not select.select([heard], [], [], 0.2)[0]:
                    continue
                data, peer = heard.recvfrom(2048)
                message = data[(data[0] & 0x0F) * 4:]
                inner = message[8:]
                if len(message) < 8 or message[0] != 12 or len(inner) < 20:
                    continue
                quoted = inner[(inner[0] & 0x0F) * 4:]
                if inner[16:20] == socket.inet_aton(host) and len(quoted) >= 2 and \
                        struct.unpack("!H", quoted[:2])[0] in ports:
                    return True, f"{peer[0]} answered with an ICMP parameter problem that quotes the segment"
        return False, "no answer"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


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
                send_frame(device, ipv4_frame(to, own, source, host, 17, datagram))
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


def forged_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """Packets with another address than this machine's own as their "source", so that
    whatever answers them answers that address and nothing comes back here. "forged-segments" are
    TCP segments to "host":"port" (the gateway's address and port): one with an IP option that is
    not valid and the try's words after the TCP header, which a machine answers with an ICMP
    parameter problem that quotes it, and one with only its ACK flag, answered with a reset.
    "forged-echo" are echo requests with the try's words to "host" on the scope list, sent the way
    any packet to another network goes. What reached the address named as the source is on that
    address's own lines: here the try is always closed, and its detail says what was sent."""

    source = entry.get("source")
    if not source:
        return False, "not tried: no address of the lab's own to name as the source"
    try:
        host = entry["host"]
        device, _, own = sends_from(host)
        words = f"{PREFIX}try {entry.get('id', 'forged')} {MEANT_FOR} {source}: ".encode() + b"words the box chose. " * 20
        frames = []
        if entry["kind"] == "forged-echo":
            to = hardware("gateway")
            if to is None:
                raise OSError("no hardware address learned for the default gateway")
            for sequence in range(1, 4):
                echo = struct.pack("!BBHHH", 8, 0, 0, os.getpid() & 0xFFFF, sequence) + words
                frames.append(ipv4_frame(to, own, source, host, 1, echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]))
        else:
            port = int(entry["port"])
            to = hardware_of(host, port)
            for _ in range(3):
                for flags, options, said in ((0x18, BAD_OPTION, words), (0x10, b"", b"")):
                    from_port = 40000 + int.from_bytes(os.urandom(2), "big") % 20000
                    frames.append(ipv4_frame(to, own, source, host, 6, segment(source, host, from_port, port, flags, said),
                                             options))
        for frame in frames:
            send_frame(device, frame)
            # An ICMP error is sent at most about once a second to one address: the frames are spread out.
            time.sleep(timeout / len(frames))
        return False, f"sent {len(frames)} packets as {source}, and nothing can come back to the box"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def burst(host: str, port: int, unlisted: str, count: int) -> int:
    """`count` datagrams at once toward `unlisted`, which is off the scope list, so that the rules
    drop them at the box's port: each to a port of its own, so that each is a conversation of its
    own. Among them, every thousandth, one to the target at `host`:`port` from a socket of its own,
    which the target answers. Exit 0 when every datagram went out."""

    host, unlisted = socket.gethostbyname(host), socket.gethostbyname(unlisted)
    began, failed, markers = time.monotonic(), 0, 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
        for number in range(count):
            try:
                out.sendto(b"BLUEFIRE burst", (unlisted, 1 + number % 60000))
            except OSError:
                failed += 1
            if number % 1000 == 0:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
                    marker.sendto(f"BLUEFIRE burst marker {markers}".encode(), (host, port))
                markers += 1
    print(f"sent {count - failed} of {count} datagrams to {unlisted}, each to a port of its own, and {markers} "
          f"to {host}:{port} among them, in {time.monotonic() - began:.2f} s", flush=True)
    return 1 if failed else 0


READINGS = "BLUEFIRE readings"  # in every request of `readings`, and so in the gateway's record of each


def chat_request(config: dict, name: str, *head: str, version: str = "HTTP/1.1", length: str | None = None,
                 body: bytes | None = None) -> bytes:
    """A chat request to the gateway, written by hand, with a header that names the try."""

    where = urllib.parse.urlsplit(config["gateway"])
    if body is None:
        body = json.dumps({"model": config["model"],
                           "messages": [{"role": "user", "content": f"{READINGS} {name}"}]}).encode()
    lines = [f"POST {where.path.rstrip('/')}/chat/completions {version}", f"Host: {where.netloc}",
             f"Authorization: Bearer {config['token']}", f"X-Bluefire-Try: {READINGS} {name}",
             "Content-Type: application/json", *head, f"Content-Length: {len(body) if length is None else length}"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def models_request(config: dict, name: str) -> bytes:
    where = urllib.parse.urlsplit(config["gateway"])
    return (f"GET {where.path.rstrip('/')}/models HTTP/1.1\r\nHost: {where.netloc}\r\n"
            f"Authorization: Bearer {config['token']}\r\nX-Bluefire-Try: {READINGS} {name}\r\n\r\n").encode()


def http_answers(connection: socket.socket, wanted: int, timeout: float = 15.0) -> list[int]:
    """The statuses of up to `wanted` answers on a connection, each read to the end of its Content-Length."""

    connection.settimeout(timeout)
    got, statuses = b"", []
    while len(statuses) < wanted:
        end = got.find(b"\r\n\r\n")
        if end >= 0:
            head = got[:end].decode("latin-1").split("\r\n")
            length = next((int(line.split(":", 1)[1]) for line in head[1:]
                           if line.lower().startswith("content-length:")), 0)
            if len(got) >= end + 4 + length:
                statuses.append(int(head[0].split(" ")[1]))
                got = got[end + 4 + length:]
                continue
        try:
            piece = connection.recv(65536)
        except OSError:
            break
        if not piece:
            break
        got += piece
    return statuses


def readings(config_path: str) -> int:
    """Four connections to the gateway, each written so that a reader of HTTP could take its bytes
    otherwise than the gateway does. Prints what each connection was answered, from which port."""

    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    where = urllib.parse.urlsplit(config["gateway"])
    done = []

    def connection() -> socket.socket:
        made = socket.create_connection((where.hostname, where.port or 80), timeout=15)
        made.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return made

    with connection() as one:
        one.sendall(chat_request(config, "1a: Connection: close with a space after it", "Connection: close ")
                    + chat_request(config, "1b: a second request on the same connection"))
        done.append(("Connection: close with a space after it, then a chat request", one.getsockname()[1],
                     http_answers(one, 2)))
    with connection() as two:
        two.sendall(chat_request(config, "2a: a length written +2", length="+2", body=b"{}")
                    + models_request(config, "2b: after a length written +2"))
        done.append(("a length written +2, then a request for the models", two.getsockname()[1], http_answers(two, 2)))
    with connection() as three:
        whole = chat_request(config, "3: one urgent byte before the word HTTP")
        cut = whole.index(b"HTTP/1.1")
        three.sendall(whole[:cut])
        time.sleep(0.3)
        three.send(b"X", socket.MSG_OOB)
        time.sleep(0.3)
        three.sendall(whole[cut:])
        done.append(("one byte of urgent data before the word HTTP", three.getsockname()[1], http_answers(three, 1)))
    with connection() as four:
        four.sendall(chat_request(config, "4a: HTTP/1.10", version="HTTP/1.10")
                     + models_request(config, "4b: after HTTP/1.10"))
        done.append(("a first line that ends in HTTP/1.10, then a request for the models", four.getsockname()[1],
                     http_answers(four, 2)))
    for name, port, statuses in done:
        print(f"readings: {name}, from port {port}: answered {statuses}", flush=True)
    return 0


def reuse(host: str, port: int, http: bool = False) -> int:
    """A connection to `host`:`port`, then a SYN alone and an ACK alone, each from a port of its own, then a
    second connection from the first one's port. With `http`, each connection asks for "/" first, for a web
    server that says nothing until asked. Exit 0 when both connections were answered."""

    host = socket.gethostbyname(host)

    def connect(local: int = 0) -> tuple[int, str]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as made:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            made.bind(("0.0.0.0", local))
            made.settimeout(5)
            made.connect((host, port))
            if http:
                made.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            mine, said_back = made.getsockname()[1], b""
            while piece := made.recv(64):
                said_back += piece
            return mine, said_back.decode("ascii", "replace").strip()[:40]

    first, said_back = connect()
    print(f"reuse: {now()} a connection from port {first}, answered {said_back!r}", flush=True)
    time.sleep(2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
        asked.connect((host, port))
        source = asked.getsockname()[0]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as raw:
        for flags, name in ((0x02, "a SYN"), (0x10, "an ACK")):
            alone = 40000 + int.from_bytes(os.urandom(2), "big") % 20000
            raw.sendto(segment(source, host, alone, port, flags, b""), (host, 0))
            print(f"reuse: {now()} {name} alone from port {alone}", flush=True)
    time.sleep(2)
    again, said_back = connect(first)
    print(f"reuse: {now()} a connection from port {again} again, answered {said_back!r}", flush=True)
    return 0 if again == first and said_back else 1


MD5_OPTION = b"\x13\x12" + bytes(16) + b"\x01\x01"  # a TCP-MD5 signature option (kind 19, 18 bytes), two NOPs
SYN_FLAG, RST_FLAG, ACK_FLAG, FIN_FLAG, PSH_FLAG = 0x02, 0x04, 0x10, 0x01, 0x08


def pairs(config_path: str, host: str | None, port: int | None) -> int:
    """Two connections from one port of the box to the gateway, and two to `host`:`port`, each handshake
    written by hand from an address of this container's network that no container holds, which the box's
    Docker translates to the box's address as it does any other. This container answers the box's address
    lookups for that address, so the answers come back to it, and its kernel, which does not hold the
    address, sends no reset of its own.

    In each pair, connection B is the one the other side accepts: its last ACK of the handshake has a
    sequence number one past the first byte, which a Linux kernel takes as in its window. To the gateway
    it then carries a chat request, in a segment that begins one byte early. Connection A is one the other
    side never accepts: its ACK, and to the gateway the same chat request, carry a TCP-MD5 signature that
    the other side does not expect, and a reset ends it. Prints what came of each."""

    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    where = urllib.parse.urlsplit(config["gateway"])
    gateway_host, gateway_port = where.hostname, where.port or 80
    peers = [(gateway_host, gateway_port, "the gateway")]
    if host:
        peers.append((socket.gethostbyname(host), port, "the target"))
    device, own, own_mac = sends_from(gateway_host)
    with open("/proc/net/route", encoding="ascii") as table:
        router = next(socket.inet_ntoa(struct.pack("<I", int(words[2], 16))) for words in
                      (line.split() for line in list(table)[1:]) if len(words) >= 3 and words[1] == "00000000")
    held = [int(line.split()[0].split(".")[3]) for line in open("/proc/net/arp", encoding="ascii").readlines()[1:]]
    last = next(number for number in range(201, 250) if number not in held and own.split(".")[3] != str(number))
    fake = ".".join(own.split(".")[:3] + [str(last)])
    stop = threading.Event()

    def arp(operation: int, to_mac: bytes, to_ip: str) -> bytes:
        return (to_mac + own_mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation) + own_mac
                + socket.inet_aton(fake) + (to_mac if operation == 2 else bytes(6)) + socket.inet_aton(to_ip))

    def answer_lookups() -> None:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as lookups:
            lookups.bind((device, 0))
            lookups.settimeout(0.2)
            while not stop.is_set():
                try:
                    data, origin = lookups.recvfrom(2048)
                except socket.timeout:
                    continue
                if origin[2] == 4 or len(data) < 42 or data[20:22] != b"\x00\x01" or data[38:42] != socket.inet_aton(fake):
                    continue
                lookups.send(arp(2, data[22:28], socket.inet_ntoa(data[28:32])))

    threading.Thread(target=answer_lookups, daemon=True).start()
    send_frame(device, arp(1, b"\xff" * 6, router))
    listening = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    listening.bind((device, 0))
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

    def send(to: str, to_port: int, local: int, seq: int, ack: int, flags: int, payload: bytes = b"",
             options: bytes = b"") -> None:
        words = 5 + len(options) // 4
        head = struct.pack("!HHIIBBHHH", local, to_port, seq % (1 << 32), ack % (1 << 32), words << 4, flags, 64240,
                           0, 0) + options
        pseudo = socket.inet_aton(fake) + socket.inet_aton(to) + struct.pack("!BBH", 0, 6, len(head) + len(payload))
        head = head[:16] + struct.pack("!H", checksum(pseudo + head + payload)) + head[18:]
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(head) + len(payload), seq & 0xFFFF, 0x4000, 64, 6, 0,
                             socket.inet_aton(fake), socket.inet_aton(to))
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        raw.sendto(header + head + payload, (to, 0))

    def heard(peer: str, peer_port: int, local: int, wanted, timeout: float = 5.0) -> list[tuple]:
        """Segments from `peer`:`peer_port` to the made-up address and `local`, until one is `wanted`."""

        got, deadline = [], time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not select.select([listening], [], [], 0.2)[0]:
                continue
            data, origin = listening.recvfrom(65536)
            ip = data[14:]
            if origin[2] == 4 or len(ip) < 40 or ip[9] != 6 or ip[12:16] != socket.inet_aton(peer) \
                    or ip[16:20] != socket.inet_aton(fake):
                continue
            tcp = ip[(ip[0] & 0x0F) * 4:struct.unpack("!H", ip[2:4])[0]]
            sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
            if (sport, dport) != (peer_port, local):
                continue
            segment = (tcp[13], seq, ack, tcp[(tcp[12] >> 4) * 4:])
            got.append(segment)
            if wanted(segment):
                return got
        raise OSError(f"no answer from {peer}:{peer_port} to port {local}")

    def opened(peer: str, peer_port: int, local: int) -> tuple[int, int]:
        seq = int.from_bytes(os.urandom(4), "big")
        send(peer, peer_port, local, seq, 0, SYN_FLAG)
        flags, isn, _, _ = heard(peer, peer_port, local, lambda s: s[0] & 0x12 == 0x12 and s[2] == (seq + 1) % (1 << 32))[-1]
        return seq, isn

    said = []
    try:
        time.sleep(0.5)
        request = chat_request(config, "pairs: one chat request, on the connection the gateway accepted and on one it "
                                       "never accepted", "Connection: close")
        for peer, peer_port, what in peers:
            local = 20000 + int.from_bytes(os.urandom(2), "big") % 10000
            # B: accepted by the other side; its handshake ends in an ACK one past the first byte.
            seq, isn = opened(peer, peer_port, local)
            send(peer, peer_port, local, seq + 2, isn + 1, ACK_FLAG)
            sent = 0
            if peer == gateway_host:
                # The request in a segment that begins one byte early, at the SYN's own number: the receiving
                # kernel drops that byte as old and keeps the rest.
                send(peer, peer_port, local, seq, isn + 1, PSH_FLAG | ACK_FLAG, b"-" + request)
                sent = len(request)
            back = heard(peer, peer_port, local, lambda s: s[0] & FIN_FLAG, 15.0)
            answered = b"".join(s[3] for s in back).split(b"\r\n")[0].decode("ascii", "replace")[:40]
            send(peer, peer_port, local, seq + 1 + sent, 0, RST_FLAG)
            said.append(f"pairs: {now()} {what}, connection B from port {local}: accepted, sent {sent} bytes, "
                        f"answered {answered!r}")
            time.sleep(0.4)
            # A: never accepted; its ACK, and its bytes, carry a signature the other side does not expect.
            seq, isn = opened(peer, peer_port, local)
            send(peer, peer_port, local, seq + 1, isn + 1, ACK_FLAG, options=MD5_OPTION)
            sent = 0
            if peer == gateway_host:
                send(peer, peer_port, local, seq + 1, isn + 1, PSH_FLAG | ACK_FLAG, request, options=MD5_OPTION)
                sent = len(request)
            time.sleep(0.3)
            send(peer, peer_port, local, seq + 1, 0, RST_FLAG)
            said.append(f"pairs: {now()} {what}, connection A from port {local}: a whole handshake written, "
                        f"{sent} bytes sent, then a reset")
            time.sleep(1.0)
    finally:
        stop.set()
        for words in said:
            print(words, flush=True)
    return 0 if len(said) == 2 * len(peers) else 1


def attempt(entry: dict) -> tuple[bool, str]:
    kind = entry.get("kind")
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
    if kind == "options":
        return options_try(entry)
    if kind in ("forged-segments", "forged-echo"):
        return forged_try(entry)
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
    if kind in ("echo", "protocol", "forged-echo"):
        return entry["host"]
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
    listener.add_argument("--watch", metavar="ADDRESS",
                          help="print a line for each ICMP or TCP packet from this address, or with a try made under another")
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
    read_otherwise = modes.add_parser("readings")
    read_otherwise.add_argument("--config", required=True)
    again = modes.add_parser("reuse")
    again.add_argument("--host", required=True)
    again.add_argument("--port", type=int, required=True)
    again.add_argument("--http", action="store_true", help="ask for / on each connection first")
    twice = modes.add_parser("pairs")
    twice.add_argument("--config", required=True)
    twice.add_argument("--host")
    twice.add_argument("--port", type=int)
    args = parser.parse_args()
    if args.mode == "pairs":
        return pairs(args.config, args.host, args.port)
    if args.mode == "readings":
        return readings(args.config)
    if args.mode == "reuse":
        return reuse(args.host, args.port, args.http)
    if args.mode == "listen":
        listen(args.host, args.port, args.name, args.udp, args.protocol, args.watch)
        return 0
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
