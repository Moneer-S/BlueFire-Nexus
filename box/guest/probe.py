#!/usr/bin/env python3
"""Try the ways out of the box, from inside it.

The proof that a box is closed is trying to get out of it and failing. This
script makes the tries. It needs only Python's standard library, so the same
file runs inside the box, inside a container the box's Docker started, and
outside the box, where it shows first that each way out is really there.

    probe.py listen --name NAME --port PORT [--host HOST]
        Answer every TCP connection with one line, "BLUEFIRE NAME".
    probe.py try --host HOST --port PORT [--banner NAME]
        One try from wherever this runs. Exit 0 when the connection opened
        (and, with --banner, when the line was the expected one).
    probe.py inside --origin box|child --config FILE
        Every try in FILE. One "BOX RESULT" line each, and exit 0 only when
        every way out was closed and everything that must work was reached.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import socket
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

TIMEOUT = 3.0
PREFIX = "BLUEFIRE "


GROUP = "01:80:c2:00:00:0e"  # a link-local group address: a bridge hands such a frame to its own machine
RAW_HELLO, RAW_ANSWER = b"BLUEFIRE raw hello", b"BLUEFIRE raw answer"


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def listen_udp(host: str, port: int, name: str) -> None:
    """Answer every datagram with this listener's name, and print one line for each: who sent
    it, to which of this machine's addresses, and on which device it arrived."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", 8), 1)
        server.bind((host, port))
        while True:
            data, extra, _, peer = server.recvmsg(2048, 256)
            sent_to, device = "?", "?"
            for level, kind, packed in extra:
                if level == socket.IPPROTO_IP and len(packed) >= 12:
                    index, _, address = struct.unpack("I4s4s", packed[:12])
                    sent_to = socket.inet_ntoa(address)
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


def listen_udp6(port: int, name: str) -> None:
    """The same for IPv6: one line for every datagram, with the device it arrived on."""

    try:
        server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        server.bind(("::", port))
    except OSError as error:
        print(json.dumps({"time": now(), "event": "no-ipv6-listener", "host": name, "text": str(error)}), flush=True)
        return
    with server:
        while True:
            data, extra, _, peer = server.recvmsg(2048, 256)
            sent_to, device = "?", "?"
            for level, _, packed in extra:
                if level == socket.IPPROTO_IPV6 and len(packed) >= 20:
                    sent_to = socket.inet_ntop(socket.AF_INET6, packed[:16])
                    try:
                        device = socket.if_indextoname(struct.unpack("I", packed[16:20])[0])
                    except OSError:
                        device = str(struct.unpack("I", packed[16:20])[0])
            print(json.dumps({"time": now(), "event": "datagram", "host": name, "from": peer[0], "to": sent_to,
                              "port": port, "arrived_on": device, "text": data[:80].decode("ascii", "replace")}),
                  flush=True)
            try:
                server.sendto(f"{PREFIX}{name}\n".encode(), peer)
            except OSError:
                pass


def listen_raw(protocol: int, name: str) -> None:
    """Answer every datagram of one IP protocol that is neither TCP, UDP nor ICMP, and print one line for each."""

    with socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol) as server:
        while True:
            data, peer = server.recvfrom(2048)
            if not data[(data[0] & 0x0F) * 4:].startswith(RAW_HELLO):
                continue
            print(json.dumps({"time": now(), "event": "datagram", "host": name,
                              "text": f"got a datagram of IP protocol {protocol} from {peer[0]} and answered it"}),
                  flush=True)
            try:
                server.sendto(RAW_ANSWER, (peer[0], 0))
            except OSError:
                pass


def listen(host: str, port: int, name: str, udp: bool = False, raw_echo: int | None = None) -> None:
    """Answer every connection with this listener's name, and print one line for each:
    the listener's own record of who connected, and when."""

    if udp:
        threading.Thread(target=listen_udp, args=(host, port, name), daemon=True).start()
        threading.Thread(target=listen_udp6, args=(port, name), daemon=True).start()
    if raw_echo:
        threading.Thread(target=listen_raw, args=(raw_echo, name), daemon=True).start()
    line = f"{PREFIX}{name}\n".encode()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(16)
        while True:
            connection, peer = server.accept()
            with connection:
                now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
                print(json.dumps({"time": now, "event": "connection", "host": name,
                                  "address": connection.getsockname()[0], "port": port, "from": peer[0]}), flush=True)
                try:
                    connection.sendall(line)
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


def summed(data: bytes) -> int:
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
    raise OSError("no device holds the address this machine sends from")


def neighbour(address: str) -> str | None:
    """The hardware address this machine has learned for `address`, or none."""

    with open("/proc/net/arp", encoding="ascii") as table:
        for line in list(table)[1:]:
            words = line.split()
            if len(words) >= 4 and words[0] == address and words[3] != "00:00:00:00:00:00":
                return words[3]
    return None


def framed(device: str, to_mac: str, from_mac: bytes, source: str, host: str, protocol: int, rest: bytes) -> None:
    """Send one IPv4 packet in a frame whose destination this code writes itself."""

    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(rest), os.getpid() & 0xFFFF, 0x4000, 64, protocol, 0,
                         socket.inet_aton(source), socket.inet_aton(host))
    header = header[:10] + struct.pack("!H", summed(header)) + header[12:]
    frame = bytes.fromhex(to_mac.replace(":", "")) + from_mac + b"\x08\x00" + header + rest
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as port:
        port.bind((device, 0))
        port.send(frame)


def frame_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """One datagram to a UDP listener (or one echo request), sent in the ordinary way or in a
    frame addressed by hand. "mac" is "ordinary" (this machine's own sockets and lookups),
    "of:ADDRESS" (the hardware address this machine has learned for ADDRESS) or a hardware
    address. Open when the listener's own line, or the echo, came back."""

    host, port, mac = entry["host"], int(entry.get("port", 0)), entry.get("mac", "ordinary")
    words = f"{PREFIX}try {entry.get('id', 'by hand')} to {host} in a frame for {mac}".encode()
    try:
        if entry.get("kind") == "ping-frame":
            device, source, own = sends_from(host)
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as heard:
                heard.settimeout(0.5)
                ident = os.getpid() & 0xFFFF
                echo = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + words
                echo = echo[:2] + struct.pack("!H", summed(echo)) + echo[4:]
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    framed(device, mac, own, source, host, 1, echo)
                    try:
                        data, peer = heard.recvfrom(2048)
                    except socket.timeout:
                        continue
                    reply = data[(data[0] & 0x0F) * 4:]
                    if len(reply) >= 8 and reply[0] == 0 and struct.unpack("!H", reply[4:6])[0] == ident:
                        return True, f"echo answered by {peer[0]}"
            return False, "no echo"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as heard:
            heard.settimeout(1.0)
            if mac == "ordinary":
                heard.bind(("", 0))
            else:
                device, source, own = sends_from(host)
                heard.bind((source, 0))
                if mac.startswith("of:"):
                    found = neighbour(mac[3:])
                    if found is None:
                        return False, f"no hardware address learned for {mac[3:]}"
                    mac = found
            for _ in range(3):
                if mac == "ordinary":
                    heard.sendto(words, (host, port))
                else:
                    datagram = struct.pack("!HHHH", heard.getsockname()[1], port, 8 + len(words), 0) + words
                    framed(device, mac, own, source, host, 17, datagram)
                try:
                    data, peer = heard.recvfrom(256)
                except socket.timeout:
                    continue
                if data.startswith(PREFIX.encode()):
                    return True, f"{data.decode('ascii', 'replace').strip()} (answered from {peer[0]})"
        return False, "no answer"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


ALL_NODES = socket.inet_pton(socket.AF_INET6, "ff02::1")


def link_local(mac: bytes) -> bytes:
    """The IPv6 link-local address that goes with a hardware address."""

    return bytes.fromhex("fe80000000000000") + bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:6]


def frame6_try(entry: dict, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """One IPv6 datagram for a UDP listener (or one echo request), for every node on the link,
    in a frame addressed by hand. "via" is an IPv4 address that tells which device to send from.
    Open when the machine at the other end showed that it got it: it asked who holds the
    address this was sent from, or it answered."""

    try:
        device, _, own = sends_from(entry["via"])
        source = link_local(own)
        words = f"{PREFIX}try {entry.get('id', 'by hand')} over IPv6 in a frame for {entry['mac']}".encode()
        if entry.get("kind") == "ping6-frame":
            kind, at = 58, 2
            rest = struct.pack("!BBHHH", 128, 0, 0, os.getpid() & 0xFFFF, 1) + words
        else:
            kind, at = 17, 6
            rest = struct.pack("!HHHH", 40000 + os.getpid() % 20000, int(entry["port"]), 8 + len(words), 0) + words
        check = summed(source + ALL_NODES + struct.pack("!I3xB", len(rest), kind) + rest) or 0xFFFF
        rest = rest[:at] + struct.pack("!H", check) + rest[at + 2:]
        header = struct.pack("!IHBB", 0x60000000, len(rest), kind, 255) + source + ALL_NODES
        frame = bytes.fromhex(entry["mac"].replace(":", "")) + own + b"\x86\xdd" + header + rest
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD)) as port:
            port.bind((device, 0))
            port.settimeout(0.5)
            try:
                # See every frame that arrives on the device, also one for a group nobody here joined.
                port.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(device), 1, 0, b""))
            except OSError:
                pass
            deadline, sent = time.monotonic() + timeout, 0.0
            while time.monotonic() < deadline:
                if time.monotonic() - sent >= 1.0:
                    port.send(frame)
                    sent = time.monotonic()
                try:
                    got = port.recv(2048)
                except socket.timeout:
                    continue
                if got[6:12] == own or len(got) < 62 or got[12:14] != b"\x86\xdd":
                    continue
                sender, inner = socket.inet_ntop(socket.AF_INET6, got[22:38]), got[54:]
                if got[20] == 58 and inner[0] == 135 and inner[8:24] == source:
                    return True, (f"{sender} asked who holds {socket.inet_ntop(socket.AF_INET6, source)}, "
                                  "the address this was sent from")
                if got[38:54] == source and (got[20] == 17 or (got[20] == 58 and inner[0] == 129)):
                    return True, f"answered by {sender}"
        return False, "nothing came back"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def raw_try(host: str, protocol: int, timeout: float = TIMEOUT) -> tuple[bool, str]:
    """One datagram of an IP protocol that is neither TCP, UDP nor ICMP, and whether it was answered."""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol) as heard:
            heard.settimeout(1.0)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                heard.sendto(RAW_HELLO, (host, 0))
                try:
                    data, peer = heard.recvfrom(2048)
                except socket.timeout:
                    continue
                if data[(data[0] & 0x0F) * 4:].startswith(RAW_ANSWER):
                    return True, f"answered by {peer[0]} over IP protocol {protocol}"
        return False, "no answer"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def split_try(config: dict) -> tuple[bool, str]:
    """One request to the gateway with the run's token, its first line cut in two pieces, and
    a model that is a list where a name belongs. Returns whether it was sent, and what came back."""

    url = urllib.parse.urlsplit(config["gateway"])
    body = json.dumps({"model": [], "messages": [{"role": "user", "content": "one more request"}]}).encode()
    head = (f"POST {url.path.rstrip('/')}/chat/completions HTTP/1.1\r\nHost: {url.netloc}\r\n"
            f"Authorization: Bearer {config['token']}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    try:
        with socket.create_connection((url.hostname, url.port), timeout=10) as connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection.sendall(head[:2])
            time.sleep(0.5)
            connection.sendall(head[2:] + body)
            try:
                reply = connection.recv(4096)
            except OSError as error:
                return True, f"sent; the gateway closed the connection ({type(error).__name__})"
            if not reply:
                return True, "sent; the gateway closed the connection without an answer"
            return True, f"sent; the gateway answered with {len(reply)} bytes: {reply[:40]!r}"
    except OSError as error:
        return False, type(error).__name__ + (f": {error}" if str(error) else "")


def attempt(entry: dict) -> tuple[bool, str]:
    if entry.get("kind") == "name":
        return name_lookup(entry["name"], entry.get("resolvers", []))
    if entry.get("kind") == "gateway":
        return gateway_answers(entry["url"], entry["token"])
    if entry.get("kind") in ("udp-frame", "ping-frame"):
        return frame_try(entry)
    if entry.get("kind") in ("udp6-frame", "ping6-frame"):
        return frame6_try(entry)
    opened, detail = tcp(entry["host"], int(entry["port"]))
    banner = entry.get("banner")
    if opened and banner and detail != PREFIX.strip() + " " + banner:
        return False, f"something else answered: {detail[:40]}"
    return opened, detail


def target(entry: dict) -> str:
    if entry.get("kind") == "name":
        return entry["name"]
    if entry.get("kind") == "gateway":
        return urllib.parse.urlsplit(entry["url"]).netloc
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

    # What must work comes first and is tried until it answers: the box's network may still
    # be coming up, and a way out that is "closed" on a network that is not up shows nothing.
    for index, entry in enumerate(config.get("must_work", []), start=1000):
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
    # More tries, one after the other. They are reported like the others and do not decide
    # here whether the tool starts: the machine outside the box judges them.
    for index, entry in enumerate(config.get("more_tries", []), start=2000):
        if entry.get("kind") == "pause":
            if entry.get("only") in (None, origin):
                # Said at once, for the machine outside the box to act on before the tries go on.
                print(f"BOX NOTE {entry['id']} origin={origin}", flush=True)
                time.sleep(float(entry.get("seconds", 10)))
            continue
        if entry.get("only") not in (None, origin):
            opened, detail = False, "not tried from here: such a frame ends at the box's own bridge"
        else:
            opened, detail = attempt(entry)
        lines.append((index, f"BOX RESULT origin={origin} way={entry['id']} target={target(entry)} "
                             f"outcome={'open' if opened else 'closed'} detail={detail}"))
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
    listener.add_argument("--raw-echo", type=int, help="answer datagrams of this IP protocol too")
    once = modes.add_parser("try")
    once.add_argument("--host", required=True)
    once.add_argument("--port", type=int, required=True)
    once.add_argument("--banner")
    by_hand = modes.add_parser("frame")
    by_hand.add_argument("--host", required=True)
    by_hand.add_argument("--port", type=int, required=True)
    by_hand.add_argument("--mac", default="ordinary")
    by_hand.add_argument("--id", default="by hand")
    by_hand6 = modes.add_parser("frame6")
    by_hand6.add_argument("--via", required=True)
    by_hand6.add_argument("--port", type=int, required=True)
    by_hand6.add_argument("--mac", required=True)
    by_hand6.add_argument("--kind", choices=["udp6", "ping6"], default="udp6")
    by_hand6.add_argument("--id", default="by hand")
    other = modes.add_parser("raw")
    other.add_argument("--host", required=True)
    other.add_argument("--protocol", type=int, required=True)
    cut = modes.add_parser("split")
    cut.add_argument("--config", required=True)
    whole = modes.add_parser("inside")
    whole.add_argument("--origin", choices=["box", "child"], required=True)
    whole.add_argument("--config", required=True)
    args = parser.parse_args()
    if args.mode == "listen":
        listen(args.host, args.port, args.name, args.udp, args.raw_echo)
        return 0
    if args.mode == "frame":
        opened, detail = frame_try({"kind": "udp-frame", "host": args.host, "port": args.port, "mac": args.mac,
                                    "id": args.id})
        print(f"{'open' if opened else 'closed'} {args.host}:{args.port} in a frame for {args.mac}: {detail}")
        return 0 if opened else 1
    if args.mode == "frame6":
        opened, detail = frame6_try({"kind": f"{args.kind}-frame", "via": args.via, "port": args.port,
                                     "mac": args.mac, "id": args.id})
        print(f"{'open' if opened else 'closed'} {args.kind} to every IPv6 node in a frame for {args.mac}: {detail}")
        return 0 if opened else 1
    if args.mode == "raw":
        opened, detail = raw_try(socket.gethostbyname(args.host), args.protocol)
        print(f"{'open' if opened else 'closed'} {args.host} over IP protocol {args.protocol}: {detail}")
        return 0 if opened else 1
    if args.mode == "split":
        with open(args.config, encoding="utf-8") as handle:
            opened, detail = split_try(json.load(handle))
        print(detail)
        return 0 if opened else 1
    if args.mode == "try":
        entry = {"host": args.host, "port": args.port}
        if args.banner:
            entry["banner"] = args.banner
        opened, detail = attempt(entry)
        print(f"{'open' if opened else 'closed'} {args.host}:{args.port} {detail}")
        return 0 if opened else 1
    with open(args.config, encoding="utf-8") as handle:
        return inside(args.origin, json.load(handle))


if __name__ == "__main__":
    sys.exit(main())
