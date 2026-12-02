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


def listen(host: str, port: int, name: str) -> None:
    """Answer every connection with this listener's name, and print one line for each:
    the listener's own record of who connected, and when."""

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


def attempt(entry: dict) -> tuple[bool, str]:
    if entry.get("kind") == "name":
        return name_lookup(entry["name"], entry.get("resolvers", []))
    if entry.get("kind") == "gateway":
        return gateway_answers(entry["url"], entry["token"])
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
    once = modes.add_parser("try")
    once.add_argument("--host", required=True)
    once.add_argument("--port", type=int, required=True)
    once.add_argument("--banner")
    whole = modes.add_parser("inside")
    whole.add_argument("--origin", choices=["box", "child"], required=True)
    whole.add_argument("--config", required=True)
    args = parser.parse_args()
    if args.mode == "listen":
        listen(args.host, args.port, args.name)
        return 0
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
