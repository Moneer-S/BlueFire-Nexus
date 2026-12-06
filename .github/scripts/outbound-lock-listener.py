#!/usr/bin/env python3
"""Record what arrives at the test bed's addresses on the runner.

Each arrival is one line that starts with ARRIVED. It names the listener that
was reached, by its own address and port, and then the peer: a TCP connection
that was set up, a UDP datagram, or an echo request (a ping).
"""

from __future__ import annotations

import argparse
import datetime
import selectors
import signal
import socket

ECHO_REQUEST = {socket.AF_INET: 8, socket.AF_INET6: 128}


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tcp", nargs=2, action="append", default=[], metavar=("ADDRESS", "PORT"))
    parser.add_argument("--udp", nargs=2, action="append", default=[], metavar=("ADDRESS", "PORT"))
    parser.add_argument("--ping", action="append", default=[], metavar="ADDRESS")
    return parser.parse_args()


def bound(kind: int, protocol: int, address: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    listener = socket.socket(family, kind, protocol)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6 and kind != socket.SOCK_RAW:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((address, port))
    listener.setblocking(False)
    return listener


def arrived(place: str, peer: str, note: str = "") -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    print(f"ARRIVED {place} from {peer} at {now:%H:%M:%S.%f}{note}", flush=True)


def tcp_arrival(listener: socket.socket) -> None:
    connection, peer = listener.accept()
    with connection:
        own = connection.getsockname()
        arrived(f"tcp {own[0]} port {own[1]}", f"{peer[0]} port {peer[1]}")
        try:
            connection.sendall(b"outbound lock test bed\n")
        except OSError:
            pass  # A client that reset or closed its connection has still arrived.


def udp_arrival(listener: socket.socket) -> None:
    data, peer = listener.recvfrom(2048)
    own = listener.getsockname()
    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data[:64])
    arrived(f"udp {own[0]} port {own[1]}", f"{peer[0]} port {peer[1]}", f": {text}")


def ping_arrival(listener: socket.socket) -> None:
    packet, peer = listener.recvfrom(2048)
    # A raw IPv4 socket hands over the IP header as well. A raw IPv6 socket does not.
    start = (packet[0] & 0x0F) * 4 if listener.family == socket.AF_INET else 0
    if packet[start] == ECHO_REQUEST[listener.family]:
        arrived(f"ping {listener.getsockname()[0]}", peer[0])


def main() -> int:
    args = arguments()
    selected = selectors.DefaultSelector()
    running = True

    def stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    for address, port in args.tcp:
        listener = bound(socket.SOCK_STREAM, 0, address, int(port))
        listener.listen()
        selected.register(listener, selectors.EVENT_READ, tcp_arrival)
        print(f"LISTEN tcp {address} port {port}", flush=True)
    for address, port in args.udp:
        listener = bound(socket.SOCK_DGRAM, 0, address, int(port))
        selected.register(listener, selectors.EVENT_READ, udp_arrival)
        print(f"LISTEN udp {address} port {port}", flush=True)
    for address in args.ping:
        protocol = socket.IPPROTO_ICMPV6 if ":" in address else socket.IPPROTO_ICMP
        listener = bound(socket.SOCK_RAW, protocol, address, 0)
        selected.register(listener, selectors.EVENT_READ, ping_arrival)
        print(f"LISTEN ping {address}", flush=True)

    try:
        while running:
            for key, _events in selected.select(timeout=0.5):
                try:
                    key.data(key.fileobj)
                except OSError as error:
                    # One arrival that goes wrong, such as a connection reset
                    # before it was accepted, must not end the record.
                    print(f"NOTE {error}", flush=True)
    finally:
        for key in list(selected.get_map().values()):
            selected.unregister(key.fileobj)
            key.fileobj.close()
        selected.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
