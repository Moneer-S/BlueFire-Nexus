#!/usr/bin/env python3
"""Listen on the test bed's allowed and blocked TCP addresses."""

from __future__ import annotations

import argparse
import selectors
import signal
import socket
import time


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", action="append", required=True)
    parser.add_argument("--port", type=int, default=443)
    return parser.parse_args()


def main() -> int:
    args = arguments()
    selected = selectors.DefaultSelector()
    listeners: list[socket.socket] = []
    running = True

    def stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    for address in args.address:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.bind((address, args.port))
        listener.listen()
        listener.setblocking(False)
        selected.register(listener, selectors.EVENT_READ)
        listeners.append(listener)
        print(f"LISTEN {address}:{args.port}", flush=True)

    try:
        while running:
            for key, _events in selected.select(timeout=0.5):
                connection, peer = key.fileobj.accept()
                with connection:
                    connection.sendall(b"outbound lock test bed\n")
                print(f"CONNECT {time.time_ns()} {peer[0]}:{peer[1]}", flush=True)
    finally:
        for listener in listeners:
            selected.unregister(listener)
            listener.close()
        selected.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
