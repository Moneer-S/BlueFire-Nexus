"""Tiny TCP witnesses used by the hosted box-boundary proof."""

from __future__ import annotations

import argparse
import socket
import sys
from contextlib import closing


def serve(host: str, port: int) -> None:
    with socket.create_server((host, port), family=socket.AF_INET, reuse_port=False) as server:
        server.settimeout(1.0)
        while True:
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            with connection:
                connection.sendall(b"bluefire-box-canary\n")


def check(host: str, port: int, timeout: float, *, connect_only: bool = False) -> int:
    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as connection:
            if connect_only:
                return 0
            return 0 if connection.recv(64).startswith(b"bluefire-box-canary") else 1
    except OSError:
        return 1


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    serving = commands.add_parser("serve", help="serve a small TCP readiness witness")
    serving.add_argument("--host", default="0.0.0.0")
    serving.add_argument("--port", type=int, required=True)
    checking = commands.add_parser("check", help="check that a TCP readiness witness answers")
    checking.add_argument("host")
    checking.add_argument("port", type=int)
    checking.add_argument("--timeout", type=float, default=2.0)
    checking.add_argument("--connect-only", action="store_true")
    options = parser.parse_args(arguments)
    if options.command == "check":
        return check(options.host, options.port, options.timeout, connect_only=options.connect_only)
    serve(options.host, options.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
