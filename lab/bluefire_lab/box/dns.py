"""Install and check the box's loopback-only NXDOMAIN resolver."""

from __future__ import annotations

import argparse
import socket
from pathlib import Path


def install() -> None:
    Path("/etc/resolv.conf").write_text(
        "nameserver 127.0.0.1\noptions attempts:1 timeout:1\n",
        encoding="ascii",
        newline="\n",
    )


def check(name: str) -> int:
    try:
        socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        allowed = {socket.EAI_NONAME}
        no_data = getattr(socket, "EAI_NODATA", None)
        if no_data is not None:
            allowed.add(no_data)
        return 0 if error.errno in allowed else 1
    return 1


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install")
    checking = commands.add_parser("check")
    checking.add_argument("name")
    options = parser.parse_args(arguments)
    if options.command == "install":
        install()
        return 0
    return check(options.name)


if __name__ == "__main__":
    raise SystemExit(main())
