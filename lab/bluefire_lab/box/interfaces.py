"""Report Linux interface names by IPv4 address without an iproute2 dependency."""

from __future__ import annotations

import fcntl
import json
import os
import socket
import struct

SIOCGIFADDR = 0x8915
IFNAME_BYTES = 15


def ipv4_by_address() -> dict[str, str]:
    """Read assigned IPv4 addresses from the kernel with SIOCGIFADDR."""

    found: dict[str, str] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        for _index, name in socket.if_nameindex():
            request = struct.pack("256s", os.fsencode(name)[:IFNAME_BYTES])
            try:
                response = fcntl.ioctl(control.fileno(), SIOCGIFADDR, request)
            except OSError:
                continue
            address = socket.inet_ntoa(response[20:24])
            if address in found:
                raise RuntimeError(f"duplicate IPv4 address on interfaces: {address}")
            found[address] = name
    if not found:
        raise RuntimeError("no IPv4 interfaces found")
    return found


def main() -> int:
    print(json.dumps(ipv4_by_address(), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
