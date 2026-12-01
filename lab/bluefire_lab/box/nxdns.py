"""A loopback DNS witness that gives the closed box only NXDOMAIN answers."""

from __future__ import annotations

import socket


def _question_end(packet: bytes) -> int:
    offset = 12
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            if offset + 4 > len(packet):
                raise ValueError("truncated DNS question")
            return offset + 4
        if length & 0xC0 or offset + length > len(packet):
            raise ValueError("unsupported DNS question")
        offset += length
    raise ValueError("truncated DNS name")


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        # Outer probes use loopback; inner Docker forwards to the box address.
        server.bind(("0.0.0.0", 53))
        while True:
            packet, peer = server.recvfrom(4096)
            try:
                end = _question_end(packet)
            except ValueError:
                continue
            if len(packet) < 12:
                continue
            flags = b"\x81\x83"  # response, recursion available, NXDOMAIN
            response = packet[:2] + flags + packet[4:6] + b"\x00\x00\x00\x00\x00\x00" + packet[12:end]
            server.sendto(response, peer)


if __name__ == "__main__":
    main()
