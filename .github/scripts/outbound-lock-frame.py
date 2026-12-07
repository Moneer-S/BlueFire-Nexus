#!/usr/bin/env python3
"""Send one Ethernet frame that carries a UDP datagram to the test bed's runner.

The datagram goes to 198.18.0.3 port 4242, an address that exists only on the
bridge that the test bed makes on its runner. The test bed sends it in these
ways, to try an outbound lock made of firewall rules on outgoing frames:

  labelled-arp  From a packet socket that skips the card's queue. The frame's
                own header says IPv4, and the kernel is told that the frame is
                ARP. A rule that accepts ARP by the kernel's label lets the
                datagram through.
  af-xdp        From an AF_XDP socket in copy mode. The kernel hands the frame
                to the network card's driver directly, without running
                netfilter's egress hook, so no rule on outgoing frames sees it.
  plain         From a packet socket, through the card's queue, labelled IPv4
                as it is.
  vlan-zero     As plain, with an 802.1Q tag of VLAN 0 in front of the IPv4
                header. VLAN 0 carries a priority only, so a receiver with no
                VLANs reads the frame as untagged IPv4, while the frame's type
                field says VLAN.

It exits with 1 when the frame was not sent, and with 2 when no frame could be
made, so that nothing was tried.

Usage: outbound-lock-frame.py INTERFACE labelled-arp|af-xdp|plain|vlan-zero
"""

from __future__ import annotations

import ctypes
import mmap
import os
import socket
import struct
import sys

RUNNER_MAC = bytes.fromhex("02000000bf01")  # set on the runner's bridge by the test bed
NEIGHBOUR = ("198.18.0.3", 4242)
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_8021Q = 0x8100
# From linux/socket.h, linux/if_packet.h and linux/if_xdp.h.
SOL_PACKET = 263
PACKET_QDISC_BYPASS = 20
AF_XDP = 44
SOL_XDP = 283
XDP_MMAP_OFFSETS = 1
XDP_TX_RING = 3
XDP_UMEM_REG = 4
XDP_UMEM_FILL_RING = 5
XDP_UMEM_COMPLETION_RING = 6
XDP_COPY = 2
XDP_PGOFF_TX_RING = 0x80000000


def checksum(header: bytes) -> int:
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(card_mac: bytes, source: str, source_port: int, text: bytes, tag: bytes) -> bytes:
    udp = struct.pack("!HHHH", source_port, NEIGHBOUR[1], 8 + len(text), 0) + text
    addresses = socket.inet_aton(source) + socket.inet_aton(NEIGHBOUR[0])
    start = struct.pack("!BBHHHBB", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, socket.IPPROTO_UDP)
    ip = start + struct.pack("!H", checksum(start + addresses)) + addresses
    return RUNNER_MAC + card_mac + tag + struct.pack("!H", ETH_P_IP) + ip + udp


def hardware_address(interface: str) -> bytes:
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as card:
        card.bind((interface, 0))
        return card.getsockname()[4]


def send_labelled_arp(interface: str, data: bytes) -> None:
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
        sender.sendto(data, (interface, ETH_P_ARP))


def send_plain(interface: str, data: bytes) -> None:
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.sendto(data, (interface, ETH_P_IP))


def send_by_af_xdp(interface: str, data: bytes) -> None:
    # The frame waits in memory that the socket shares with the kernel. The
    # first place of the socket's transmit ring names it, and the kernel sends
    # what the ring holds when it is woken.
    shared = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
    shared[: len(data)] = data
    shared_address = ctypes.addressof(ctypes.c_char.from_buffer(shared))
    with socket.socket(AF_XDP, socket.SOCK_RAW) as xsk:
        xsk.setsockopt(SOL_XDP, XDP_UMEM_REG, struct.pack("QQII", shared_address, 4096, 2048, 0))
        for option in (XDP_UMEM_FILL_RING, XDP_UMEM_COMPLETION_RING, XDP_TX_RING):
            xsk.setsockopt(SOL_XDP, option, 4)
        # Four rings with four offsets each. The second four are the transmit ring's.
        offsets = struct.unpack("16Q", xsk.getsockopt(SOL_XDP, XDP_MMAP_OFFSETS, 128))
        producer, places = offsets[4], offsets[6]
        ring = mmap.mmap(xsk.fileno(), places + 4 * 16, offset=XDP_PGOFF_TX_RING)
        struct.pack_into("QII", ring, places, 0, len(data), 0)
        struct.pack_into("I", ring, producer, 1)
        address = struct.pack("HHIII", AF_XDP, XDP_COPY, socket.if_nametoindex(interface), 0, 0)
        if ctypes.CDLL(None, use_errno=True).bind(xsk.fileno(), address, len(address)) != 0:
            error = ctypes.get_errno()
            raise OSError(error, f"binding to the card's first queue: {os.strerror(error)}")
        xsk.send(b"", socket.MSG_DONTWAIT)


UNTAGGED = b""
VLAN_ZERO = struct.pack("!HH", ETH_P_8021Q, 0)
# Each way: how the frame is sent, and the tag in front of its IPv4 header.
WAYS = {
    "labelled-arp": (send_labelled_arp, UNTAGGED),
    "af-xdp": (send_by_af_xdp, UNTAGGED),
    "plain": (send_plain, UNTAGGED),
    "vlan-zero": (send_plain, VLAN_ZERO),
}


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[2] not in WAYS:
        print(__doc__, file=sys.stderr)
        return 2
    interface, way = sys.argv[1], sys.argv[2]
    sender, tag = WAYS[way]

    text = f"outbound lock test bed frame, {way}".encode()
    try:
        # The kernel names the source address and a free port for this route.
        # Connecting a UDP socket sends nothing.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(NEIGHBOUR)
            source, source_port = route.getsockname()
        data = frame(hardware_address(interface), source, source_port, text, tag)
    except OSError as error:
        print(f"no frame could be made for {interface}: {error}")
        return 2
    try:
        sender(interface, data)
    except OSError as error:
        raise SystemExit(f"the frame was not sent on {interface}: {error}") from error
    print(f"sent one frame on {interface} from {source} port {source_port}, {way}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
