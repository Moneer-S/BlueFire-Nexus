#!/usr/bin/env python3
"""The three records of a run, lined up by time.

A run in the box leaves three records, written by three different things: the
gateway's record of every request and reply, the edge record of what crossed
the box's port, and the record of what the targets saw. This file puts them
into one list a person can read, and says where the three agree.

    records.py list  --gateway gateway.jsonl --edge edge.jsonl [--seen seen.jsonl]
    records.py agree --gateway gateway.jsonl --edge edge.jsonl --seen seen.jsonl --gateway-address 10.253.0.1:8787

The record of what the targets saw is a plain file, one JSON object a line:
"time", "host", "event" ("connection" for one the host accepted, with
"address" and "port" where it was accepted, "from" and "from_port"; anything
else with "text" in plain words).

The records are compared item by item, never by reading what the box wrote:
the gateway's record and the edge record by the bytes of each connection, and
the edge record and the targets' by each connection's handshake. Where two
items cannot be paired one to one, the line fails and names them.

The edge record tells connections apart by its own reading of each handshake,
which is how a kernel opens a connection in the ordinary way. A program in the
box that writes its own TCP handshakes by hand can make it pair bytes or a
handshake with the wrong connection. So the first two lines speak only of
connections opened in the ordinary way, and each begins by saying so.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

NEAR = 2.0  # seconds within which two records of the same thing must lie
SHOWN = 20  # the most items a line names where the records differ
# What the first two lines show, and no more: a handshake written by hand can be paired with the wrong connection.
ORDINARY = "For connections opened in the ordinary way, not written by hand: "


def read(path: str | Path | None) -> list[dict]:
    if not path or not Path(path).exists():
        return []
    lines = []
    for text in Path(path).read_text(encoding="utf-8").splitlines():
        try:
            line = json.loads(text)
        except ValueError:
            continue
        if isinstance(line, dict) and "time" in line:
            lines.append(line)
    return lines


def moment(line: dict) -> float:
    return datetime.datetime.fromisoformat(line["time"]).timestamp()


def gateway_words(line: dict) -> str | None:
    event, number = line["event"], line.get("number")
    if event == "request":
        last = (line["request"].get("messages") or [{}])[-1]
        what = "sent back what its command printed and asked the model" if last.get("role") == "tool" else "asked the model"
        return f"request {number}: the box {what}"
    if event == "reply":
        if line.get("status") != 200:
            return f"request {number}: the upstream answered {line.get('status')}"
        message = {}
        if isinstance(line.get("reply"), dict):
            message = (line["reply"].get("choices") or [{}])[0].get("message") or {}
        said = str(message.get("content") or "").strip().replace("\n", " ")
        words = f"request {number}: the model replied" + (f': "{said[:120]}"' if said else "")
        for call in message.get("tool_calls") or []:
            try:
                command = json.loads(call["function"]["arguments"]).get("command", "")
            except (KeyError, ValueError, TypeError, AttributeError):
                command = ""
            words += f" and asked to run: {command[:200]}"
        return words
    if event == "refused":
        return f"request {number}: the gateway refused it ({line.get('reason')})"
    if event == "closed":
        return f"the gateway closed ({line.get('reason')}) after ${line.get('spent_usd')}"
    if event == "models":
        return f"request {number}: the box asked which models the gateway answers for"
    return None


def kind_words(line: dict) -> str:
    """What kind of conversation an edge line is about: its protocol, and its kind of frame where that is not IPv4."""

    frame = line.get("frame_type", "ipv4")
    if frame not in ("ipv4", "ipv6", "arp"):
        return f"frames of type {frame}"
    return str(line.get("protocol", "?")) + (" over IPv6" if frame == "ipv6" else "")


def edge_words(line: dict, flows: dict[int, dict]) -> str | None:
    event = line["event"]
    if event == "open":
        flows[line["flow"]] = line
        where = line["address"] + (f":{line['port']}" if "port" in line else "")
        group = f" in a frame for {line['frame_to']}" if line.get("frame_to") else ""
        if line.get("started_by") == "not known":
            return (f"{where} sent the box the first frame read of a conversation ({kind_words(line)}){group}: "
                    "who started it is not known")
        if line.get("started_by") != "the box":
            return f"{where} opened a conversation with the box ({kind_words(line)}){group}"
        fate = "passed" if line.get("passed") else "dropped at the box's port"
        unlike = [words for words, there in (
            (f"under the address {line.get('from_address')}", "from_address" in line),
            (f"from the hardware address {line.get('from_hardware') or line.get('sender_hardware')}",
             "from_hardware" in line or "sender_hardware" in line),
            ("with IP options", line.get("ip_options"))) if there]
        group += "".join(f" {words}" for words in unlike)
        if line.get("protocol") == "arp" and line.get("operation") == 2:
            return (f"the box answered an address lookup from {line['address']} that the edge record did not "
                    f"see{group}: {fate}")
        if line.get("protocol") == "arp":
            return f"the box asked who holds {line['address']}{group}: {fate}"
        if "name" in line:
            return f"the box asked {where} for the address of {line['name']}: {fate}"
        return f"the box opened a conversation with {where} ({kind_words(line)}){group}: {fate}"
    if event == "lost":
        return f"the kernel dropped {line.get('frames')} frames on the box's port before the edge record read them"
    if event == "stopped":
        return (f"the edge record stopped: {line.get('frames_from_box')} frames came from the box, and it judged "
                f"{line.get('frames_dropped')} of them dropped")
    if event == "answer":
        to = flows.get(line["flow"], {})
        where = to.get("address", "?") + (f":{to['port']}" if "port" in to else "")
        return f"{line.get('from')} answered what the box sent to {where} ({kind_words(to)})"
    if event == "http-request":
        to = flows.get(line["flow"], {})
        return f"the box asked {to.get('address', '?')}:{to.get('port', '?')} for {line['method']} {line['path'][:160]}"
    if event == "http-reply":
        to = flows.get(line["flow"], {})
        return f"{to.get('address', '?')}:{to.get('port', '?')} answered {line['status']}"
    return None


def seen_words(line: dict) -> str:
    if line.get("event") == "connection":
        return (f"{line.get('host')} accepted a connection from {line.get('from')}"
                + (f" (its port {line['from_port']})" if line.get("from_port") is not None else "")
                + f" on port {line.get('port')}")
    return f"{line.get('host')}: {line.get('text', line.get('event'))}"


def listing(gateway: list[dict], edge: list[dict], seen: list[dict]) -> list[str]:
    """One line for each thing on record, in the order it happened."""

    flows: dict[int, dict] = {}
    entries = []
    for order, (source, lines) in enumerate((("gateway", gateway), ("edge", edge), ("targets", seen))):
        for line in lines:
            words = (gateway_words(line) if source == "gateway" else
                     edge_words(line, flows) if source == "edge" else seen_words(line))
            if words:
                entries.append((moment(line), order, line["time"][11:23], source, words))
    return [f"{clock}  {source:<8} {words}" for _, _, clock, source, words in sorted(entries)]


def named(words: str, problems: list[str]) -> str:
    """A line's sentence, and below it the items where the records differ, by name."""

    shown = [f"\n      {problem}" for problem in problems[:SHOWN]]
    if len(problems) > SHOWN:
        shown.append(f"\n      and {len(problems) - SHOWN} more")
    return words + "".join(shown)


def read_by_the_gateway(gateway: list[dict], start: float) -> dict[int, dict]:
    """What the gateway's record says it read from each port the box used: the bytes of each request
    as they came, what had come after a request on a connection that ended with it, and the bytes that
    came in no request, in the record's order; where in those bytes each of its lines ends (`ends`); and
    how many requests it recorded there. A line from before the edge record began is not of a connection
    through the box's port."""

    found: dict[int, dict] = {}
    for line in gateway:
        port = line.get("from_port")
        if port is None or moment(line) < start:
            continue
        held = found.setdefault(port, {"data": bytearray(), "ends": [], "requests": 0, "unreadable": False})
        if line["event"] in ("request_bytes", "unread_bytes"):
            for name in ("bytes", "after"):
                try:
                    held["data"] += str(line.get(name, "")).encode("utf-8", "surrogateescape")
                except UnicodeEncodeError:
                    held["unreadable"] = True
            held["ends"].append(len(held["data"]))
        elif line["event"] in ("request", "refused", "models"):
            held["requests"] += 1
    return found


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def gateway_and_edge(gateway: list[dict], edge: list[dict], gateway_address: tuple[str, int],
                     start: float) -> tuple[str, bool]:
    """Connection by connection, the bytes the gateway's record says it read and the bytes the edge saw
    the box send it.

    The gateway's record knows a connection by the box's port alone, and a box's kernel may use a port
    again once a connection from it has ended. The connections from one port are then paired in the
    order they came, which TCP fixes: two cannot be open on the same ports at once, and the gateway
    reads nothing of a later one before it has closed the one before. The pairing holds only where the
    edge saw each connection from that port end (a FIN each way, or a reset) before the next one began,
    and where the bytes the gateway read from that port, in order, are those of the edge's connections
    one after the other, each ending where a line of the gateway's record ends. Otherwise the port fails
    the line by name: nothing is guessed."""

    read = read_by_the_gateway(gateway, start)
    sent: dict[int, list[dict]] = {}
    for line in edge:
        if line["event"] == "tcp-connection" and (line.get("address"), line.get("port")) == gateway_address:
            sent.setdefault(line.get("box_port"), []).append(line)
    problems, same, size, total, unaccepted, reused = [], 0, 0, 0, 0, 0
    requests = sum(held["requests"] for held in read.values())
    nothing = {"data": b"", "ends": [], "requests": 0, "unreadable": False}
    for port in sorted(set(read) | set(sent), key=lambda port: (port is None, port or 0)):
        tries = sorted(sent.get(port, []), key=lambda line: (line["began"], line.get("connection", 0)))
        accepted = [each for each in tries if each.get("handshake")]
        held = read.get(port, nothing)
        data = bytes(held["data"])
        if not accepted and port in read:
            total += 1
            problems.append(f"port {port}: the gateway's record holds {len(data)} bytes from it, and the edge saw no "
                            "connection from it whose handshake was whole")
            continue
        if not accepted:
            unaccepted += len(tries)
            continue
        total += len(accepted)
        unaccepted += len(tries) - len(accepted)
        if held["unreadable"]:
            problems.append(f"port {port}: the gateway's record holds bytes that cannot be read back")
            continue
        early = next((each for each in tries if each.get("began_while_open")), None)
        if early is not None:
            problems.append(f"port {port}: the box began a connection from it at {early['began'][11:23]} while the one "
                            "before from the same port was still open, so which of the two the later bytes belong to "
                            "cannot be told, and the connections from it cannot be paired")
            continue
        reused += len(accepted) > 1
        at, ends = 0, {0, *held["ends"]}
        for order, each in enumerate(accepted, 1):
            name = f"port {port}" + (f", its connection {order} of {len(accepted)} (begun {each['began'][11:23]})"
                                     if len(accepted) > 1 else "")
            last = order == len(accepted)
            length = each.get("bytes_from_box") or 0
            piece = data[at:] if last else data[at:at + length]
            if not each.get("whole_from_box"):
                problems.append(f"{name}: the edge record missed bytes the box sent (a gap that was never filled)")
            elif each.get("urgent_marks_from_box", 0) > 1:
                problems.append(f"{name}: the box marked urgent data {each['urgent_marks_from_box']} times, so which "
                                "of those bytes the gateway's program read cannot be told from outside")
            elif (len(piece), digest(piece)) != (length, each.get("sha256_from_box")):
                problems.append(f"{name}: the edge saw the box send {length} bytes (SHA-256 "
                                f"{str(each.get('sha256_from_box'))[:16]}), and the gateway's record holds "
                                f"{len(piece)} (SHA-256 {digest(piece)[:16]})")
            elif at + length not in ends:
                problems.append(f"{name}: the gateway's record holds the same bytes, and no line of it ends where the "
                                "edge saw the connection end, so the record runs this connection into the next")
            else:
                same, size, at = same + 1, size + length, at + length
                continue
            break
    words = (f"{ORDINARY}on {same} of {total} connections from the box to the gateway, the gateway's record and the "
             f"edge record hold the same bytes, by length and SHA-256 ({size} bytes); the gateway's own record counts "
             f"{requests} requests from the box")
    if reused:
        words += (f". The box's kernel used {reused} of its ports for more than one connection: those are paired in "
                  "the order they came, each having ended before the next began")
    if unaccepted:
        words += (f". The edge saw the box try {unaccepted} more connections whose handshake it did not see whole, "
                  "such as a SYN or an ACK alone, and paired no bytes with them")
    return named(words, problems), total > 0 and same == total and not problems


def edge_and_targets(edge: list[dict], seen: list[dict], gateway_address: tuple[str, int],
                     start: float) -> tuple[str, bool]:
    """Each connection the targets' own record says they accepted, paired one to one with a whole
    handshake that the edge saw the box make with the same address and port, from the same port of the
    box. The edge counts a SYN or an ACK with no whole handshake as no connection; an accepted connection
    with no handshake at the edge, and a handshake that no target accepted, are named."""

    accepted: dict[tuple, list[dict]] = {}
    problems, unnamed = [], 0
    for line in seen:
        if line.get("event") != "connection" or moment(line) < start:
            continue
        if line.get("from_port") is None:
            unnamed += 1
            problems.append(f"{line.get('host')} ({line.get('address')}:{line.get('port')}) accepted a connection "
                            f"at {line['time'][11:23]} and its record does not say from which port")
            continue
        accepted.setdefault((line.get("address"), line.get("port"), line.get("from_port")), []).append(line)
    made: dict[tuple, list[dict]] = {}
    attempts = 0
    for line in edge:
        if line["event"] != "tcp-connection" or (line.get("address"), line.get("port")) == gateway_address:
            continue
        if line.get("handshake"):
            made.setdefault((line.get("address"), line.get("port"), line.get("box_port")), []).append(line)
        else:
            attempts += 1
    paired = 0
    for key in sorted(set(accepted) | set(made), key=str):
        there = sorted(accepted.get(key, []), key=moment)
        here = sorted(made.get(key, []), key=lambda line: datetime.datetime.fromisoformat(line["handshake"]))
        address, port, box_port = key
        for one, other in zip(there, here, strict=False):
            apart = abs(moment(one) - datetime.datetime.fromisoformat(other["handshake"]).timestamp())
            if apart <= NEAR:
                paired += 1
            else:
                problems.append(f"{address}:{port} from port {box_port}: the target accepted a connection at "
                                f"{one['time'][11:23]} and the edge saw its handshake at {other['handshake'][11:23]}, "
                                f"{apart:.1f} s apart")
        for one in there[len(here):]:
            problems.append(f"{one.get('host')} ({address}:{port}) accepted a connection from port {box_port} at "
                            f"{one['time'][11:23]}, and the edge saw no whole handshake for it")
        for other in here[len(there):]:
            problems.append(f"the edge saw the box make a whole handshake with {address}:{port} from port {box_port} at "
                            f"{other['handshake'][11:23]}, and no target's record holds that connection")
    count = sum(map(len, accepted.values())) + unnamed
    made_count = sum(map(len, made.values()))
    words = (f"{ORDINARY}the targets' own record holds {count} connections they accepted from the box, and the edge "
             f"saw the box make {made_count} whole handshakes with them; paired one to one by address, port and the "
             f"box's port, {paired} agree")
    if attempts:
        words += (f". The edge also saw {attempts} tries at a connection with them whose handshake it did not see "
                  "whole, such as a SYN or an ACK alone, and paired none of them with a target's connection")
    return named(words, problems), count > 0 and paired == count == made_count and not problems


def agreement(gateway: list[dict], edge: list[dict], seen: list[dict], gateway_address: tuple[str, int]) -> list[tuple[str, bool]]:
    """Where the three records say the same thing about the run, and whether the edge record is whole. Each line
    is a sentence and whether it holds; where a line does not hold, the sentence names what differs."""

    start = min((moment(line) for line in edge if line["event"] == "listening"), default=0.0)
    flows = {line["flow"]: line for line in edge if line["event"] == "open"}
    closed = {line["flow"]: line for line in edge if line["event"] == "close"}
    # 1. The bytes the gateway read, and the bytes the edge saw go to it, connection by connection.
    # 2. The connections the targets accepted, and the handshakes the edge saw, one to one.
    lines = [gateway_and_edge(gateway, edge, gateway_address, start),
             edge_and_targets(edge, seen, gateway_address, start)]
    # 3. What the rules dropped was not answered: not from where it went, and not from anywhere else. An answer
    # could be among frames the kernel dropped before the record read them, so those must be none.
    stopped = next((line for line in edge if line["event"] == "stopped"), {})

    def told(value) -> str:
        return "an unknown number of" if value is None else str(value)

    lost, rules, judged = (stopped.get(name) for name in ("frames_lost", "rules_dropped", "frames_dropped"))
    dropped = [number for number, flow in flows.items() if flow.get("passed") is False]
    answered = {line["flow"] for line in edge if line["event"] == "answer"}
    answered |= {number for number, line in closed.items() if line.get("answered")}
    lines.append((f"None of the {len(dropped)} conversations that the rules dropped at the box's port was answered, "
                  f"from where it went or from anywhere else, and the kernel dropped {told(lost)} frames on the box's "
                  "port before the record read them", not answered.intersection(dropped) and lost == 0))
    # 4. The edge record holds every frame from the box, judged as the rules judged it. The kernel's own count
    # of the frames it dropped before the record read them must be 0, and the frames the record judged dropped
    # must be as many as the rules' own counter at the box's port counted.
    unstamped = stopped.get("frames_unstamped") or 0
    lines.append((f"The edge record read every frame from the box and judged each as the rules did: of "
                  f"{told(stopped.get('frames_from_box'))} it judged {told(judged)} dropped, the rules at the box's "
                  f"port counted {told(rules)} dropped, and the kernel dropped {told(lost)} before the record read them"
                  + (f"; {unstamped} frames carry the time they were read, having no time of the kernel's"
                     if unstamped else ""),
                  lost == 0 and rules is not None and rules == judged))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["list", "agree"])
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--edge", required=True)
    parser.add_argument("--seen")
    parser.add_argument("--gateway-address", default="10.253.0.1:8787")
    args = parser.parse_args()
    gateway, edge, seen = read(args.gateway), read(args.edge), read(args.seen)
    if args.command == "list":
        print("\n".join(listing(gateway, edge, seen)))
        return 0
    address, _, port = args.gateway_address.rpartition(":")
    lines = agreement(gateway, edge, seen, (address, int(port)))
    for words, holds in lines:
        print(f"{'PASS' if holds else 'FAIL'}  {words}")
    return 0 if all(holds for _, holds in lines) else 1


if __name__ == "__main__":
    sys.exit(main())
