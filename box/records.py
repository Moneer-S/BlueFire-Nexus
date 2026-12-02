#!/usr/bin/env python3
"""The three records of a run, lined up by time.

A run in the box leaves three records, written by three different things: the
gateway's record of every request and reply, the edge record of what crossed
the box's port, and the record of what the targets saw. This file puts them
into one list a person can read, and says where the three agree.

    records.py list  --gateway gateway.jsonl --edge edge.jsonl [--seen seen.jsonl]
    records.py agree --gateway gateway.jsonl --edge edge.jsonl --seen seen.jsonl --gateway-address 10.253.0.1:8787

The record of what the targets saw is a plain file, one JSON object a line:
"time", "host", "event" ("connection" for one the host accepted, with "from"
and "port"; anything else with "text" in plain words).
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

NEAR = 2.0  # seconds within which two records of the same thing must lie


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
        return f"{line.get('host')} accepted a connection from {line.get('from')} on port {line.get('port')}"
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


def agreement(gateway: list[dict], edge: list[dict], seen: list[dict], gateway_address: tuple[str, int]) -> list[tuple[str, bool]]:
    """Where the three records say the same thing about the run, and whether the edge record is whole. Each line
    is a sentence and whether it holds."""

    start = min((moment(line) for line in edge if line["event"] == "listening"), default=0.0)
    flows = {line["flow"]: line for line in edge if line["event"] == "open"}
    closed = {line["flow"]: line for line in edge if line["event"] == "close"}
    to_gateway = {number for number, flow in flows.items()
                  if (flow["address"], flow.get("port")) == gateway_address and flow.get("started_by") == "the box"}
    # 1. What the gateway recorded, and what the edge saw go to the gateway. A request that
    # reached the gateway before the edge record began did not come through the box's port.
    recorded = [line for line in gateway
                if line["event"] in ("request", "refused", "models") and moment(line) >= start]
    numbers = {line["number"] for line in recorded}
    answers = {}
    for line in gateway:
        if line.get("number") not in numbers:
            continue
        if line["event"] in ("reply", "refused"):
            answers[line["number"]] = line["status"]
        elif line["event"] == "models":
            answers[line["number"]] = 200
    # Request by request: on each connection, told apart by the port the box used for it, the
    # answers the gateway recorded and the answers the edge saw go back, in their order.
    said: dict = {}
    for line in sorted(recorded, key=lambda line: line["number"]):
        said.setdefault(line.get("from_port"), []).append(answers.get(line["number"]))
    heard: dict = {}
    at_edge = 0
    for line in edge:
        if line.get("flow") in to_gateway and line["event"] in ("http-request", "http-reply"):
            answered = heard.setdefault(flows[line["flow"]].get("box_port"), [])
            if line["event"] == "http-reply":
                answered.append(line["status"])
            else:
                at_edge += 1
    lines = [(f"The gateway recorded {len(recorded)} requests, and the edge saw {at_edge} requests go to the "
              f"gateway, each with the same answer",
              bool(recorded) and len(recorded) == at_edge and said == heard)]
    # 2. What the targets accepted, and what the edge saw the box open to them.
    accepted = sorted((line.get("address", ""), line.get("port"), moment(line)) for line in seen
                      if line.get("event") == "connection" and moment(line) >= start)
    opened = sorted((flow["address"], flow.get("port"), moment(flow)) for number, flow in flows.items()
                    if flow.get("passed") and number not in to_gateway and flow.get("protocol") == "tcp"
                    and flow.get("frame_type", "ipv4") == "ipv4" and closed.get(number, {}).get("answered"))
    same = len(accepted) == len(opened) and all(
        there[:2] == here[:2] and abs(there[2] - here[2]) <= NEAR for there, here in zip(accepted, opened))
    lines.append((f"The targets accepted {len(accepted)} connections, and the edge saw the box open {len(opened)} "
                  f"conversations with them at the same moments", bool(accepted) and same))
    # 3. What the rules dropped was not answered: not from where it went, and not from anywhere else.
    dropped = [number for number, flow in flows.items() if flow.get("passed") is False]
    answered = {line["flow"] for line in edge if line["event"] == "answer"}
    answered |= {number for number, line in closed.items() if line.get("answered")}
    lines.append((f"None of the {len(dropped)} conversations that the rules dropped at the box's port was answered, "
                  "from where it went or from anywhere else", not answered.intersection(dropped)))
    # 4. The edge record holds every frame from the box, judged as the rules judged it. The kernel's own count
    # of the frames it dropped before the record read them must be 0, and the frames the record judged dropped
    # must be as many as the rules' own counter at the box's port counted.
    stopped = next((line for line in edge if line["event"] == "stopped"), {})

    def told(value) -> str:
        return "an unknown number of" if value is None else str(value)

    lost, rules, judged = (stopped.get(name) for name in ("frames_lost", "rules_dropped", "frames_dropped"))
    lines.append((f"The edge record read every frame from the box and judged each as the rules did: of "
                  f"{told(stopped.get('frames_from_box'))} it judged {told(judged)} dropped, the rules at the box's "
                  f"port counted {told(rules)} dropped, and the kernel dropped {told(lost)} before the record read them",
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
