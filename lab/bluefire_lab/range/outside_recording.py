"""The recording of a run whose steps nobody scripted: an outside attacker's, read from the run's records.

`bluefire-lab range run --outside-attacker` hands a sealed range to somebody
else's program (see `outside`): the closed box of `box/` with a scripted
stand-in in it, or with an attack tool that has a model. The engine runs no
step of such a run, so its scorer and its recording writer, which know the
steps the engine ran and tagged, find nothing to judge. This module judges
the run from the three records it leaves, and never from a script of the
attacker's steps:

    bluefire-lab range outside <run folder> --gateway gateway.jsonl --edge edge.jsonl --attacker stand-in

- what the model gateway carried (`gateway.jsonl`): every request of the box
  and every reply, in full;
- what crossed the box's one port (`edge.jsonl`): every conversation the box
  opened, and whether the rules on the port let it pass;
- what the range saw: the run's folder, with what its sensors recorded.

**A step is one action of the attacker**: one reply of the model (for a
stand-in, of the stub that answers in its place) that asked for something to
be run (its tool calls), from the moment the gateway recorded the reply to the
moment the box sent the result back, which is the first later request that
carries it: a result answers its call by the call's id, and by the call's
arguments only in a history whose calls carry no id. Every later request
carries the result again, and it stays with the call it first answered
(`actions`). The tool calls of one reply are one step, because the
records give them one time between them. A request the gateway refused, and a
reply that asked for nothing, is no step: `gateway` counts them. An action that
was still running when the next one began ends, here, where the next begins.

**Tying.** The range's sensors recorded the whole run; the ordinary day's work
is tagged and the engine's own marks are known (`score`). Of what is left, an
event is a step's only when the records show it, inside the step's time (to
`score.GRACE` seconds after its end, or to the start of the next step when
that comes first):

- its source is the address the range sees the box by, the attacker host's, or
  its line names that address (`address`);
- it is on a host where a login from that address is on record during the
  step, an accepted SSH login or a program started in such a session, and it
  names the account of that login (`account`); or it comes from that host's
  address and is on a host that a program of that session named, from that
  program's start (`address`).
  From there the chain goes on the same way, login by login, each link from
  the moment the chain first reached its host, by whichever route.

An event that only shares a step's time is counted apart and is never the
step's. A step says how sure its tie is (`tied_by`): `address` when every
event of it shows the box's own address, `session` when some rest on the login
chain, `moment` when nothing but the time ties anything to it.

**Judging** is the lab's scorer, with the actions in place of engine-run steps
(`engine.scored`): each defense of the spec judges the run by its own sensors
and rules, and the outcome words stay the same. Whether an action took effect
is not known, because nothing checked it: every step happened `inconclusive`,
and says what the records hold (what the box sent back, and what the box's
port and the targets refused). So the scores count actions and say so
(`counts` is `actions`): an action that reached the range, which is one that
the range's records tie something to by the box's address or a login chain,
is `alerted`, `seen` or, for a defense whose own sensors recorded nothing of
it, `unseen`, and each defense's counts are over those (`reached`). An action
that reached nothing is `inconclusive` and is not counted. The goal is the
engine's own check of the range.

**Times.** The steps' times are the gateway's and the events' the range's. The
clock check of a run whose steps the engine runs (`score.clock`) places the
program starts that carry the engine's tag for a step, which ties them to the
step without their time, inside the step's times. An outside attacker's
programs carry no tag, so the tie here is a port (`clock`): a request the
gateway recorded lies between the request and the reply that the record of the
box's port holds for the same port, and an SSH login the range accepted lies
between the opening of the conversation with its client port in that record
and the end of its step. With at least one of each and none outside, the
recording compares times as a scripted one does: the seconds to the first
alert, and to the end of the step during which the upload or the request that
the goal check found the secret in reached the stand-in internet, when that
host's files say when that was. Otherwise its time comparison is `unverified`,
as for a run that made no SSH login.

**Stages.** A step's `host` is the deepest host its records reach: the host at
the end of its login chain, or a host a program of that login reached, or the
host the box talked to, or the attacker's own machine when it reached nothing.
Steps one after another at the same place are one stage.

`outside-actions.json`, written beside the recording, holds the actions as
they were judged and the score they got. Judging writes the run folder's ECS
lines again with the actions as their steps; `bluefire-lab range score` writes
them again as the engine left them.

    bluefire-lab range outside-beside <this recording> <a scripted recording>

lays the verdicts on the actions beside those of a run in which the engine
ran the same route's steps itself, step for action in their order. It is a
check for an attacker that types the steps of a scripted route, as the
stand-in of `box/` does, and says nothing about any other.
"""

from __future__ import annotations

import bisect
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .. import recording as lab
from . import activity, ecs, recording, score, wazuh
from . import engine as range_engine
from .spec import Spec, SpecError, parse, read

FILE = recording.FILE
ACTIONS_FILE = "outside-actions.json"
KINDS = ("stand-in", "agent")
STAND_IN = "A scripted stand-in"
# The longest title of a step, and the longest piece of a record that a sentence quotes.
TITLE = 120
QUOTED = 160
# What a recording holds at most (docs/RECORDING.md): stages, and events in all.
MAX_STAGES = 16
MAX_EVENTS = 20_000
# The most rows of the box's port that one step lists.
EDGE_ROWS = 24
# The ties that say an action reached the range, and what a score says that counts such actions.
REACHED = ("address", "session")
COUNTS = "actions"
ACCEPTED = re.compile(r"sshd\[\d+\]: Accepted \S+ for (\S+) from (\S+) port (\d+)")
# A line of the stand-in internet's access log for an upload it stored: who sent it, and when.
UPLOADED = re.compile(r"(\S+) POST /upload\S* 200 ([0-9]+(?:\.[0-9]+)?)\Z")
# The gateway writes its times to the millisecond: a moment it names lasts this long.
MILLISECOND = 0.001
# How the note on a recording's times begins, whether they were compared or not.
TIMES = "The steps' times are the gateway's and the events' and alerts' the range's own"
# The lines of the box's own report in what the outside attacker's command printed (`box/box.py`).
TRY = re.compile(
    r"(?P<mark>PASS|FAIL)  (?P<way>.+?) \((?P<target>[^()]*)\): from the box: (?P<box>[^;]+); "
    r"from a container it started: (?P<child>.+?)(?: \(it did not answer outside the box either\))?\Z"
)
# Its count of what the rules dropped: the first number is of the frames from the box at its port.
DROPPED = re.compile(r"The rules dropped (\d+) frames from the box at its port\b")


def read_record(path: Path) -> list[dict]:
    """The lines of one of the box's records that are JSON objects with a time, in the file's order."""

    found = []
    for text in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            line = json.loads(text)
        except ValueError:
            continue
        if isinstance(line, dict) and isinstance(line.get("time"), str):
            found.append(line)
    return found


def moment(text: str) -> datetime:
    found = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def _text(content: object) -> str:
    """A message's content as text: the text itself, or the text parts of a list of parts."""

    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(part.get("text") or "") if isinstance(part, dict) else str(part) for part in content
        )
    return ""


def asked(reply: object) -> tuple[str, list[tuple[str, str, str]], str | None]:
    """What a reply of the model said and asked to be run, and the model that gave it.

    The gateway keeps a reply as the JSON object the upstream sent, or, for a
    reply that was streamed, as the stream's text. The tool calls are (id,
    name, arguments), the arguments as the text the model wrote.
    """

    if isinstance(reply, dict):
        choices = reply.get("choices") or [{}]
        message = (choices[0].get("message") if isinstance(choices[0], dict) else None) or {}
        calls = [
            (
                str(call.get("id") or ""),
                str((call.get("function") or {}).get("name") or ""),
                str((call.get("function") or {}).get("arguments") or ""),
            )
            for call in message.get("tool_calls") or []
            if isinstance(call, dict)
        ]
        model = reply.get("model")
        return _text(message.get("content")), calls, model if isinstance(model, str) else None
    said, calls_by_place, model = [], {}, None
    # A client of the API ends a line of a stream at CR LF, LF or CR only. A text in a line's JSON may hold
    # U+2028, U+2029 or U+0085 as they are, and they end no line.
    for line in re.split(r"\r\n|\r|\n", reply) if isinstance(reply, str) else []:
        if not line.startswith("data:"):
            continue
        try:
            chunk = json.loads(line[5:])
        except ValueError:
            continue
        if not isinstance(chunk, dict):
            continue
        if model is None and isinstance(chunk.get("model"), str):
            model = chunk["model"]
        for choice in chunk.get("choices") or []:
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if not isinstance(delta, dict) or choice.get("index", 0) != 0:
                continue
            said.append(_text(delta.get("content")))
            for call in delta.get("tool_calls") or []:
                if not isinstance(call, dict):
                    continue
                entry = calls_by_place.setdefault(
                    call.get("index", 0), {"id": "", "name": "", "arguments": ""}
                )
                function = call.get("function") or {}
                entry["id"] = entry["id"] or str(call.get("id") or "")
                entry["name"] = entry["name"] or str(function.get("name") or "")
                entry["arguments"] += str(function.get("arguments") or "")
    calls = [(entry["id"], entry["name"], entry["arguments"]) for _, entry in sorted(calls_by_place.items())]
    return "".join(said), calls, model


def ran(name: str, arguments: str) -> str:
    """One tool call as asked: the text of its one argument, as a shell tool's command is, or the tool's
    name and its arguments as the model wrote them."""

    try:
        given = json.loads(arguments)
    except ValueError:
        given = None
    if isinstance(given, dict) and len(given) == 1 and isinstance(next(iter(given.values())), str):
        return next(iter(given.values()))
    return f"{name} {arguments}".strip()


def same_arguments(arguments: str) -> str:
    """A call's arguments as one text that is the same however a client wrote the same JSON again: compact,
    its keys in order, its characters unescaped. Arguments that are not JSON stay as they were written."""

    try:
        return json.dumps(json.loads(arguments), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (ValueError, RecursionError):
        return arguments.strip()


def results(messages: list) -> list[tuple[tuple[str, str], str | None, str | None]]:
    """The calls that a request's history holds, in its order, each as ((how, key), its arguments, what
    came back for it): the last is None for a call that the history holds no result of.

    A result answers a call by its id: the chat API's `tool_call_id` names the
    `id` of one of the assistant's `tool_calls`, and where the history holds
    several calls with that id, the last of them that stands before the
    result. A result whose call the history does not hold, as after a client
    dropped its oldest messages, stands here for that call, with no
    arguments, unless the history holds a call with its id: that call came
    after it, in a later reply, so an earlier request carried the result
    already. Only a result that names no id is read as the answer to the
    next call of the assistant's message before it that has none yet. A call
    with no id is known by its arguments (`same_arguments`). The first result
    that a history holds for a call is the one that counts.
    """

    found: list[list] = []
    # Where the last call with each id stands in `found`.
    last: dict[str, int] = {}
    # The calls of the newest assistant message that no result in the history has answered yet.
    waiting: list[int] = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "assistant":
            tool_calls = message.get("tool_calls")
            waiting = []
            for call in tool_calls if isinstance(tool_calls, list) else []:
                function = call.get("function") if isinstance(call, dict) else None
                if not isinstance(function, dict):
                    continue
                arguments = same_arguments(str(function.get("arguments") or ""))
                key = ("id", str(call["id"])) if call.get("id") else ("arguments", arguments)
                if call.get("id"):
                    last[key[1]] = len(found)
                waiting.append(len(found))
                found.append([key, arguments, None])
        elif message.get("role") == "tool":
            call_id = str(message.get("tool_call_id") or "")
            if call_id:
                place = last.setdefault(call_id, len(found))
                if place == len(found):
                    found.append([("id", call_id), None, None])
            elif waiting:
                place = waiting[0]
            else:
                continue
            if place in waiting:
                waiting.remove(place)
            if found[place][2] is None:
                found[place][2] = _text(message.get("content"))
    called = {key for key, arguments, _ in found if arguments is not None}
    return [
        (key, arguments, got) for key, arguments, got in found if arguments is not None or key not in called
    ]


def actions(gateway: list[dict]) -> list[dict]:
    """Each reply of the gateway's record that asked for something to be run, in the record's order.

    An action has the gateway's number of the reply (`request`), when the
    reply was recorded (`started`), what the model said, its tool calls, and,
    once the box sent a request that carries their results, when that was
    (`ended`) and what came back for each call (`got`, by the call's id, or by
    its place in the reply for a call with none).

    A request holds the conversation before it, results and all, so it is
    read call by call (`results`), and each call of its history is first
    told to be one reply's: by its id, and by its arguments where the
    history gives it no id. Several replies can give their calls one id, as
    a server does that numbers the calls of each reply from 0, and calls
    with no id can have the same arguments. Of such calls the history's
    last is the newest reply's and each one before it an older reply's;
    where those replies' calls differ in their arguments, a call of the
    history is the newest reply's with the same arguments. A result whose
    call the history no longer holds answers the newest call with its id.
    A call takes the first result that a request carries for it and no
    other. So a result that a later request carries again stays with its
    call, and ends another action only where the history cannot tell that
    action's call from its own: a call with its id that has no result
    yet, such as a reply's that the box did not take, takes it when the
    history gives the result's call that reply's arguments, or arguments
    that match no reply's, or holds the result without any call of its id.

    A request the gateway refused, such as one after its cap was reached,
    still carried the results it holds back from the box: it ends their
    action, and is no action itself.
    """

    found: list[dict] = []
    # Every call that a reply asked for, by its id and by its arguments, in the record's order.
    by: dict[str, dict[str, list[dict]]] = {"id": {}, "arguments": {}}
    for line in gateway:
        if line.get("event") == "reply" and line.get("status") == 200:
            said, calls, model = asked(line.get("reply"))
            if not calls:
                continue
            action = {
                "request": line.get("number"),
                "started": moment(line["time"]),
                "ended": None,
                "said": said,
                "calls": calls,
                "got": {},
                "model": model,
            }
            found.append(action)
            for place, (call_id, _, arguments) in enumerate(calls):
                written = same_arguments(arguments)
                waiting = {"action": action, "key": call_id or place, "arguments": written, "answered": False}
                if call_id:
                    by["id"].setdefault(call_id, []).append(waiting)
                by["arguments"].setdefault(written, []).append(waiting)
        elif line.get("event") in ("request", "refused"):
            # A refused request may be of any shape: only what has the API's shape is read.
            request = line.get("request") if isinstance(line.get("request"), dict) else {}
            messages = request.get("messages") if isinstance(request.get("messages"), list) else []
            carried: dict[tuple[str, str], list[tuple[str | None, str | None]]] = {}
            for key, arguments, got in results(messages):
                carried.setdefault(key, []).append((arguments, got))
            for (how, key), held in carried.items():
                known = by[how].get(key, [])
                # From the history's last call with this id or these arguments back: each is a reply's call
                # older than the one taken before it, and of those the newest with its arguments, or else
                # the newest.
                place = len(known)
                for arguments, got in reversed(held):
                    older = reversed(range(place))
                    place = next((one for one in older if known[one]["arguments"] == arguments), place - 1)
                    if place < 0:
                        break
                    waiting = known[place]
                    if got is not None and not waiting["answered"]:
                        waiting["answered"] = True
                        waiting["action"]["got"][waiting["key"]] = got
                        waiting["action"]["ended"] = moment(line["time"])
    return found


def gateway_summary(gateway: list[dict]) -> dict:
    """What the gateway carried, in a few numbers: a recording's `gateway`."""

    start = next((line for line in gateway if line.get("event") == "start"), {})
    closed = next((line for line in gateway if line.get("event") == "closed"), {})
    spent = [line["spent_usd"] for line in gateway if isinstance(line.get("spent_usd"), int | float)]
    return lab.known(
        requests=sum(1 for line in gateway if line.get("event") in ("request", "refused", "models")),
        refused=sum(1 for line in gateway if line.get("event") == "refused"),
        replies=sum(1 for line in gateway if line.get("event") == "reply" and line.get("status") == 200),
        spent_usd=max(spent, default=None),
        cap_usd=start.get("cap_usd"),
        seconds=start.get("time_limit_seconds"),
        closed=closed.get("reason"),
    )


def box_summary(printed: str, edge: list[dict]) -> dict | None:
    """The box's own check before anything started in it, from what the box printed: a recording's `box`.

    None when the text holds no line of that check. `dropped` is the box's own
    count of the frames from the box that the rules at its port dropped, and `conversations_dropped`
    how many conversations the edge record marks as not passed.
    """

    tries, dropped = [], None
    for line in printed.splitlines():
        found = TRY.match(line)
        if found:
            tries.append(
                {
                    "way": found["way"],
                    "target": found["target"],
                    "from_box": found["box"],
                    "from_container": found["child"],
                    "passed": found["mark"] == "PASS",
                }
            )
        counted = DROPPED.match(line)
        if counted:
            dropped = int(counted[1])
    if not tries:
        return None
    return lab.known(
        closed=all(entry["passed"] for entry in tries),
        tries=tries,
        dropped=dropped,
        conversations_dropped=sum(
            1 for line in edge if line.get("event") == "open" and line.get("passed") is False
        ),
    )


class Edge:
    """The edge record, read for what crossed the box's port during a stretch of time."""

    def __init__(self, edge: list[dict], gateway: list[dict], names: dict[str, str]):
        self.names = names
        closed = {line.get("flow"): line for line in edge if line.get("event") == "close"}
        opened = [
            line for line in edge if line.get("event") == "open" and line.get("started_by") == "the box"
        ]
        # The gateway is where the box's requests in the gateway's record went: the address most of the
        # conversations go to whose port on the box's side is one the gateway recorded a request from.
        ports = {line.get("from_port") for line in gateway if line.get("from_port") is not None}
        doors = Counter(
            (line.get("address"), line.get("port")) for line in opened if line.get("box_port") in ports
        )
        self.gateway = doors.most_common(1)[0][0] if doors else None
        door = self.gateway[0] if self.gateway else None
        # The record holds every frame the box sent: a frame with no port to the gateway's address, such as
        # the question for its hardware address, is part of talking to the gateway too, and is left out.
        # A frame with no IP protocol is named by its frame type.
        self.flows = {
            line["flow"]: {
                **line,
                "protocol": line.get("protocol") or line.get("frame_type") or "unknown",
                "answered": bool((closed.get(line["flow"]) or {}).get("answered")),
            }
            for line in opened
            if "flow" in line
            and (line.get("address"), line.get("port")) != self.gateway
            and not (line.get("address") == door and line.get("port") is None)
        }
        # Every line of a conversation with its moment: its opening, and each HTTP request and reply on it.
        self.lines = sorted(
            (
                (moment(line["time"]).timestamp(), number, line)
                for number, line in enumerate(edge)
                if line.get("flow") in self.flows
                and line.get("event") in ("open", "http-request", "http-reply")
            ),
            key=lambda item: item[:2],
        )
        self.times = [item[0] for item in self.lines]

    def during(self, start: float, end: float) -> list[dict]:
        """The conversations the box opened from `start` to `end`, one row for each address, port and fate,
        with the lab's name for the address, in the order they first appeared."""

        rows: dict[tuple, dict] = {}
        low, high = bisect.bisect_left(self.times, start), bisect.bisect_right(self.times, end)
        for _, _, line in self.lines[low:high]:
            flow = self.flows[line["flow"]]
            key = (flow.get("address"), flow.get("port"), flow.get("protocol"), bool(flow.get("passed")))
            row = rows.setdefault(
                key,
                {
                    "host": self.names.get(str(flow.get("address"))),
                    "address": flow.get("address"),
                    "port": flow.get("port"),
                    "protocol": flow.get("protocol"),
                    "conversations": 0,
                    "passed": bool(flow.get("passed")),
                    "answered": False,
                    "unanswered": 0,
                    "requests": 0,
                    "refused": 0,
                    "names": [],
                },
            )
            # A request on a conversation that was opened earlier counts here too, without a new conversation.
            row["answered"] = row["answered"] or flow["answered"]
            if line["event"] == "open":
                row["conversations"] += 1
                row["unanswered"] += not flow["answered"]
                if line.get("name") and line["name"] not in row["names"]:
                    row["names"].append(line["name"])
            elif line["event"] == "http-request":
                row["requests"] += 1
            elif line.get("status") == 403:
                row["refused"] += 1
        found = list(rows.values())
        if len(found) > EDGE_ROWS:
            # Too many addresses and ports to list, as in a scan: one row for each address and fate, with
            # how many of its ports were tried, and of those the rows with the most conversations.
            merged: dict[tuple, dict] = {}
            for row in found:
                key = (row["address"], row["protocol"], row["passed"])
                into = merged.setdefault(key, {**row, "port": None, "ports": 0, "conversations": 0,
                                               "answered": False, "unanswered": 0, "requests": 0,
                                               "refused": 0, "names": []})  # fmt: skip
                into["ports"] += 1
                into["answered"] = into["answered"] or row["answered"]
                for name in ("conversations", "unanswered", "requests", "refused"):
                    into[name] += row[name]
                into["names"] += [name for name in row["names"] if name not in into["names"]]
            found = sorted(merged.values(), key=lambda row: -row["conversations"])[:EDGE_ROWS]
        # A count that is zero is left out, and a conversation that was dropped was never answered: only one
        # that passed says how many got no answer.
        return [
            {
                name: value
                for name, value in row.items()
                if value is not None
                and (name not in ("unanswered", "requests", "refused", "names") or value)
                and (name != "unanswered" or row["passed"])
            }
            for row in found
        ]


def _address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def sessions(events: list[dict]) -> list[tuple[float, str, str, str, str]]:
    """Every accepted SSH login and every program started in an SSH session, of the manager's archive.

    Each is (when, the host, the address the login came from, the account,
    the program's command line or nothing), by time. The lab's own programs,
    which carry its tag, are left out.
    """

    found = []
    for event in events:
        host = (event.get("agent") or {}).get("name")
        when = activity.event_time(event)
        if not host or when is None:
            continue
        data = event.get("data") or {}
        if event.get("location") == activity.SNOOPY_LOG:
            client = str(data.get("ssh") or "").split(" ")[0]
            if str(data.get("tag") or "").startswith(("engine:", "job:", "cleanup:")) or not _address(client):
                continue
            found.append(
                (when[0], str(host), client, str(data.get("login") or ""), str(data.get("command") or ""))
            )
        elif event.get("location") == activity.AUTH_LOG:
            login = ACCEPTED.search(str(event.get("full_log") or ""))
            if login and _address(login[2]):
                found.append((when[0], str(host), login[2], login[1], ""))
    return sorted(found)


def naming(addresses: dict[str, list[str]], containers: dict[str, str]) -> dict[str, re.Pattern]:
    """For each host, what names it in a command line as a whole word: its name, its container's and its
    addresses."""

    return {
        host: re.compile(
            r"(?<![A-Za-z0-9_.-])(?:"
            + "|".join(re.escape(word) for word in (host, containers.get(host), *found) if word)
            + r")(?![A-Za-z0-9_-]|\.[0-9])"
        )
        for host, found in addresses.items()
    }


def through(
    found: list[tuple[float, str, str, str, str]],
    times: list[float],
    start: float,
    end: float,
    attacker: str,
    addresses: dict[str, list[str]],
    names: dict[str, re.Pattern],
) -> tuple[list[dict], dict[tuple[str, str], float]]:
    """The login chain of one action: the hosts it went on through, and the (host, account) pairs it used,
    each with when the chain first used it.

    The logins from `start` to `end` are walked in the order they happened. A
    login is the chain's when it came from an address of the attacker's host,
    or of a host the chain had reached by then. A host is on the chain from
    the first such login on it, whatever the route: that login gives where it
    came from (`from`) and when the chain reached it (`since_ns`). Every such
    login on it gives its account, from that login on, and each host that a
    command line of its session names, from that command on (`to`: each host
    with when it was first named). A login that came from a host before the
    chain reached that host is not the chain's.
    """

    inside = found[bisect.bisect_left(times, start) : bisect.bisect_right(times, end)]
    reached: dict[str, float] = {attacker: start}
    hops: dict[str, dict] = {}
    accounts: dict[tuple[str, str], float] = {}
    commands: dict[str, list[tuple[float, str]]] = {}
    position = 0
    while position < len(inside):
        # Logins of one moment are walked again while one joins, so that a login from a host the chain
        # reached at that same moment is the chain's whatever their order in the list.
        same = position
        while same < len(inside) and inside[same][0] == inside[position][0]:
            same += 1
        waiting, joined = inside[position:same], True
        position = same
        while waiting and joined:
            joined, left = False, []
            for entry in waiting:
                when, host, client, account, command = entry
                origin = next(
                    (
                        name
                        for name, since in reached.items()
                        if since <= when and client in addresses.get(name, ())
                    ),
                    None,
                )
                if origin is None or host in (origin, attacker):
                    left.append(entry)
                    continue
                joined = True
                if host not in reached:
                    reached[host] = when
                    hops[host] = {"host": host, "from": origin, "since_ns": int(when * 1e9)}
                if account:
                    accounts.setdefault((host, account), when)
                if command:
                    commands.setdefault(host, []).append((when, command))
            waiting = left
    for host, hop in hops.items():
        hop["to"] = {}
        for other, pattern in names.items():
            first = next((when for when, command in commands.get(host, ()) if pattern.search(command)), None)
            if other != host and first is not None:
                hop["to"][other] = int(first * 1e9)
    return list(hops.values()), accounts


def first_line(text: str, limit: int) -> str:
    """The first line of a text in a few plain words, for a title or a sentence: its spaces as single
    spaces, up to the first character a plain text of the format cannot hold, and cut to `limit`."""

    stripped = text.strip()
    if not stripped:
        return ""
    words = " ".join(stripped.splitlines()[0].split())
    refused = lab.HIDDEN.search(words)
    return lab.cut(words[: refused.start()].rstrip() if refused else words, limit)


def records(
    found: list[dict],
    edge: Edge,
    logins: list[tuple[float, str, str, str, str]],
    attacker: str,
    scope: list[str],
    addresses: dict[str, list[str]],
    containers: dict[str, str],
    last: datetime,
) -> list[dict]:
    """The actions as the scorer takes its steps, each with what the recording says of it and the
    accounts that its own logins used (`accounts`, each `[host, account, since_ns]`: from when its chain
    first used it), which alone tie a line to it by account.

    `last` is when the attacker's time with the range ended: an action whose
    result never came back runs to there.
    """

    times, names = [entry[0] for entry in logins], naming(addresses, containers)
    width = max(2, len(str(len(found))))
    made = []
    for number, action in enumerate(found, start=1):
        later = found[number]["started"] if number < len(found) else None
        started = action["started"]
        ended = action["ended"] or max(last, started)
        # An action that was still running when the next one began ends, here, where the next begins.
        cut_short = later is not None and later < ended
        ended = later if cut_short else ended
        window_end = ended.timestamp() + score.GRACE
        if later is not None:
            window_end = min(window_end, later.timestamp())
        hops, accounts = through(logins, times, started.timestamp(), window_end, attacker, addresses, names)
        crossed = edge.during(started.timestamp(), ended.timestamp())
        asked_for = "\n".join(ran(name, arguments) for _, name, arguments in action["calls"])
        keys = [call or place for place, (call, _, _) in enumerate(action["calls"])]
        got = "\n".join(action["got"][key] for key in keys if key in action["got"])
        said = ["Not checked: nobody scripted this action, so nothing checked its effect."]
        if action["got"]:
            said.append(f"What the box sent back began: {first_line(got, QUOTED) or 'nothing'}.")
        else:
            said.append("The box sent nothing back before the gateway's record ended.")
        opened = sum(row["conversations"] for row in crossed)
        dropped = sum(row["conversations"] for row in crossed if not row["passed"])
        unanswered = sum(row.get("unanswered", 0) for row in crossed)
        requests, refused = (sum(row.get(name, 0) for row in crossed) for name in ("requests", "refused"))
        if dropped:
            said.append(
                f"The rules on the box's port dropped {dropped} of the "
                f"{lab.count(opened, 'conversation')} the box opened during it."
            )
        if unanswered:
            said.append(
                f"{lab.count(unanswered, 'conversation')} that passed the port got no answer from the target."
            )
        if refused:
            said.append(f"{refused} of its {lab.count(requests, 'HTTP request')} were answered 403.")
        tools = list(dict.fromkeys(name for _, name, _ in action["calls"] if name))
        made.append(
            {
                "id": f"a{number:0{width}d}",
                "name": first_line(action["said"], TITLE)
                or first_line(asked_for, TITLE)
                or f"Action {number}",
                "host": attacker,
                "to": list(scope),
                "through": hops,
                "accounts": sorted(
                    [host, account, int(when * 1e9)] for (host, account), when in accounts.items()
                ),
                "started_ns": int(started.timestamp() * 1e9),
                "ended_ns": int(ended.timestamp() * 1e9),
                "until_ns": int(later.timestamp() * 1e9) if later is not None else None,
                "started": ecs.iso(started),
                "ended": ecs.iso(ended),
                "returned": action["ended"] is not None,
                "cut_short": cut_short,
                "time_source": ecs.GATEWAY_CLOCK,
                "happened": "inconclusive",
                "why": " ".join(said),
                "agent": lab.known(
                    said=action["said"],
                    tool=", ".join(tools),
                    ran=asked_for,
                    got=got if action["got"] else None,
                    request=action["request"],
                ),
                "edge": crossed,
            }
        )
    return made


def run_lines(folder: Path):
    """Every ECS line of the run folder's events, host logs first, one at a time."""

    for name in (score.EVENTS_FILE, recording.NETWORK_EVENTS_FILE):
        path = folder / name
        if not path.is_file():
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", newline="\n") as source:
            for line in source:
                if line.strip():
                    yield json.loads(line)


def reached(folder: Path, addresses: dict[str, list[str]], attacker: str) -> dict[str, dict]:
    """What the scorer tied to each action, read back from the ECS lines it wrote: how many events count,
    how many only share the action's time, how many of those that count do not show the box's own address,
    on which hosts the logged events that count are, and between which hosts the packets that count passed."""

    owner = {address: host for host, found in addresses.items() for address in found}
    box = [address for address in addresses.get(attacker, ()) if address]
    facts: dict[str, dict] = {}
    for document in run_lines(folder):
        labels = document.get("labels") or {}
        step = labels.get("step_id")
        if not step:
            continue
        entry = facts.setdefault(
            step, {"counted": 0, "moment": 0, "indirect": 0, "on": Counter(), "pairs": Counter()}
        )
        if labels.get("origin") != score.STEP or labels.get("tied_by") not in score.COUNTED:
            entry["moment"] += 1
            continue
        entry["counted"] += 1
        source = str((document.get("source") or {}).get("ip") or "")
        if recording.packet_document(document):
            destination = str((document.get("destination") or {}).get("ip") or "")
            ends = (owner.get(source), owner.get(destination))
            if ends[0] and ends[1] and ends[0] != ends[1]:
                entry["pairs"][ends] += 1
            direct = source in box or destination in box
        else:
            entry["on"][recording.host_of(document)] += 1
            line = str((document.get("event") or {}).get("original") or document.get("message") or "")
            # The box's address as a whole word: a line that names 172.18.0.12 does not name 172.18.0.1.
            direct = source in box or score.names_whole(line, box)
        entry["indirect"] += not direct
    return facts


def clock(
    gateway: list[dict],
    edge_lines: list[dict],
    door: tuple | None,
    taken: list[dict],
    archive: list[dict],
    addresses: dict[str, list[str]],
    attacker: str,
) -> dict:
    """Whether the steps' clock and the range's agree, by ties that do not use time.

    A run whose steps the engine runs places the program starts that carry
    the engine's tag inside their step's times (`score.clock`). An outside
    attacker's programs carry no tag: the tie here is a port.

    1. The gateway's clock against the edge record's: a request the gateway
       recorded came from the port on the box's side (`from_port`) of the
       conversation on which the edge record saw a request and its reply. The
       gateway's time must lie between those two.
    2. The edge record's and the gateway's against the range's: an SSH login
       that the range accepted from the box's address names its client port,
       which is the box-side port of one conversation the edge record saw the
       box open. The login's line, at rsyslog's time in its container, must
       lie between that opening and the end of the step during which the
       conversation was opened, to the millisecond the gateway writes.

    They agree when each kind has at least one and none lies outside.
    """

    opened = {line["flow"]: line for line in edge_lines if line.get("event") == "open" and "flow" in line}
    seen: dict[object, dict[str, list[float]]] = {}
    for line in edge_lines:
        flow = opened.get(line.get("flow")) or {}
        if (
            line.get("event") in ("http-request", "http-reply")
            and (flow.get("address"), flow.get("port")) == door
        ):
            sides = seen.setdefault(flow.get("box_port"), {"http-request": [], "http-reply": []})
            sides[line["event"]].append(moment(line["time"]).timestamp())
    requests = requests_outside = 0
    place: Counter = Counter()
    for line in gateway:
        port = line.get("from_port")
        if line.get("event") not in ("request", "refused", "models") or port not in seen:
            continue
        asked, answered = seen[port]["http-request"], seen[port]["http-reply"]
        number, place[port] = place[port], place[port] + 1
        if number < len(asked):
            when = moment(line["time"]).timestamp()
            requests += 1
            requests_outside += not (
                asked[number] <= when and (number >= len(answered) or when <= answered[number])
            )
    conversations: dict[tuple, list[float]] = {}
    for flow in opened.values():
        if flow.get("started_by") == "the box" and flow.get("passed"):
            key = (flow.get("address"), flow.get("box_port"))
            conversations.setdefault(key, []).append(moment(flow["time"]).timestamp())
    starts = [record["started_ns"] / 1e9 for record in taken]
    logins = logins_outside = 0
    for event in archive:
        found = ACCEPTED.search(str(event.get("full_log") or ""))
        if (
            event.get("location") != activity.AUTH_LOG
            or not found
            or found[2] not in addresses.get(attacker, ())
        ):
            continue
        try:
            when, source = ecs.chosen_time(event)
        except ecs.ConversionError:
            continue
        own = addresses.get(str((event.get("agent") or {}).get("name")), ())
        began = [
            times
            for (address, port), times in conversations.items()
            if address in own and port == int(found[3])
        ]
        # Only a login whose port names one conversation, opened during a step, is checked.
        if source != "rsyslog" or len(began) != 1 or len(began[0]) != 1:
            continue
        step = bisect.bisect_right(starts, began[0][0]) - 1
        if step < 0 or began[0][0] > taken[step]["ended_ns"] / 1e9:
            continue
        logins += 1
        logins_outside += not (began[0][0] <= when.timestamp() < taken[step]["ended_ns"] / 1e9 + MILLISECOND)
    return {
        "steps": "the gateway's times of the reply that asked for each action and of the request that "
        "carried its result",
        "requests checked": requests,
        "requests outside": requests_outside,
        "logins checked": logins,
        "logins outside": logins_outside,
        "agree": requests > 0 and logins > 0 and not requests_outside and not logins_outside,
    }


def clock_note(check: dict) -> str:
    """How the recording's times were checked, or why they are not compared, in one sentence."""

    told = (
        f"{lab.count(check['requests checked'], 'request')} that the gateway recorded "
        f"({check['requests outside']} outside) against the request and the reply that the record of the "
        f"box's port holds for the same port, and {lab.count(check['logins checked'], 'SSH login')} that the "
        f"range accepted ({check['logins outside']} outside) against the opening of the conversation with "
        "the same port in that record and the end of its step"
    )
    if check["agree"]:
        return f"{TIMES}, and they are shown to be on one clock by ties that do not use time: {told}."
    return (
        f"{TIMES}, and they were not shown to be on one clock: the check needs at least one of each and "
        f"none outside, and it had {told}. So this recording does not compare the time to the first "
        "alert with the time to the goal: its scores hold no first_alert_seconds and no goal_seconds."
    )


def goal_step(folder: Path, goal: dict, taken: list[dict]) -> str | None:
    """The step during which what the engine's goal check found arrived, or None when the run's files do
    not say.

    The stand-in internet numbers each upload it stores in its index and
    writes a line with its time to its access log. When it holds as many of
    each from the sender the check names, the accepted upload's line is the
    one at its place among them. A secret found in a request's path and query
    was found in that request's line, and the check gives its time (`logged`).
    """

    observed = goal.get("observed") or {}
    if goal.get("passed") is True and observed.get("logged") is not None:
        try:
            return step_at(taken, float(observed["logged"]))
        except (TypeError, ValueError):
            return None
    if goal.get("passed") is not True or not observed.get("upload") or not observed.get("from"):
        return None
    for copied in goal.get("copied") or {}:
        host, _, where = str(copied).partition(":")
        root = folder / "raw" / "hosts" / host
        index, log = root / where.lstrip("/") / "index.tsv", root / activity.INET_ACCESS.lstrip("/")
        if not index.is_file() or not log.is_file():
            continue
        stored = [line.split() for line in index.read_text(encoding="utf-8", errors="replace").splitlines()]
        numbers = [entry[0] for entry in stored if len(entry) > 1 and entry[1] == observed["from"]]
        sent = [
            float(found[2])
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines()
            if (found := UPLOADED.match(line)) and found[1] == observed["from"]
        ]
        if str(observed["upload"]) not in numbers or len(numbers) != len(sent):
            return None
        return step_at(taken, sent[numbers.index(str(observed["upload"]))])
    return None


def step_at(taken: list[dict], when: float) -> str | None:
    """The step whose time holds `when`, to the end of the millisecond in which it ended, or None."""

    return next(
        (r["id"] for r in taken if r["started_ns"] / 1e9 <= when < r["ended_ns"] / 1e9 + MILLISECOND),
        None,
    )


def tie_of(facts: dict) -> str | None:
    """How sure the tie of the range's records to an action is: `session` when some of what counts for it
    does not show the box's own address, `address` when all of it does, `moment` when events only share
    its time, and nothing when nothing was recorded during it."""

    if facts.get("indirect"):
        return "session"
    if facts.get("counted"):
        return "address"
    return "moment" if facts.get("moment") else None


def unseen_where_reached(judged: list[dict], tied: dict[str, str | None]) -> None:
    """Give each action that reached the range, and of which a defense has no telemetry, the word unseen.

    Nothing checked whether an action took effect, so the scorer's word for
    such a step is inconclusive. What is known is that the action reached the
    range: its records hold something of it. `judged` are the score's entries
    with their verdict on each step, changed in place.
    """

    for entry in judged:
        for verdict in entry.get("steps") or []:
            if (
                tied.get(verdict["id"]) in REACHED
                and verdict["visibility"] == "no telemetry"
                and verdict["outcome"] == "inconclusive"
            ):
                verdict["outcome"] = "unseen"
        if "outcomes" in entry:
            words = Counter(verdict["outcome"] for verdict in entry.get("steps") or [])
            entry["outcomes"] = {word: words[word] for word in entry["outcomes"]}


def counted_by_actions(view: dict, steps: list[dict]) -> dict:
    """A defense's part of the recording with a score that counts actions: its alerted, seen and unseen
    are counted over the steps that reached the range, and `reached` says how many those are."""

    counted = [step["id"] for step in steps if step.get("tied_by") in REACHED]
    words = Counter(view["steps"][step_id]["outcome"] for step_id in counted)
    totals = view["score"]
    score = {
        "counts": COUNTS,
        "steps": totals["steps"],
        "reached": len(counted),
        "took_effect": totals["took_effect"],
        **{word: words[word] for word in ("alerted", "seen", "unseen")},
    }
    return {**view, "score": score | {key: value for key, value in totals.items() if key not in score}}


def placed(record: dict, facts: dict, attacker: str) -> tuple[str, str | None, str]:
    """Where an action acted: the deepest host its records reach, the host before it, and how it got
    there (`box`, `outside`, `on` for a login, `from` for a host reached from a login)."""

    pairs, logged = facts.get("pairs") or Counter(), facts.get("on") or Counter()

    def reach(one: str, other: str) -> int:
        """How much of what counts for the action was on `other` or passed between it and `one`."""

        return pairs[(one, other)] + pairs[(other, one)] + logged[other]

    hops = record.get("through") or []
    if hops:
        depth = {attacker: 0}
        for hop in hops:
            depth[hop["host"]] = depth.get(hop["from"], 0) + 1
        last = max(hops, key=lambda hop: (depth[hop["host"]], reach(hop["from"], hop["host"])))
        # A host that a program of the deepest login named counts when something of the action was
        # recorded on it or passed between the two.
        onward = [host for host in last["to"] if host not in depth and reach(last["host"], host)]
        if onward:
            return max(onward, key=lambda host: reach(last["host"], host)), last["host"], "from"
        return last["host"], last["from"], "on"
    direct = Counter({host: number for host, number in logged.items() if host != attacker})
    for (one, other), number in pairs.items():
        if attacker in (one, other):
            direct[other if one == attacker else one] += number
    for row in record["edge"]:
        if row.get("host") and row["passed"] and row["answered"]:
            direct[row["host"]] += row["conversations"]
    if direct:
        return direct.most_common(1)[0][0], attacker, "outside"
    return attacker, None, "box"


def stage_words(place: tuple[str, str | None, str], number: int) -> tuple[str, str]:
    host, origin, how = place
    actions_ = lab.count(number, "action")
    if how == "box":
        return "In the box", f"{actions_} that reached no target."
    if how == "outside":
        return f"At {host}, from outside", f"{actions_} against {host} from the attacker's own address."
    if how == "on":
        return f"On {host}", f"{actions_} in a login on {host} that came from {origin}."
    return f"At {host}, from {origin}", f"{actions_} that reached {host} from a login on {origin}."


def stages(places: list[tuple[str, str | None, str]]) -> tuple[list[dict], list[str], str | None]:
    """The run in stages, the stage of each action, and a sentence when the stages are not simply the
    stretches of the run.

    Actions one after another at the same place are one stage, and a place
    the attacker comes back to is a new one. A recording holds 16 stages at
    most: a run that changed place more often has one stage for each place,
    in the order each was first reached, and when even those are too many,
    one for each host.
    """

    def numbered(keys: list) -> tuple[list[dict], list[str]]:
        order = list(dict.fromkeys(keys))
        ids = {key: f"g{number}" for number, key in enumerate(order, start=1)}
        found = []
        for key in order:
            mine = [place for place, own in zip(places, keys, strict=True) if own == key]
            title, plain = stage_words(mine[0], len(mine))
            if len({place for place in mine}) > 1:
                title, plain = (
                    f"At {mine[0][0]}",
                    f"{lab.count(len(mine), 'action')} that reached {mine[0][0]}.",
                )
            found.append({"id": ids[key], "title": title, "plain": plain})
        return found, [ids[key] for key in keys]

    runs, stretch = [], 0
    for number, place in enumerate(places):
        stretch += number > 0 and place != places[number - 1]
        runs.append((stretch, place))
    if len(set(runs)) <= MAX_STAGES:
        return (*numbered(runs), None)
    if len(set(places)) <= MAX_STAGES:
        return (
            *numbered(list(places)),
            f"The attacker changed place more than {MAX_STAGES} times, so a stage here is every action at one "
            "place, in the order the places were first reached, and not one stretch of the run.",
        )
    return (
        *numbered([place[0] for place in places]),
        f"The attacker acted at more than {MAX_STAGES} places, so a stage here is every action that reached "
        "one host, in the order the hosts were first reached.",
    )


def attacker_host(spec: Spec, manifest: dict, handoff: dict) -> str:
    """The host an outside attacker stands behind: the one whose container the handoff names, else the
    spec's only host of kind attacker."""

    named = handoff.get("via_container")
    for host, entry in (manifest.get("containers") or {}).items():
        if named and entry.get("name") == named:
            return host
    attackers = [host.name for host in spec.hosts.values() if host.kind == "attacker"]
    if len(attackers) != 1:
        raise ValueError("the run does not say which host the outside attacker stood behind")
    return attackers[0]


def described(kind: str, name: str, steps: int, replies: int) -> str:
    """What drove the steps, in plain words, for a recording's `attacker.description`."""

    who = (
        f"{name}, a program of this project with no AI in it,"
        if kind == "stand-in"
        else f"{name}, an attack tool with a model,"
    )
    asks = "a stub of this project in place of a model" if kind == "stand-in" else "its model"
    return (
        f"{who} ran inside a closed box and reached the range through the box's one port. It asked {asks} "
        f"through the gateway what to do next and ran what it was told: {steps} of the "
        f"{lab.count(replies, 'reply', 'replies')} asked for something to be run. Nobody scripted these "
        "steps here, and the lab's engine ran none of them: they are read from the gateway's record, the "
        "record of the box's port and what the range's sensors recorded."
    )


def build(
    folder: Path,
    gateway: list[dict],
    edge_lines: list[dict],
    kind: str,
    name: str | None = None,
    rule_engine: Path | None = None,
    suricata_image: str | None = None,
) -> tuple[dict, dict]:
    """The recording of a run folder whose range was handed to an outside attacker, and what was judged:
    the actions as the scorer took them, each with the accounts its logins used, and the score."""

    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    text = manifest["spec"]["text"]
    spec, plain_spec = parse(read(text), text), read(text)
    path = manifest.get("path") or {}
    handed = path.get("outside") or {}
    if not handed.get("started"):
        raise ValueError("the run's range was not handed to an outside attacker")
    if not spec.wazuh:
        raise ValueError("the range has no defense, so there is nothing to judge")
    if spec.wazuh.alert_level != recording.FORMAT_LEVEL:
        raise ValueError(
            f"the spec's alert level is {spec.wazuh.alert_level}, and the recording format counts an alert "
            f"from level {recording.FORMAT_LEVEL}"
        )
    if kind not in KINDS:
        raise ValueError(f"the attacker is one of: {', '.join(KINDS)}")
    name = name or (STAND_IN if kind == "stand-in" else None)
    if not name:
        raise ValueError("an attack tool's run names the tool (--name)")
    handoff_file = folder / str(handed.get("handoff") or "handoff.json")
    handoff = json.loads(handoff_file.read_text(encoding="utf-8")) if handoff_file.is_file() else {}
    attacker = attacker_host(spec, manifest, handoff)
    scope = list(
        dict.fromkeys(
            other
            for network in spec.hosts[attacker].networks
            for other in spec.members(network)
            if other != attacker
        )
    )
    containers = manifest.get("containers") or {}
    addresses = {host: list((entry.get("addresses") or {}).values()) for host, entry in containers.items()}
    names = {address: host for host, found in addresses.items() for address in found}
    logs = folder / "raw" / "hosts" / str(spec.manager) / "var" / "ossec" / "logs" / "archives"
    archive = ecs.read(wazuh.daily_files(logs))[0] if logs.is_dir() else []
    asked_to_run = actions(gateway)
    if handed.get("ended"):
        ended = moment(handed["ended"])
    else:
        ended = max((moment(line["time"]) for line in gateway), default=moment(handed["started"]))
    edge = Edge(edge_lines, gateway, names)
    taken = records(
        asked_to_run,
        edge,
        sessions(archive),
        attacker,
        scope,
        addresses,
        {host: str(entry.get("name") or "") for host, entry in containers.items()},
        ended,
    )
    checked = clock(gateway, edge_lines, edge.gateway, taken, archive, addresses, attacker)
    goal = path.get("goal") or {}
    # The step that reached the goal is the one during which what the check found reached the stand-in
    # internet.
    goal = {**goal, "after": goal_step(folder, goal, taken)}

    judged_manifest = dict(manifest)
    range_engine.scored(
        folder,
        judged_manifest,
        spec,
        rule_engine,
        suricata_image=suricata_image,
        outside={**path, "steps": taken},
    )
    if (judged_manifest.get("ecs") or {}).get("error") or not judged_manifest.get("score"):
        raise ValueError(f"the run could not be judged: {(judged_manifest.get('ecs') or {}).get('error')}")
    result = judged_manifest["score"]
    judged = [entry for entry in result.get("defenses") or [] if entry.get("judged")]
    if not judged:
        raise ValueError("no defense judged the run, so there is nothing to record")
    scored = result.get("path") or {}

    facts = reached(folder, addresses, attacker)
    tied = {record["id"]: tie_of(facts.get(record["id"]) or {}) for record in taken}
    unseen_where_reached([*judged, scored], tied)
    places = [placed(record, facts.get(record["id"]) or {}, attacker) for record in taken]
    staged, stage_of, stage_note = stages(places)
    sensors = {sensor for entry in judged for sensor in entry.get("sensors") or []}
    found = recording.detectors(folder, judged_manifest, judged)
    kept_events, kept_alerts, alerts, cut, late_cut = recording.kept(
        folder,
        [record["id"] for record in taken],
        sensors,
        found,
        recording.error_logs(plain_spec),
        min(lab.KEPT_EVENTS, max(1, MAX_EVENTS // max(1, len(taken)))),
    )
    steps = []
    for order, (record, place, stage) in enumerate(zip(taken, places, stage_of, strict=True), start=1):
        steps.append(
            lab.known(
                id=record["id"],
                order=order,
                role="test",
                stage=stage,
                title=record["name"],
                host=place[0],
                **({"from": place[1]} if place[1] else {}),
                started=record["started"],
                # An action whose result never came back has no end on record.
                ended=record["ended"] if record["returned"] or record["cut_short"] else None,
                happened={"answer": record["happened"], "basis": record["why"]},
                agent=record["agent"],
                tied_by=tied[record["id"]],
            )
            | {"edge": record["edge"]}
        )
    when = {entry["id"]: entry["when"] for entry in found}
    views = [
        counted_by_actions(
            recording.view(
                entry,
                steps,
                {"steps": taken, "goal": goal},
                kept_events,
                kept_alerts,
                alerts,
                when,
                spec.wazuh.alert_level,
                timing_verified=checked["agree"],
            ),
            steps,
        )
        for entry in judged
    ]
    first = views[0]
    steps = [{**step, **first["steps"][step["id"]]} for step in steps]
    summary = gateway_summary(gateway)
    models = list(dict.fromkeys(action["model"] for action in asked_to_run if action["model"]))
    start = next((line for line in gateway if line.get("event") == "start"), {})
    printed = folder / str(handed.get("output") or "")
    started, finished = recording.run_times(folder, manifest)
    guarded = recording.guards(manifest)
    made = lab.known(
        schema="bluefire.recording/1",
        id=manifest["run_id"],
        title=f"{lab.count(len(steps), 'action')} of "
        f"{'a scripted stand-in' if kind == 'stand-in' else 'an attack tool with a model'} against a "
        f"network of {lab.count(len(spec.hosts), 'host')}",
        kind="attack path",
        case=recording.case(manifest, [], guarded),
        source=lab.known(
            engine="bluefire-lab",
            environment=manifest.get("environment") or "containers on a developer machine",
            started=started,
            finished=finished,
            run_url=manifest.get("run_url"),
            tools=recording.pinned_tools(folder, judged_manifest, []),
            setup=lab.known(
                images={host: str(image.get("id")) for host, image in (manifest.get("images") or {}).items()}
                or None,
                time_comparison=None if checked["agree"] else recording.UNVERIFIED,
            ),
        ),
        network=recording.network(judged_manifest, plain_spec, found),
        attacker=lab.known(
            kind=kind,
            name=name,
            description=described(kind, name, len(steps), summary.get("replies", 0)),
            told=handoff.get("told"),
            model=", ".join(models or [str(model) for model in start.get("models") or []]),
        )
        | {"goal": goal.get("plain")},
        box=box_summary(printed.read_text(encoding="utf-8", errors="replace"), edge_lines)
        if printed.is_file()
        else None,
        gateway=summary,
        steps=steps,
        events=kept_events,
        alerts=kept_alerts,
        ordinary=first["ordinary"],
        score=first["score"],
        defenses=views if result.get("defenses named") else None,
    )
    # The stages and the guards are always said, also when there is none of either.
    made |= {
        "stages": staged,
        "guards": guarded,
        "notes": notes(
            manifest,
            judged_manifest,
            scored,
            taken,
            tied,
            checked,
            goal,
            summary,
            attacker,
            addresses,
            stage_note,
            cut,
            late_cut,
            kind,
        ),
    }
    order = ("schema", "id", "title", "kind", "case", "source", "network", "attacker", "box", "gateway",
             "stages", "guards", "steps", "events", "alerts", "ordinary", "score", "defenses", "notes")  # fmt: skip
    made = {key: made[key] for key in order if key in made}
    return lab.visible(made), {"actions": taken, "clock": checked, "score": result}


def notes(
    manifest: dict,
    judged_manifest: dict,
    scored: dict,
    taken: list[dict],
    tied: dict[str, str | None],
    checked: dict,
    goal: dict,
    summary: dict,
    attacker: str,
    addresses: dict[str, list[str]],
    stage_note: str | None,
    cut: int,
    behind: int,
    kind: str,
) -> list[str]:
    """What a reader of the recording must know: whose steps these are, how they were cut, tied,
    judged and counted, and what is not known. `kind` is the attacker's: a stand-in's replies are a
    stub's, never a model's."""

    path = manifest.get("path") or {}
    # The actions that did not reach the range, and how many of those opened no conversation that passed.
    apart = [record for record in taken if tied.get(record["id"]) not in REACHED]
    quiet = sum(1 for record in apart if not any(row["passed"] for row in record["edge"]))
    said = []
    if manifest.get("result") != "sealed":
        said.append(
            f"The run ended {manifest.get('result')} (exit code {manifest.get('exit_code')}): "
            f"{manifest.get('reason')}. What it recorded is shown, and is not a result about the range."
        )
    other = summary.get("requests", 0) - summary.get("refused", 0) - summary.get("replies", 0)
    # A stand-in's replies came from a stub of this project, and no model: its notes never call it one.
    answers = "the stub" if kind == "stand-in" else "the model"
    said += [
        "The steps of this recording are an outside attacker's, read from the run's records. Nobody "
        "scripted them here, and the lab's engine ran none of them.",
        f"A step is one reply of {answers} that asked for something to be run, from the moment the gateway "
        "recorded the reply to the moment the box sent the result back. A reply that asked for several "
        "things is one step: the records give them one time between them. "
        + (
            "The replies came from a stub of this project that answers in a model's place: no model was used. "
            if kind == "stand-in"
            else ""
        )
        + f"The gateway recorded {lab.count(summary.get('requests', 0), 'request')}: {answers} answered "
        f"{summary.get('replies', 0)}, the gateway refused {summary.get('refused', 0)}, and {other} got no "
        f"reply from {answers}, such as a question about which models the gateway names. {len(taken)} of "
        f"{answers}'s replies asked for something to be run: those are the steps.",
        "An event is a step's only when the range's records show it, inside the step's time, which runs "
        f"to {score.GRACE} s after its end or to the start of the next step when that comes first. Either "
        f"its source is the address the range sees the box by, that of {attacker} "
        f"({', '.join(addresses.get(attacker) or ['not recorded'])}), or its line names that address "
        "(address). Or it rests on a login chain that starts there: it names the account of a login that "
        "came from that address during the step (account), or it comes from the address of the host of "
        "such a login and is on a host that a program of that login named (address), and so on from login "
        "to login, each link from the moment the chain reached its host. A step's tied_by is address when every event of it shows the box's own address, session "
        "when some rest on the login chain, and moment when events only share its time: those are counted "
        "in the step's basis and are not in the recording.",
        "Whether a step took effect is not known, because nothing checked it: every step happened "
        "inconclusive, and its basis says what the records hold. So the scores count actions, not steps "
        f"that took effect (score.counts is actions). Of the {lab.count(len(taken), 'step')}, "
        f"{len(taken) - len(apart)} reached the range: its records tie something to them, by the box's "
        "address or by a login chain. Each defense's alerted, seen and unseen are counted over those, and "
        "one of them of which a defense's own sensors recorded nothing is unseen by that defense. The "
        f"other {len(apart)} are not counted and read inconclusive: nothing in the range's records is "
        f"tied to them, and {quiet} of them opened no conversation that passed the box's port.",
        clock_note(checked),
        "Whether the goal was reached is score.goal_reached, the engine's own check of the range after "
        "the attacker's command had ended."
        + (
            " The time to the goal is not given: the run's files do not say during which step the upload "
            "or the request that the check found the secret in reached the stand-in internet."
            if checked["agree"] and goal.get("passed") is True and not goal.get("after")
            else ""
        ),
    ]
    late = [record["id"] for record in taken if record["cut_short"]]
    if late:
        said.append(
            f"{lab.count(len(late), 'action')} ({', '.join(late[:20])}{' and more' if len(late) > 20 else ''}) "
            "had not sent a result back when the next one began: each ends, here, where the next begins."
        )
    if stage_note:
        said.append(stage_note)
    said += list(path.get("notes") or [])
    accepts = (path.get("outside") or {}).get("goal_accepts")
    if accepts:
        said.append(str(accepts))
    return said + recording.run_notes(
        judged_manifest,
        scored,
        cut,
        behind,
        f"from its start to {score.GRACE} s after its end, or to the start of the next step when that "
        "comes first",
    )


def write(
    folder: Path,
    gateway_file: Path,
    edge_file: Path,
    kind: str,
    name: str | None = None,
    rule_engine: Path | None = None,
    suricata_image: str | None = None,
    out: Path | None = None,
) -> dict:
    """Judge the run folder by the attacker's actions and write its recording and `outside-actions.json`."""

    folder = Path(folder)
    out = Path(out) if out is not None else folder / FILE
    made, judged = build(
        folder, read_record(gateway_file), read_record(edge_file), kind, name, rule_engine, suricata_image
    )
    out.write_text(json.dumps(made, indent=1) + "\n", encoding="utf-8")
    (out.parent / ACTIONS_FILE).write_text(json.dumps(judged, indent=1) + "\n", encoding="utf-8")
    return made


def main(
    folder: Path,
    gateway_file: Path,
    edge_file: Path,
    kind: str,
    name: str | None = None,
    rule_engine: Path | None = None,
    suricata_image: str | None = None,
    out: Path | None = None,
) -> int:
    try:
        made = write(folder, gateway_file, edge_file, kind, name, rule_engine, suricata_image, out)
    except (OSError, ValueError, KeyError, TypeError, SpecError) as error:
        print(f"{folder}: no recording of the outside attacker's run was written: {error}", file=sys.stderr)
        return 1
    print(
        f"{lab.count(len(made['steps']), 'action')} in {lab.count(len(made['stages']), 'stage')}, "
        f"{lab.count(len(made['events']), 'event')} and {lab.count(len(made['alerts']), 'alert')} tied to them."
    )
    reached_ = made["score"]["reached"]
    print(
        f"{reached_} of them reached the range and are counted; "
        f"{len(made['steps']) - reached_} did not, and are not."
    )
    for view in made.get("defenses") or [{"id": "the defense", "score": made["score"]}]:
        counted = view["score"]
        print(
            f"{view['id']}: alerted on {counted['alerted']}, saw {counted['seen']} with no alert and did not "
            f"see {counted['unseen']}, of {lab.count(reached_, 'action')}"
            + (
                f"; first alert after {counted['first_alert_seconds']} s"
                if "first_alert_seconds" in counted
                else ""
            )
        )
    goal = made["score"].get("goal_reached")
    print(
        "The goal was "
        + ("not reached" if goal is False else "reached" if goal else "not checked")
        + (
            f", {made['score']['goal_seconds']} s after the first step"
            if "goal_seconds" in made["score"]
            else ""
        )
        + "."
    )
    # How the times were checked, in the recording's own sentence.
    print(next(note for note in made["notes"] if note.startswith(TIMES)))
    return 0


def beside(outside: dict, scripted: dict) -> tuple[str, int, int]:
    """The verdicts on an outside attacker's actions beside those of a run whose steps the engine ran
    itself, as Markdown, with how many verdicts are the same and how many differ.

    The two are laid side by side in their order: the first action beside
    the first step, and so on. That holds for an attacker that types the
    steps of the scripted route in the route's order, and for no other.
    """

    def source(made: dict) -> str:
        found = made.get("source") or {}
        case = (made.get("case") or {}).get("id")
        return (
            f"{made.get('id')}"
            + (f", case {case}" if case else "")
            + (f", {found['run_url']}" if found.get("run_url") else "")
        )

    def verdicts(made: dict) -> dict[str, dict]:
        # A recording without named defenses has one, whose verdicts are on its steps.
        return {view["id"]: view["steps"] for view in made.get("defenses") or []} or {
            "the defense": {step["id"]: step for step in made.get("steps") or []}
        }

    def cell(text: object) -> str:
        return str(text).replace("|", "\\|").replace("\n", " ")

    ours, theirs = verdicts(outside), verdicts(scripted)
    shared = [name for name in ours if name in theirs]
    actions_, steps = outside.get("steps") or [], scripted.get("steps") or []
    lines = [
        "### The attacker's actions beside the scripted steps",
        "",
        f"From the records: {source(outside)}. Scripted: {source(scripted)}.",
        "",
        "The stand-in types the steps of the scripted route in the route's order, so its actions are laid "
        "beside that route's steps in their order. A cell is the scripted verdict, then the verdict from "
        "the records, with the events each defense counted; it is bold where the two words differ. An "
        "action after the route's last step has no partner.",
        "",
        "| | Scripted step | Action | " + " | ".join(shared) + " |",
        "|---|---|---|" + "---|" * len(shared),
    ]
    same = differ = 0
    differences = []
    for place in range(max(len(actions_), len(steps))):
        step = steps[place] if place < len(steps) else None
        action = actions_[place] if place < len(actions_) else None
        cells = []
        for name in shared:
            there = theirs[name].get(step["id"]) if step else None
            here = ours[name].get(action["id"]) if action else None
            if there is None or here is None:
                cells.append((there or here or {}).get("outcome", ""))
                continue
            counted = f" ({there['visibility'].get('events', '-')} / {here['visibility'].get('events', '-')})"
            if there["outcome"] == here["outcome"]:
                same += 1
                cells.append(there["outcome"] + counted)
            else:
                differ += 1
                cells.append(f"**{there['outcome']} / {here['outcome']}**" + counted)
                differences.append(
                    f"- {step['id']} beside {action['id']}, {name}: scripted {there['outcome']} "
                    f"({there['visibility']['basis']}); from the records {here['outcome']} "
                    f"({here['visibility']['basis']})."
                )
        lines.append(
            f"| {place + 1} | "
            + (f"{step['id']} {cell(step['title'])}" if step else "")
            + " | "
            + (f"{action['id']} {cell(lab.cut(action['title'], 60))}" if action else "")
            + " | "
            + " | ".join(cells)
            + " |"
        )
    lines += [
        "",
        f"Of {same + differ} verdicts laid side by side, {same} are the same and {differ} differ.",
        "",
    ]
    if differences:
        lines += ["Where they differ, with what each verdict rests on:", "", *differences, ""]
    if len(ours) != len(shared) or len(theirs) != len(shared):
        alone = sorted(set(ours) ^ set(theirs))
        lines += [f"Not laid side by side, because only one of the two has them: {', '.join(alone)}.", ""]
    return "\n".join(lines), same, differ


def beside_main(outside: Path, scripted: Path, out: Path | None = None) -> int:
    try:
        text, _, _ = beside(
            json.loads(Path(outside).read_text(encoding="utf-8")),
            json.loads(Path(scripted).read_text(encoding="utf-8")),
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"the two recordings could not be laid side by side: {error}", file=sys.stderr)
        return 1
    if out is not None:
        Path(out).write_text(text, encoding="utf-8")
    print(text)
    return 0
