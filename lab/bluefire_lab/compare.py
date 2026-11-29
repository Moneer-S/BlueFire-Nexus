"""Say what differs between two recordings, and whether one declared change can explain it.

Takes the recording.json of a run before a change and of a run after it, and
writes delta.json (the format is the section "A delta" of docs/RECORDING.md)
and delta.md for a job summary. Steps pair by their id. A recording without
source.setup has no stable ids, so its steps pair by role, test and order, and
each such pair says so. A step on one side only is listed, never counted.

The comparison judges like with like: a change of the lab's rules on the
outcome with the lab's rules, a change of the published rules on both outcomes,
and a change of a sensor's settings also on whether a sensor recorded the step.
What the declared change cannot move is the control, and a difference there is
run variation, not an effect. A lab rule that is the same file in both runs and
matched a step differently is run variation too, unless a sensor's settings are
the declared change. So is a step whose outcome moved under a sensor change
while that sensor recorded the same for it in both runs (for auditd: nothing
under an audit key that only one run's events carry, or an alert in one run only
that rests on other events too), and so is every step that moved under a change
of Sysmon's settings, whose events nothing tells from run variation. A changed
step lists what the declared sensor recorded of it in one run only. It refuses
a verdict, and still lists what differed, when the two are not of the same
steps, when a recording lacks source.setup, when anything other than the
declared change differs in the setup, in the detectors' digests or in the
tools' versions (the published rules' pin is part of a change of the published
rules), and when two runs said to be made side by side do not name one CI run.

Two runs side by side get two runners, and GitHub can hand out two images and
kernels. When the runner's image and kernel are all that differ besides a
change of the audit rules, the verdict is limited instead of refused: it
credits the change only on a step that carries the change's own mark, events of
an audit key whose every rule watches a path that no rule of the other run
could have recorded, which name no path that one could have, and nothing else
of the step, and every other step that
differs is not attributable. Where the rules' text cannot establish that, there
is no mark, and the verdict says why. What a run's rules watch under each key
is what its recording's auditd sensor says, and a pair whose recordings do not
both say it is refused. Any other change on two
runners that differed is refused, with the advice to run the pair again. The
lab's own code is not part of the setup: when its commit differs, every verdict
says so.

One run evaluated twice is the third kind: on the single host the rules run
after the run, so a change of the lab's rules is shown by evaluating one run's
telemetry with the base commit's rules and with the head's. Then everything but
the lab's rules is the same by construction, and the comparison checks it and
refuses when it is not: the same run, the same events, the same published-rule
matches and outcomes, the same ordinary activity, and every lab rule whose file
is the same in both judged the same way. There is no run variation to name.
"""

from __future__ import annotations

import collections
import hashlib
import json
import re
from pathlib import Path

SCHEMA = "bluefire.delta/1"
CLAIM = "one pair of runs"
ONE_RUN = "one run evaluated with two rule sets"
FIELDS = ("happened", "recorded", "outcome", "outcome_with_lab_rules")
SAID = {
    "happened": "what happened",
    "recorded": "by the sensors",
    "outcome": "by the published rules",
    "outcome_with_lab_rules": "with the lab's rules",
}
# Each field as the control sentence names it.
CONTROL = {
    "happened": "what happened",
    "recorded": "whether a sensor recorded the step",
    "outcome": "the outcome by the published rules",
    "outcome_with_lab_rules": "the outcome with the lab's rules",
}
# Better for the defender, in this order. The other values are not ranked.
RANK = {"unseen": 0, "seen": 1, "alerted": 2, "stopped": 3}
RECORDED_RANK = {"no telemetry": 0, "recorded": 1}
RESULTS = ("same", "better", "worse", "changed", "not attributable", "without cause", "no verdict")
WORDS = {
    "atomic_commit": "the tests' commit",
    "images": "the image of host",
    "kernels": "the kernel of host",
    "sensors": "the settings of sensor",
    "detectors": "the rules of detector",
    "tools": "the version of",
}
NOT_RECORDED = "not recorded"
# The names of the setup that say which runner a run had, not how its defense was set up.
RUNNER = ("images:", "kernels:")
# The declared changes that leave a mark of their own on what they record, and what that mark is.
MARKS = {
    "sensors:auditd": "every event the recordings hold of it is of an audit key whose every rule in that run "
    "watches a path that no rule of the other run, as written, could have recorded (none there watches that "
    "path, any other path the event names, a folder above one or a path under one, and none without a path "
    "records the same kind of event, a program start being one kind and a read, a write or a change of "
    "attributes the other; paths are compared as written, so a second name that a link gives a file is not "
    "found out), and the other run holds nothing of it",
}
# The kinds of event the comparison tells apart. A program start is one. A read, a write and a change of
# attributes are one other: the kernel matches perm r and perm w alike on an open for reading and
# writing, and link and linkat are in its class of writes and in its class of changes of attributes.
KIND_WORDS = {"start": "program starts", "file": "reads, writes and changes of attributes"}
# The letters of perm, each by the kind it selects.
PERMS = {"r": "file", "w": "file", "a": "file", "x": "start"}
# The system calls that only start programs: a rule on these alone records no other kind.
STARTS = {"execve", "execveat"}
# The lists of audit rules that hold no system call's records: filters, and messages from programs.
NOT_SYSCALLS = {"exclude", "user", "filesystem"}
# A changed step lists at most this many of the records its declared sensor added, and as many it lost.
KEPT_LINES = 20


def plural(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def named(item: str) -> str:
    """A setup item's name in plain words, such as "the settings of sensor `auditd`"."""

    group, _, member = item.partition(":")
    return f"{WORDS.get(group, group)} `{member}`" if member else WORDS.get(group, f"`{group}`")


def items(recording: dict) -> dict[str, object]:
    """Everything a comparison checks of how a recording was made, by name: each value of
    source.setup, each sensor's settings, each detector's digest and each tool's version.
    A sensor or detector of the network without a digest is there with None."""

    source, network = recording["source"], recording["network"]
    found: dict[str, object] = {}
    for key, value in (source.get("setup") or {}).items():
        if isinstance(value, dict):
            found.update({f"{key}:{member}": part for member, part in value.items()})
        else:
            found[key] = value
    for sensor in network["sensors"]:
        found.setdefault(f"sensors:{sensor['id']}", None)
    for detector in network["detectors"]:
        found[f"detectors:{detector['id']}"] = detector.get("digest")
    for tool in source.get("tools", []):
        if tool["role"] == "tests":
            # The tests' commit is the setup's atomic_commit, and an older recording has it here only.
            found.setdefault("atomic_commit", tool.get("version"))
        else:
            found[f"tools:{tool['name']}"] = tool.get("version")
    # Every comparison needs the tests' commit: recorded nowhere, it is not known to be the same.
    found.setdefault("atomic_commit", None)
    return found


def parts(declared: str | None, recordings: tuple[dict, dict]) -> set[str]:
    """The names of the setup that are the declared change itself. The published rules' pin, the
    version of the tool of role rules, is the commit their files come from, so the digest of the
    detector pinned already covers it: they are one change. No tool version is part of any other
    declared change. The lab's rules are files of this repository, and a sensor's program is not its
    settings: a new version of it can record otherwise under the same settings, a second change."""

    if declared != "detectors:pinned":
        return {declared} if declared else set()
    return {declared} | {
        f"tools:{tool['name']}"
        for recording in recordings
        for tool in recording["source"].get("tools", [])
        if tool["role"] == "rules"
    }


def value(step: dict, field: str) -> str:
    if field == "happened":
        return step["happened"]["answer"]
    if field == "recorded":
        answer = step["visibility"]["answer"]
        if answer == "no telemetry":
            return answer
        return "recorded" if answer in ("alert", "telemetry only") else "not known"
    # A run that evaluated no rules of the lab's own has the published rules' outcome with them too.
    return step.get(field, step["outcome"])


def key_of(step: dict, by_id: bool) -> object:
    if by_id:
        return step["id"]
    return (
        step["role"],
        (step.get("test") or {}).get("guid", step["title"]),
        (step.get("defense") or {}).get("title"),
    )


def technique_of(step: dict) -> str | None:
    """The ATT&CK technique a recording step names, or none for a published-tool step."""

    technique = step.get("technique")
    return technique.get("id") if isinstance(technique, dict) else None


def matches(recording: dict) -> dict[str, set[str]]:
    """The rules that matched each step, as "level: title", launcher-only matches left out."""

    found: dict[str, set[str]] = collections.defaultdict(set)
    for alert in recording["alerts"]:
        if not alert.get("launcher_only"):
            found[alert["step"]].add(f"{alert['rule']['level']}: {alert['rule']['title']}")
    return found


def lab_matches(recording: dict) -> dict[str, set[str]]:
    """The ids of the lab's own rules that matched each step, launcher-only matches left out."""

    found: dict[str, set[str]] = collections.defaultdict(set)
    for alert in recording["alerts"]:
        if alert["rule"].get("origin") == "lab" and not alert.get("launcher_only"):
            found[alert["step"]].add(alert["rule"]["id"])
    return found


def lab_verdicts(recording: dict) -> dict[str, dict] | None:
    """Whether the run accepted each of the lab's rules, by rule id, or None when it does not say."""

    lab = next((detector for detector in recording["network"]["detectors"] if detector["id"] == "lab"), {})
    return {verdict["rule"]: verdict for verdict in lab["verdicts"]} if "verdicts" in lab else None


def unmoved_rules(
    touched: set[str], before: dict[str, dict] | None, after: dict[str, dict] | None
) -> list[str]:
    """Why lab rules that matched a step differently cannot be the declared change: each is the same
    file in both runs, and its acceptance or its matches moved by themselves. Empty when every one
    of them is new or changed."""

    if before is None or after is None:
        return ["the recordings do not say which of the lab's rules changed"]

    def said(verdict: dict) -> str:
        return ("accepted" if verdict["accepted"] else "not accepted") + (
            f": {verdict['reason']}" if verdict.get("reason") else ""
        )

    return [
        f"the lab's rule `{after[rule]['title']}` is the same in both runs (before {said(before[rule])}; "
        f"after {said(after[rule])})"
        for rule in sorted(touched)
        if rule in before
        and rule in after
        and before[rule].get("digest") is not None
        and before[rule].get("digest") == after[rule].get("digest")
    ]


def audit_keys(recording: dict) -> dict[str, list[dict]]:
    """auditd's events by their audit key, the key of the rule that wrote the record, in time order."""

    found: dict[str, list[dict]] = collections.defaultdict(list)
    for event in recording["events"]:
        if event["sensor"] == "auditd" and (event.get("fields") or {}).get("key"):
            found[event["fields"]["key"]].append(event)
    return found


def audit_watches(recording: dict) -> dict[str, set[str]] | None:
    """What the run's audit rules watch under each audit key, as its auditd sensor says, or None when
    it does not say: an older recording, or one without auditd."""

    sensor = next((sensor for sensor in recording["network"]["sensors"] if sensor["id"] == "auditd"), {})
    found = sensor.get("audit_watches")
    return {key: set(forms) for key, forms in found.items()} if isinstance(found, dict) else None


def rule_of(form: str) -> dict | None:
    """One audit rule of the fixed form the recordings write, read back: the words of its list and
    action, its system calls (None when it names none, which is every one), and each of its fields as
    (name, operator, value). None when the form holds anything else, which the comparison cannot read."""

    words = form.split()
    if len(words) % 2 or words[:1] != ["-a"]:
        return None
    rule: dict = {"listed": set(words[1].split(",")), "syscalls": None, "fields": []}
    for option, then in zip(words[2::2], words[3::2], strict=True):
        if option == "-S":
            rule["syscalls"] = set(then.split(","))
        elif option == "-F" and not then.startswith("-"):
            rule["fields"].append(re.match(r"([^!=<>&]*)(!=|>=|<=|&=|=|>|<|&)?(.*)", then).groups())
        elif option != "-C":
            return None
    return rule


def kinds(rule: dict) -> set[str]:
    """The kinds of event a rule can record, of KIND_WORDS: program starts, and reads, writes and changes
    of attributes as one. A perm field of only x keeps program starts, one without x the other kind; a
    perm field with other letters, or with another operator, says nothing the comparison reads. A rule
    whose system calls are all execve or execveat records program starts alone; of any other system
    call, and of a rule that names none, the text does not tell which kinds, so it is both."""

    found = set(KIND_WORDS)
    for name, operator, letters in rule["fields"]:
        if name == "perm" and operator == "=" and letters and set(letters) <= set(PERMS):
            found &= {PERMS[letter] for letter in letters}
    if rule["syscalls"] is not None and rule["syscalls"] <= STARTS:
        found &= {"start"}
    return found


def plain(path: str) -> bool:
    """Whether a path is written in the one way the comparison compares: absolute, with no empty, . or
    .. part and no / at the end."""

    return path.startswith("/") and all(part not in ("", ".", "..") for part in path[1:].split("/"))


def recorders(watches: dict[str, set[str]]) -> list[tuple[str, dict | None]]:
    """A run's rules, under any key or none, that can record a system call's event, each as its form and
    its rule_of(): not one that never records, nor one of a list that holds no system call's records. A
    form that cannot be read back stays, with None."""

    return [
        (form, rule)
        for form, rule in ((form, rule_of(form)) for form in sorted(set().union(*watches.values())))
        if rule is None or not ("never" in rule["listed"] or rule["listed"] & NOT_SYSCALLS)
    ]


def paths_of(rule: dict) -> list[str]:
    return [value for name, operator, value in rule["fields"] if name == "path" and operator == "="]


def near(path: str, others: list[tuple[str, dict | None]], label: str) -> str | None:
    """Why a rule of the other run that names a path could have recorded an event at this plain path,
    or None: it watches the same path, a folder above it or a path under it (this path may be a
    folder), whatever its permission letters or key. label names the other run."""

    mine = path.split("/")
    for other_form, other in others:
        if other is None:
            return f"the {label} run's rule `{other_form}` is in a form the comparison does not read"
        for there in paths_of(other):
            if not plain(there):
                return f"the {label} run's rule `{other_form}` names its path in a form the comparison does not compare"
            parts = there.split("/")
            if parts == mine:
                return f"the {label} run's rule `{other_form}` watches the same path, `{path}`"
            if parts == mine[: len(parts)]:
                return f"the {label} run's rule `{other_form}` watches `{there}`, a folder above `{path}`"
            if mine == parts[: len(mine)]:
                return f"the {label} run's rule `{other_form}` watches `{there}`, under `{path}`, which may be a folder"
    return None


def unmarked(form: str, others: list[tuple[str, dict | None]], label: str) -> str | None:
    """Why a rule's events cannot be shown to be its own against the other run's rules, or None when
    they can: the rule names one path, no rule of the other run is near() it, and none that names no
    path could record the same kind of event. others are the other run's recording() rules, label
    names that run."""

    rule = rule_of(form)
    if rule is None:
        return f"its rule `{form}` is in a form the comparison does not read"
    watched = paths_of(rule)
    if len(watched) != 1 or any(name == "path" and operator != "=" for name, operator, _ in rule["fields"]):
        return (
            f"its rule `{form}` watches no one path, and what such a rule records cannot be told apart by its "
            "text from what another rule records"
        )
    path = watched[0]
    if not plain(path):
        return f"its rule `{form}` names its path in a form the comparison does not compare"
    why = near(path, others, label)
    if why:
        return why
    for other_form, other in others:
        shared = kinds(rule) & kinds(other)
        if not paths_of(other) and shared:
            said = " or ".join(KIND_WORDS[kind] for kind in KIND_WORDS if kind in shared)
            return (
                f"the {label} run's rule `{other_form}` watches no path and could record the same kind of "
                f"event ({said})"
            )
    return None


def crossed(event: dict, others: list[tuple[str, dict | None]], label: str) -> str | None:
    """Why the other run's rules could have recorded this event through a path it names, or None. One
    system call can name two paths, as a rename or a link does, and a watch on either records it, so
    every path of the event must be plain and none near() a rule of the other run. A recording cuts a
    long field and ends it in "...", and the paths it cut off are not known."""

    text = (event.get("fields") or {}).get("paths") or ""
    if text.endswith("..."):
        return "its event's paths may be cut short, so not every path it names is known"
    if not text:
        return "its event names no path"
    # An empty piece is a path the recording could not read: it is not plain, so it gives no mark.
    named = text.split(", ")
    for path in named:
        if not plain(path):
            return f"its event names the path `{path}` in a form the comparison does not compare"
        why = near(path, others, label)
        if why:
            return why
    return None


def marks(mine: dict[str, set[str]], other: dict[str, set[str]], label: str) -> dict[str, str | None]:
    """For each audit key of one run, None when its events can carry the change's own mark, or why they
    cannot: every rule under the key must pass unmarked() against every rule of the other run, under
    any key or none. label names the other run. A key is only a label on rules, so its name counts for
    nothing: a key renamed, split, merged or kept with an old rule is no mark by what its rules watch."""

    others = recorders(other)
    found: dict[str, str | None] = {}
    for key, forms in sorted(mine.items()):
        if key:
            reasons = [unmarked(form, others, label) for form in sorted(forms)] or ["it has no rule"]
            found[key] = next((reason for reason in reasons if reason), None)
    return found


def sensor_lines(recording: dict, sensor: str, keys: set[str] | None = None) -> dict[str, list[str]]:
    """The events one sensor recorded for each step, as "<kind>: <text>" lines in time order, only
    those of these audit keys when keys are given. A recording keeps at most a few hundred events of
    a step: these are the ones it kept."""

    found: dict[str, list[str]] = collections.defaultdict(list)
    for event in recording["events"]:
        if event["sensor"] == sensor and (keys is None or (event.get("fields") or {}).get("key") in keys):
            found[event["step"]].append(
                f"{event['kind']}: {event['text']}" if event["text"] else event["kind"]
            )
    return found


def only_in(lines: list[str], other: list[str]) -> list[str]:
    """The lines of one side that the other side does not have as often, in their order."""

    left, found = collections.Counter(other), []
    for line in lines:
        if left[line]:
            left[line] -= 1
        else:
            found.append(line)
    return found


def records_of(sensor: str, before: list[str], after: list[str]) -> dict:
    """What one sensor recorded for a step in one run and not in the other, the first KEPT_LINES of each."""

    new, gone = only_in(after, before), only_in(before, after)
    return {
        "sensor": sensor,
        "new": {"count": len(new), "lines": new[:KEPT_LINES]},
        "gone": {"count": len(gone), "lines": gone[:KEPT_LINES]},
    }


def by_step(recording: dict, part: str) -> dict[str, list[dict]]:
    found: dict[str, list[dict]] = collections.defaultdict(list)
    for item in recording[part]:
        found[item["step"]].append(item)
    return found


def mark_of(
    sides: tuple[tuple[dict, list[dict], list[dict], dict[str, str | None]], ...],
    rules: tuple[list[tuple[str, dict | None]], ...],
) -> dict | str:
    """Whether a change of the audit rules left its own mark on a step: one run holds nothing of the
    step, and every event the other holds of it is of an audit key whose every rule watches a path
    that no rule of the first run could have recorded, names no path that one could have, every one
    it recorded kept, with every alert on the step resting on those events alone. Then the step's
    move is carried by those events: without them that run too would hold nothing of it. sides is
    (step, its events, its alerts, the marks() of its run's keys) of the before and the after run, and
    rules the recorders() of each. The mark as {"run", "keys", "events"}, or why the step does not
    carry one."""

    holding = [number for number, (_, events, alerts, _) in enumerate(sides) if events or alerts]
    if len(holding) != 1:
        return "both runs hold events of it" if holding else "neither run holds an event of it"
    step, events, alerts, keys = sides[holding[0]]
    if sides[1 - holding[0]][0]["visibility"]["answer"] != "no telemetry":
        return "the other run does not say that no sensor recorded it"
    for event in events:
        key = (event.get("fields") or {}).get("key")
        if event["sensor"] != "auditd" or not key:
            return "not every event of it is auditd's under an audit key"
        if key not in keys:
            return f"its events' audit key `{key}` is on no rule of that run's audit rules"
        if keys[key]:
            return f"its events' audit key `{key}` gives no mark: {keys[key]}"
        why = crossed(event, rules[1 - holding[0]], ("before", "after")[1 - holding[0]])
        if why:
            return f"its event `{event['id']}` of the audit key `{key}` gives no mark: {why}"
    if step["visibility"].get("events") != len(events):
        return "the recording did not keep every event of it"
    ids = {event["id"] for event in events}
    if not all(alert.get("events") and set(alert["events"]) <= ids for alert in alerts):
        return "an alert on it does not rest on those events alone"
    return {
        "run": ("before", "after")[holding[0]],
        "keys": sorted({event["fields"]["key"] for event in events}),
        "events": len(events),
    }


def loose_alerts(alerts: tuple[list[dict], list[dict]], cause: tuple[set[str], set[str]]) -> list[str]:
    """The titles of the rules whose alerts on a step one run has and the other lacks, by rule, that do
    not rest on that run's events of cause alone. alerts and cause are the before and the after run's."""

    found = set()
    for number in (0, 1):
        others = {alert["rule"]["id"] for alert in alerts[1 - number]}
        for alert in alerts[number]:
            if alert["rule"]["id"] not in others and not (
                alert.get("events") and set(alert["events"]) <= cause[number]
            ):
                found.add(alert["rule"]["title"])
    return sorted(found)


def underneath(old: dict, new: dict, before: set[str], after: set[str]) -> list[str]:
    """What changed under a step's answers: whether a sensor recorded it, and which rules matched."""

    lines = []
    for step, words in ((new, "recorded now"), (old, "no longer recorded")):
        other = old if step is new else new
        if other["visibility"]["answer"] == "no telemetry" != step["visibility"]["answer"]:
            lines.append(f"{words}: {plural(step['visibility'].get('events', 0), 'event')}")
    lines += [f"matches now: {rule}" for rule in sorted(after - before)]
    lines += [f"no longer matches: {rule}" for rule in sorted(before - after)]
    return lines


def judged_fields(declared: str | None) -> tuple[str, ...]:
    """The fields a declared change can move. The other fields are its control."""

    if declared is None:
        return ()
    if declared == "detectors:lab":
        return ("outcome_with_lab_rules",)
    if declared.startswith("detectors:"):
        # Rules cannot make a sensor record a step: whether one did is the control.
        return ("outcome", "outcome_with_lab_rules")
    return ("recorded", "outcome", "outcome_with_lab_rules")


def direction(role: str, changes: list[tuple[str, str, str]]) -> str:
    """better, worse, or changed when the values are not ranked or move both ways. A step of role
    control must raise no alert, so for it an alert is worse and nothing else is ranked."""

    def rank(field: str, word: str) -> int | None:
        if field == "recorded":
            return None if role == "control" else RECORDED_RANK.get(word)
        if role == "control":
            return (0 if word == "alerted" else 1) if word in RANK else None
        return RANK.get(word)

    ways = set()
    for field, old, new in changes:
        first, second = rank(field, old), rank(field, new)
        ways.add(None if first is None or second is None or first == second else second > first)
    return {frozenset({True}): "better", frozenset({False}): "worse"}.get(frozenset(ways), "changed")


def price(before: dict, after: dict, declared: str, limited: bool = False) -> str:
    """What a gain cost, in the recording's own numbers, or why it holds none. Under a limit each run
    counted on a runner of its own, so the two numbers are each run's and their difference is not
    the change's price."""

    if declared == "detectors:lab":
        said = (
            "price not counted: the lab's rules that matched ordinary activity are left out of the "
            "recording before it is written"
        )
        notes = [
            f"{label}: {note.rstrip('.')}"
            for label, recording in (("before", before), ("after", after))
            for note in recording["notes"]
            if note.startswith("The run accepted")
        ]
        return said + (f" ({'; '.join(notes)})" if notes else "")

    def count(recording: dict, key: str, inside: str) -> str:
        holder = recording.get(inside) or {}
        return str(holder[key]) if key in holder else NOT_RECORDED

    alerts = f"published rules that alerted on ordinary activity: {count(before, 'false_alerts', 'score')} before, {count(after, 'false_alerts', 'score')} after"
    counted = alerts
    if declared.startswith("sensors:"):
        events = f"ordinary events: {count(before, 'events', 'ordinary')} before, {count(after, 'events', 'ordinary')} after"
        counted = f"{alerts}; {events}"
    if limited:
        return (
            "price not known: each run counted its ordinary activity on its own runner, and the two runners "
            f"differed, so what differs between the counts is not the change's price (each run's own, {counted})"
        )
    return f"price: {counted}"


def race(before: dict, after: dict) -> dict:
    """The time to the first alert on each side, only where some rules ran live on an attack path."""

    live = all(
        recording["kind"] == "attack path"
        and any(detector["when"] == "live" for detector in recording["network"]["detectors"])
        for recording in (before, after)
    )
    if not live:
        return {"why": "the rules ran after each run, so there is no race to compare"}
    return {
        side: {
            key: recording["score"][key]
            for key in ("first_alert_seconds", "goal_seconds")
            if key in recording["score"]
        }
        for side, recording in (("before", before), ("after", after))
    }


def lab_cited(recording: dict) -> set[str]:
    """The ids of the events that an alert of the lab's own rules rests on. A recording keeps the
    first few hundred events of a step and every later one a rule matched, so a lab rule can keep
    an event in one evaluation that the other leaves out."""

    return {
        found
        for alert in recording["alerts"]
        if alert["rule"].get("origin") == "lab"
        for found in alert.get("events", [])
    }


def not_one_run(before: dict, after: dict) -> list[str]:
    """Why two recordings are not one run whose telemetry was evaluated twice, with two sets of the
    lab's rules and nothing else changed: empty when they are. Everything a change of the lab's rules
    cannot move must be the same, not only alike: the run, its steps and their events, what happened,
    whether a sensor recorded each step, the published rules' matches and outcomes, the ordinary
    activity, and the verdict on every lab rule whose file is the same in both, which reads only
    that same run's tests, variants and ordinary activity."""

    problems = []
    for label, part in (("id", lambda r: r["id"]), ("CI run", lambda r: r["source"].get("run_url"))):
        first, second = part(before), part(after)
        if not first or first != second:
            problems.append(f"the two recordings do not name the same {label}")
    steps = (before["steps"], after["steps"])
    if [step["id"] for step in steps[0]] != [step["id"] for step in steps[1]]:
        problems.append("the two recordings do not hold the same steps in the same order")
    else:
        for old, new in zip(*steps, strict=True):
            fields = [
                field
                for field in ("happened", "recorded", "outcome")
                if value(old, field) != value(new, field)
            ]
            fields += [
                field
                for field in ("visibility", "first_event", "first_alert", "started", "ended")
                if (field == "visibility" and old[field].get("events") != new[field].get("events"))
                or (field != "visibility" and old.get(field) != new.get(field))
            ]
            if fields:
                problems.append(f"step `{new['id']}` differs in {', '.join(fields)}")
    kept = (
        {event["id"]: event for event in before["events"]},
        {event["id"]: event for event in after["events"]},
    )
    cited = (lab_cited(before), lab_cited(after))
    unlike = sorted(name for name in set(kept[0]) & set(kept[1]) if kept[0][name] != kept[1][name])
    alone = sorted(
        name
        for number in (0, 1)
        for name in set(kept[number]) - set(kept[1 - number])
        if name not in cited[number]
    )
    if unlike or alone:
        problems.append(
            f"the events differ: {len(unlike)} held by both differ, and {len(alone)} held by one only are not "
            "kept for an alert of the lab's rules"
        )

    def published(recording: dict) -> list[tuple]:
        return sorted(
            (
                alert["step"],
                alert["rule"]["id"],
                alert.get("time", ""),
                tuple(alert.get("events", [])),
                bool(alert.get("launcher_only")),
            )
            for alert in recording["alerts"]
            if alert["rule"].get("origin") != "lab"
        )

    if published(before) != published(after):
        problems.append("the published rules' alerts differ")
    if before.get("ordinary") != after.get("ordinary"):
        problems.append("the ordinary activity, or what the published rules matched in it, differs")
    verdicts = (lab_verdicts(before), lab_verdicts(after))
    if verdicts[0] is None or verdicts[1] is None:
        problems.append("a recording does not say how its run judged each of the lab's rules")
    else:
        lab = (lab_matches(before), lab_matches(after))
        for rule in sorted(set(verdicts[0]) & set(verdicts[1])):
            old, new = verdicts[0][rule], verdicts[1][rule]
            if old.get("digest") is None or old.get("digest") != new.get("digest"):
                continue
            flipped = (old["accepted"], old.get("reason")) != (new["accepted"], new.get("reason"))
            moved = {step for step, ids in lab[0].items() if rule in ids} != {
                step for step, ids in lab[1].items() if rule in ids
            }
            if flipped or moved:
                problems.append(
                    f"the lab's rule `{new['title']}` is the same file in both, and "
                    + ("was judged differently" if flipped else "matched other steps")
                )
    return problems


def changed_lab_rules(before: dict, after: dict) -> list[dict] | None:
    """The lab's rules that are new, gone, another text or the same text in another file in the after
    recording, each with how each run judged it, by title. None when a recording does not say how
    its run judged them."""

    verdicts = (lab_verdicts(before), lab_verdicts(after))
    if verdicts[0] is None or verdicts[1] is None:
        return None

    def judged(verdict: dict | None) -> dict | None:
        if verdict is None:
            return None
        return {key: verdict[key] for key in ("accepted", "reason", "file") if key in verdict}

    rows = []
    for rule in set(verdicts[0]) | set(verdicts[1]):
        old, new = verdicts[0].get(rule), verdicts[1].get(rule)
        same_text = old and new and old.get("digest") is not None and old.get("digest") == new.get("digest")
        if same_text and old.get("file") == new.get("file"):
            continue
        rows.append(
            {
                "rule": rule,
                "title": (new or old)["title"],
                "change": "new"
                if old is None
                else "gone"
                if new is None
                else "moved"
                if same_text
                else "changed",
                "before": judged(old),
                "after": judged(new),
            }
        )
    return sorted(rows, key=lambda row: row["title"])


def side(recording: dict, sha: str) -> dict:
    source = recording["source"]
    lab = next((detector for detector in recording["network"]["detectors"] if detector["id"] == "lab"), {})
    return {
        "sha256": sha,
        "id": recording["id"],
        **{
            key: source[key]
            for key in ("run_url", "environment", "commit", "defense_commit", "started")
            if key in source
        },
        **({"lab_rules_commit": lab["commit"]} if lab.get("commit") else {}),
    }


def compare(
    before: dict,
    after: dict,
    shas: tuple[str, str] = ("", ""),
    declared: str | None = None,
    two_runners: bool = False,
    one_run: bool = False,
) -> dict:
    """The delta of two recordings, as delta.json holds it. two_runners says that the two runs were
    made side by side, each on a fresh runner of its own, rather than one after the other on one.
    one_run says that the two are one run, its telemetry evaluated with two sets of the lab's rules."""

    refusals = []
    for label, recording in (("before", before), ("after", after)):
        if "setup" not in recording["source"]:
            refusals.append(
                f"the {label} recording has no source.setup, so what it was made with is not known"
            )
    by_id = not refusals
    if one_run:
        if declared != "detectors:lab":
            refusals.append(
                "one run evaluated twice can show only a change of the lab's rules, and the declared change is "
                + (f"{named(declared)}" if declared else "none")
            )
        refusals += [
            f"the two were said to be one run evaluated twice, but {problem}"
            for problem in not_one_run(before, after)
        ]
    if before["kind"] != after["kind"]:
        refusals.append(
            f"the before recording is a {before['kind']} and the after recording a {after['kind']}"
        )

    first, second = items(before), items(after)
    # A value not recorded on either side is not known to be the same: it differs.
    same = sorted(
        name
        for name in set(first) | set(second)
        if first.get(name) is not None and first.get(name) == second.get(name)
    )
    declared_parts = parts(declared, (before, after))
    differences = [
        {
            "what": name,
            "before": first.get(name),
            "after": second.get(name),
            **({"declared": True} if name in declared_parts else {}),
        }
        for name in sorted(set(first) | set(second))
        if name not in same
    ]
    if declared is not None:
        if not declared.startswith(("sensors:", "detectors:")) or declared not in set(first) | set(second):
            refusals.append(
                f"the declared change `{declared}` is not a sensor's settings or a detector's rules of these recordings"
            )
        elif declared not in {difference["what"] for difference in differences}:
            refusals.append(f"the declared change, {named(declared)}, is the same in both recordings")
        elif first.get(declared) is None or second.get(declared) is None:
            refusals.append(
                f"the declared change, {named(declared)}, is not recorded in both recordings, "
                "so it is not known to have changed"
            )
    for difference in differences:
        if difference.get("declared"):
            continue
        if difference["before"] is None and difference["after"] is None:
            refusals.append(
                f"not recorded in either recording: {named(difference['what'])}, so not known to be the same"
            )
            continue
        shown = [
            NOT_RECORDED if part is None else part for part in (difference["before"], difference["after"])
        ]
        refusals.append(f"also differed: {named(difference['what'])} ({shown[0]} before, {shown[1]} after)")
    # Two runs side by side in one CI run name that one run: anything else is not such a pair.
    urls = (before["source"].get("run_url"), after["source"].get("run_url"))
    if two_runners and not (urls[0] and urls[0] == urls[1]):
        refusals.append(
            "the two runs were said to be made side by side in one CI run, but the recordings "
            + ("name different CI runs" if all(urls) else "do not both name the CI run that made them")
        )
    # The lab's own code is not part of the setup: it differs between a pull request and main, and
    # a rule of the lab's own changes it too. It refuses nothing, and every verdict says it differed.
    code = {
        label: recording["source"].get("commit")
        for label, recording in (("before", before), ("after", after))
    }
    code["same"] = code["before"] is not None and code["before"] == code["after"]
    variation = "run variation" if code["same"] else "run variation or a change of the lab's code"
    claim = ONE_RUN if one_run else CLAIM

    earlier: dict[object, list[dict]] = collections.defaultdict(list)
    for step in before["steps"]:
        earlier[key_of(step, by_id)].append(step)
    pairs, new = [], []
    for step in after["steps"]:
        waiting = earlier.get(key_of(step, by_id))
        if waiting:
            pairs.append((waiting.pop(0), step))
        else:
            new.append(step)
    gone = [step for steps in earlier.values() for step in steps]
    in_order = [old["id"] for old, _ in pairs] == [old["id"] for old in before["steps"]]
    if new or gone:
        refusals.append(
            f"the two recordings are not of the same steps: {len(new)} only in the after recording, "
            f"{len(gone)} only in the before recording"
        )
    elif not in_order:
        refusals.append("the steps of the two recordings ran in another order")

    # Two runners of one CI run can get two images and kernels, and a pull request cannot choose them.
    # When those are all that refuse, a change that leaves a mark of its own is judged by that mark
    # alone, and any other change is refused with what to do about it.
    runner_rows = [
        difference
        for difference in differences
        if difference["what"].startswith(RUNNER)
        and not difference.get("declared")
        and difference["before"] is not None
        and difference["after"] is not None
    ]
    runner_reasons = [
        f"also differed: {named(row['what'])} ({row['before']} before, {row['after']} after)"
        for row in runner_rows
    ]
    runners_only = bool(runner_rows) and two_runners and sorted(refusals) == sorted(runner_reasons)
    runners_said = ", ".join(named(row["what"]) for row in runner_rows)
    # The mark is a key whose rules watch only paths that no rule of the other run could have recorded,
    # on events that name no path such a rule watches:
    # a key that only one run's events carry may be on a rule both runs have that fired on one runner
    # only, a key that only one run's rules name may be an old rule under a new name, and a new rule may
    # watch what an old one already covers.
    defined = (audit_watches(before), audit_watches(after))
    unsaid = [label for label, keys_ in zip(("before", "after"), defined, strict=True) if keys_ is None]
    limit = None
    if runners_only and declared in MARKS and unsaid:
        refusals.append(
            f"the two runners differed ({runners_said}), and "
            + (
                f"the {unsaid[0]} recording does not say what its"
                if len(unsaid) == 1
                else "neither recording says what its run's"
            )
            + " audit rules watch under each audit key, so no step can be shown to carry the change's "
            "own mark: write the recordings again with `bluefire-lab recording` from each run's folder, "
            "which holds the audit rules as they were loaded, or run the pair again"
        )
    elif runners_only and declared in MARKS:
        refusals = []
        limit = {
            "why": "the two runners differed",
            "differences": [row["what"] for row in runner_rows],
            "credits": f"only a step that carries the change's own mark: {MARKS[declared]}",
        }
    elif runners_only and declared:
        refusals.append(
            f"the two runners differed ({runners_said}), and a change of "
            f"{named(declared)} leaves no mark of its own on a step that tells its effect from theirs: run the "
            "pair again, which gives two new runners"
        )

    comparable = not refusals
    judged = judged_fields(declared)
    control = tuple(field for field in FIELDS if field not in judged)
    gain_price = price(before, after, declared, limit is not None) if comparable and declared else None
    rules_before, rules_after = matches(before), matches(after)
    lab_before, lab_after = lab_matches(before), lab_matches(after)
    lab_titles = {
        alert["rule"]["id"]: alert["rule"]["title"]
        for recording in (before, after)
        for alert in recording["alerts"]
        if alert["rule"].get("origin") == "lab"
    }
    verdicts = (lab_verdicts(before), lab_verdicts(after))
    # A sensor's settings can change a step only through what that sensor recorded of it.
    sensor = declared.partition(":")[2] if declared and declared.startswith("sensors:") else None
    kept = ({event["step"] for event in before["events"]}, {event["step"] for event in after["events"]})
    keys = (audit_keys(before), audit_keys(after))
    only = (set(keys[0]) - set(keys[1]), set(keys[1]) - set(keys[0]))
    marking = (
        (marks(defined[0], defined[1], "after"), marks(defined[1], defined[0], "before"))
        if limit is not None
        else ({}, {})
    )
    rules = (recorders(defined[0]), recorders(defined[1])) if limit is not None else ([], [])
    # The keys whose events a changed step lists: those only one run's events carry, and on two runners
    # that differed also those that can carry the mark, whose name the other run's events may carry too.
    listed_keys = tuple(
        only[number] | {key for key, why in marking[number].items() if not why} for number in (0, 1)
    )
    if sensor == "auditd":
        # Two runs of the same audit rules differ in text that is new in every run, such as temporary
        # file names and a password's salt, so the records of a key both runs' events carry are not listed.
        lines = (sensor_lines(before, sensor, listed_keys[0]), sensor_lines(after, sensor, listed_keys[1]))
        unchanged = f"sensor `{sensor}` recorded nothing of this step under an audit key that only one run's events carry"
    else:
        lines = (sensor_lines(before, sensor), sensor_lines(after, sensor)) if sensor else ({}, {})
        unchanged = f"sensor `{sensor}` recorded the same for this step in both runs"
    # Sysmon's events carry nothing like an audit key, so what its new settings recorded cannot be told
    # from what two runs of the same settings differ by.
    untold = (
        f"two runs of the same settings of sensor `{sensor}` already differ in what it records of a step, "
        "such as temporary file names, and nothing a recording holds tells what a change of those settings "
        "recorded from that"
    )
    events = (by_step(before, "events"), by_step(after, "events"))
    # A rule that matched only the launcher's start moves no outcome, and the mark leaves it out.
    alerts = tuple(
        by_step(
            {"alerts": [alert for alert in recording["alerts"] if not alert.get("launcher_only")]}, "alerts"
        )
        for recording in (before, after)
    )
    rows = []
    for old, step in pairs:
        changed = [
            (field, value(old, field), value(step, field))
            for field in FIELDS
            if value(old, field) != value(step, field)
        ]
        moved = [change for change in changed if change[0] in judged]
        varied = [change for change in changed if change[0] in control]
        touched = lab_before[old["id"]] ^ lab_after[step["id"]]
        # A lab rule that matched the step in one run only. A change of a sensor's settings can make an
        # unchanged lab rule match new telemetry, and that is its effect. A change of the lab's rules is
        # credited only with the rules whose file changed. A change of the published rules cannot make
        # any lab rule match, so every such rule moved by itself, and the outcome with the lab's rules
        # that moved with it is not the change's.
        if not touched or not declared or declared.startswith("sensors:"):
            unmoved = []
        elif declared == "detectors:lab":
            unmoved = unmoved_rules(touched, *verdicts) if moved else []
        elif any(field == "outcome_with_lab_rules" for field, _, _ in moved):
            unmoved = [
                f"the lab's rule `{lab_titles.get(rule, rule)}` matched it in one run only, and a change of "
                "the published rules cannot make a rule of the lab's own match"
                for rule in sorted(touched)
            ]
        else:
            unmoved = []
        records = (
            records_of(sensor, lines[0].get(old["id"], []), lines[1].get(step["id"], []))
            if sensor and changed
            else None
        )
        # A sensor's settings move a step only through what that sensor recorded of it: when the
        # recordings hold the step's events and none of the declared sensor's is the change's, the
        # credit an unchanged lab rule got above does not hold either.
        held = old["id"] in kept[0] or step["id"] in kept[1]
        if records and moved and held and not records["new"]["count"] and not records["gone"]["count"]:
            unmoved = [unchanged]
        elif records and moved and sensor != "auditd":
            unmoved = [untold]
        elif records and moved and held and limit is None:
            # As under a limit, the step's move rests on those events only when every alert that one run
            # has on it and the other lacks rests on them alone.
            unmoved = [
                f"the rule `{title}` matched it in one run only, on events other than those of an audit key "
                "that only one run's events carry"
                for title in loose_alerts(
                    (alerts[0].get(old["id"], []), alerts[1].get(step["id"], [])),
                    tuple(
                        {
                            event["id"]
                            for event in events[number].get(part["id"], [])
                            if event["sensor"] == "auditd"
                            and (event.get("fields") or {}).get("key") in listed_keys[number]
                        }
                        for number, part in enumerate((old, step))
                    ),
                )
            ]
        mark = (
            mark_of(
                tuple(
                    (
                        part,
                        events[number].get(part["id"], []),
                        alerts[number].get(part["id"], []),
                        marking[number],
                    )
                    for number, part in enumerate((old, step))
                ),
                rules,
            )
            if limit is not None and changed
            else None
        )
        if not changed:
            result, words = "same", "no change"
        elif not comparable:
            result, words = "no verdict", "no verdict: the comparison is refused"
        elif limit is not None and (varied or isinstance(mark, str)):
            # On two runners that differed, a step without the change's mark may have moved with them.
            said = (["the control changed too"] if varied else []) + (
                [f"the step does not carry the change's own mark ({mark})"] if isinstance(mark, str) else []
            )
            result, words = (
                "not attributable",
                f"not attributable: the two runners differed ({runners_said}), "
                + (", and ".join(said))
                + f", so this is {variation} or the runners' difference",
            )
        elif varied and moved:
            result, words = (
                "not attributable",
                f"not attributable: the control changed too, which is {variation}",
            )
        elif varied:
            result, words = "without cause", f"changed without a cause: {variation}, not an effect"
        elif unmoved:
            result, words = (
                "not attributable",
                f"not attributable: {'; '.join(unmoved)}, so this is {variation}",
            )
        else:
            result = direction(step["role"], moved)
            words = (
                f"{result} by the change's own mark, on two runners that differed: "
                if isinstance(mark, dict)
                else f"{result}: "
            ) + "; ".join(f"{old_} to {new_} {SAID[field]}" for field, old_, new_ in moved)
            if step["role"] == "control" and any(new_ == "alerted" for _, _, new_ in moved):
                words += " (a false alert: a step of role control must raise none)"
        rows.append(
            {
                "id": step["id"],
                **({"before_id": old["id"]} if old["id"] != step["id"] else {}),
                "role": step["role"],
                "title": step["title"],
                **({"technique": technique} if (technique := technique_of(step)) is not None else {}),
                "paired_by": "id" if by_id else "role, test and order",
                "before": {field: value(old, field) for field in FIELDS},
                "after": {field: value(step, field) for field in FIELDS},
                "changed": [field for field, _, _ in changed],
                "underneath": underneath(old, step, rules_before[old["id"]], rules_after[step["id"]])
                if changed
                else [],
                **({"records": records} if records else {}),
                **({"mark": mark} if isinstance(mark, dict) and result != "not attributable" else {}),
                "result": result,
                "verdict": words,
            }
        )
    tests = collections.Counter(
        row["technique"] for row in rows if row["role"] == "test" and "technique" in row
    )
    better = collections.Counter(
        row["technique"]
        for row in rows
        if row["role"] == "test" and "technique" in row and row["result"] == "better"
    )
    for row in rows:
        if row["result"] == "better":
            row["price"] = gain_price
            if row["role"] == "test" and "technique" in row:
                procedures = {"better": better[row["technique"]], "of": tests[row["technique"]]}
                row["procedures"] = procedures
                row["verdict"] += (
                    f", on {procedures['better']} of the {plural(procedures['of'], 'published procedure')} of "
                    f"{row['technique']} in the list"
                )
            row["verdict"] += f"; {gain_price}"
        if row["result"] in ("better", "worse", "changed") and not code["same"]:
            row["verdict"] += (
                "; the lab's code is not known to be the same, and the comparison does not check it"
            )
        if "mark" in row:
            keys_said = ", ".join(f"`{key}`" for key in row["mark"]["keys"])
            row["verdict"] += (
                f"; it rests on {plural(row['mark']['events'], 'event')} of the audit "
                f"{'key' if len(row['mark']['keys']) == 1 else 'keys'} {keys_said}, whose every rule in "
                f"the {row['mark']['run']} run watches a path that no rule of the "
                f"{'after' if row['mark']['run'] == 'before' else 'before'} run, as written, could have recorded, the only "
                f"events either run holds of the step, on two runners that differed ({runners_said})"
            )
        # A refused comparison of one run evaluated twice has not shown that its verdicts rest on one.
        if row["result"] != "same" and (comparable or not one_run):
            row["verdict"] += f"; {claim}"
    if limit is not None:
        limit["credited"] = sum(1 for row in rows if "mark" in row)
        limit["not_attributable"] = sum(1 for row in rows if row["result"] == "not attributable")

    def mark_said(marks_of: dict[str, str | None], key: str) -> dict:
        """On two runners that differed: whether events of a key can carry the change's own mark, and why not."""

        why = marks_of.get(key, "it is on no rule of its run")
        return {"mark": True} if why is None else {"mark": False, "no_mark": why}

    def listed(steps: list[dict]) -> list[dict]:
        return [
            {
                "id": step["id"],
                "role": step["role"],
                "title": step["title"],
                **({"technique": technique} if (technique := technique_of(step)) is not None else {}),
            }
            for step in steps
        ]

    return {
        "schema": SCHEMA,
        "claim": claim,
        "before": side(before, shas[0]),
        "after": side(after, shas[1]),
        "declared_change": declared,
        "runners": 2 if two_runners and urls[0] and urls[0] == urls[1] else None,
        # One run, its telemetry evaluated twice: only said, as the claim, when the two were said to be.
        "one_run": one_run,
        "lab_rules": changed_lab_rules(before, after) if declared == "detectors:lab" else None,
        "comparable": comparable,
        "limit": limit,
        "refused_because": refusals,
        "differences": differences,
        "same_in_both": same,
        "lab_code": code,
        "judged": list(judged),
        "control": {
            "fields": list(control),
            "same": sum(1 for row in rows if not set(row["changed"]) & set(control)),
            "of": len(rows),
            "varied": [row["id"] for row in rows if set(row["changed"]) & set(control)],
        },
        "counts": {
            "paired": len(rows),
            **{result: sum(1 for row in rows if row["result"] == result) for result in RESULTS},
            # Of the steps counted above as better, worse or changed, those credited by the change's own
            # mark alone on two runners that differed: a limited verdict, beside the counts it is part of.
            "by_mark": sum(1 for row in rows if "mark" in row),
            "new": len(new),
            "gone": len(gone),
        },
        "unexplained": [row["id"] for row in rows if row["result"] in ("without cause", "not attributable")],
        "steps": rows,
        "new": listed(new),
        "gone": listed(gone),
        "race": race(before, after),
        "audit_keys": {
            label: {
                key: {
                    "events": len(events),
                    "steps": sorted({event["step"] for event in events}),
                    **(mark_said(marks_of, key) if limit is not None else {}),
                }
                for key, events in sorted(found.items())
                if key in keys_of
            }
            for label, found, keys_of, marks_of in (
                ("only_before", keys[0], only[0], marking[0]),
                ("only_after", keys[1], only[1], marking[1]),
            )
        }
        if sensor == "auditd"
        else None,
    }


def markdown(delta: dict) -> str:
    """delta.json in a few lines and one table, for a job summary."""

    def cell(text: object) -> str:
        return str(text).replace("|", "\\|").replace("\n", " ")

    def step_label(step: dict) -> str:
        """A step title prefixed by its ATT&CK id only when the step has one."""

        return " ".join(part for part in (step.get("technique"), step["title"]) if part)

    def run(facts: dict) -> str:
        address = facts.get("run_url")
        label = address.rstrip("/").rpartition("/")[2] if address else facts["id"]
        made = f", commit `{facts['commit'][:8]}`" if "commit" in facts else ""
        defense, rules = facts.get("defense_commit"), facts.get("lab_rules_commit")
        if rules and rules != defense:
            # The lab's rules came from another commit than the sensor settings: one run evaluated twice.
            made += f", its sensor settings from commit `{(defense or NOT_RECORDED)[:8]}`, the lab's rules from commit `{rules[:8]}`"
        elif defense:
            made += (
                f", its rules and sensor settings from commit `{defense[:8]}`"
                if defense != facts.get("commit")
                else ", its rules and sensor settings from that commit"
            )
        return (
            f"[{label}]({address})" if address else f"`{label}`"
        ) + f", {facts.get('environment', '')}{made}"

    declared, runners, once = delta["declared_change"], delta.get("runners"), delta.get("one_run")
    lines = [
        "## One run, evaluated with two sets of the lab's rules"
        if once
        else "## A pair of runs, before and after the change"
        if runners == 2
        else "## Compared with an earlier recording",
        "",
        f"Before: {run(delta['before'])}. After: {run(delta['after'])}.",
        "",
        f"Declared change: {named(declared) if declared else 'none'}.",
        "",
    ]
    if once:
        alike = not any(
            reason.startswith("the two were said to be one run") for reason in delta["refused_because"]
        )
        lines += [
            "The rules are evaluated after a run, over the telemetry it recorded, so the list ran once, and its "
            "telemetry was evaluated twice: with the lab's rules of the base commit (before) and with the head's "
            "(after). Every event, every match and outcome of the published rules and the ordinary activity are "
            "the same in both by construction, and the comparison checked that they are"
            + (
                ", so there is no run variation and no difference of runners."
                if alike
                else ", and found that they are not: see below."
            ),
            "",
        ]
    limit = delta.get("limit")
    runner_rows = [
        row
        for row in delta["differences"]
        if row["what"].startswith(RUNNER) and row["before"] is not None and row["after"] is not None
    ]
    if runners == 2:
        lines += [
            "The two runs were made side by side in one CI run, each on a fresh runner of its own, not one "
            "after the other on one runner. So nothing the first run left behind could change the second"
            + (
                ", but the two runners differed: "
                + ", ".join(
                    f"{named(row['what'])} ({row['before']} before, {row['after']} after)"
                    for row in runner_rows
                )
                + "."
                if runner_rows
                else ", and what differs between two runners of the same image and kernel is part of the run "
                "variation."
            ),
            "",
        ]
    code = delta["lab_code"]
    if limit:
        lines += [
            "**A limited verdict, not like with like.** The two runners differed, and nothing else differed "
            "besides the declared change. So the change is credited only on a step that carries its own mark: "
            f"{MARKS.get(declared, 'its own mark')}. Every other step that differs is not attributable, since "
            "the runners' difference could have moved it. "
            f"{plural(limit['credited'], 'step')} credited by the mark, {limit['not_attributable']} not "
            "attributable. Run the pair again, which gives two new runners, for a verdict on every step.",
        ]
    elif delta["comparable"]:
        lines.append(
            "**Comparable.** The same steps, made with the same setup"
            + (" apart from the declared change" if declared else "")
            + ("." if code["same"] else "; the lab's code is not known to be the same.")
        )
        if not declared:
            lines.append(
                "Nothing was declared as changed, so a step that differs is not an effect: it is run "
                "variation, the noise floor"
                + ("." if code["same"] else ", or it comes from a change of the lab's code.")
            )
    else:
        lines += ["**No verdict.** The comparison is refused, and still lists what differed:", ""]
        others = [reason for reason in delta["refused_because"] if reason.startswith("also differed")]
        lines += [f"- {reason}" for reason in delta["refused_because"] if reason not in others]
        if others:
            lines.append(
                f"- {plural(len(others), 'thing')} other than the declared change differed: see the table"
            )
    lines.append("")
    if not code["same"]:
        commits = [
            f"`{commit[:8]}`" if commit else NOT_RECORDED for commit in (code["before"], code["after"])
        ]
        said = (
            f"The lab's code differed ({commits[0]} before, {commits[1]} after)"
            if code["before"] or code["after"]
            else "Neither recording says which commit of the lab's code made it"
        )
        lines += [
            f"{said}. The setup does not include the lab's code and the comparison does not check what a "
            "change of it did, so a step that differs may also come from it.",
            "",
        ]

    def shown(text: object) -> str:
        # A digest is shown by its start: delta.json holds it whole.
        text = NOT_RECORDED if text is None else str(text)
        return text[:12] if len(text) == 64 and all(digit in "0123456789abcdef" for digit in text) else text

    # A value recorded on neither side is not known to differ, only not known to be the same: a refusal says so.
    known_rows = [
        row for row in delta["differences"] if row["before"] is not None or row["after"] is not None
    ]

    def mark(row: dict) -> str:
        if limit and row["what"] in limit["differences"]:
            return " (the runners)"
        if not row.get("declared"):
            return ""
        return " (declared)" if row["what"] == declared else " (part of the declared change)"

    if known_rows:
        lines += ["| What differed | Before | After |", "|---|---|---|"]
        lines += [
            f"| {cell(named(row['what']))}{mark(row)} | "
            f"{cell(shown(row['before']))} | {cell(shown(row['after']))} |"
            for row in known_rows
        ]
        lines.append("")
    if delta["same_in_both"]:
        lines += ["Same in both: " + ", ".join(named(name) for name in delta["same_in_both"]) + ".", ""]
    if delta.get("lab_rules"):

        def judged(verdict: dict | None) -> str:
            if verdict is None:
                return "not there"
            return ("accepted" if verdict["accepted"] else "not accepted") + (
                f" ({verdict['reason']})" if verdict.get("reason") else ""
            )

        def change(row: dict) -> str:
            if row["change"] != "moved":
                return row["change"]
            files = (row["before"].get("file"), row["after"].get("file"))
            return f"the same text moved from {cell(str(files[0]))} to {cell(str(files[1]))}"

        lines += ["The lab's rules that differ, and how each evaluation judged them:", ""]
        lines += [
            f"- {cell(row['title'])}, {change(row)}: before {cell(judged(row['before']))}; after "
            f"{cell(judged(row['after']))}."
            for row in delta["lab_rules"]
        ]
        lines.append("")

    counts, control = delta["counts"], delta["control"]
    by = {row["paired_by"] for row in delta["steps"]} or {"id"}
    marked = collections.Counter(row["result"] for row in delta["steps"] if "mark" in row)
    tally = ", ".join(
        f"{counts[result]} {result}"
        + (
            f" ({marked[result]} of them by the change's own mark alone, on two runners that differed)"
            if marked[result]
            else ""
        )
        for result in RESULTS
        if counts.get(result)
    )
    lines += [
        f"{plural(counts['paired'], 'step')} paired by {' and '.join(sorted(by))}"
        + (f": {tally}" if tally else "")
        + f". {counts['new']} new and {counts['gone']} gone, listed and not counted.",
        "",
    ]
    if "role, test and order" in by:
        lines += [
            "A recording has no stable step ids, so each pair rests on its role, its test and its order.",
            "",
        ]
    said = [CONTROL[field] for field in control["fields"]]
    fields = ", ".join(said[:-1]) + (" and " if len(said) > 1 else "") + said[-1]
    why = "which the declared change cannot change" if declared else "all of them, since nothing was declared"
    variation = "run variation" if code["same"] else "run variation or a change of the lab's code"
    if limit:
        variation += " or the runners' difference"
    lines += [
        f"The control, {fields}, {why}: the same on {control['same']} of {plural(control['of'], 'paired step')}."
        + (f" A difference there is {variation}, not an effect." if control["varied"] else ""),
        "",
    ]
    differing = [row for row in delta["steps"] if row["result"] != "same"]
    if differing:
        lines += [
            "| Step | Test | What happened | Recorded | By the published rules | With the lab's rules | Verdict |",
            "|---|---|---|---|---|---|---|",
        ]
        for row in differing:
            moves = [
                row["before"][field]
                if row["before"][field] == row["after"][field]
                else f"{row['before'][field]} to {row['after'][field]}"
                for field in FIELDS
            ]
            why = row["verdict"] + (f" ({'; '.join(row['underneath'])})" if row["underneath"] else "")
            paired = "" if row["paired_by"] == "id" else " (paired by role, test and order)"
            lines.append(
                f"| `{cell(row['id'])}`{paired} | {cell(step_label(row))} | "
                + " | ".join(cell(move) for move in moves)
                + f" | {cell(why)} |"
            )
        lines.append("")
    recorded = [row for row in differing if "records" in row]
    if recorded:
        sensor = recorded[0]["records"]["sensor"]

        def listed(part: dict) -> str:
            shown = ["`" + cell(line).replace("`", "'") + "`" for line in part["lines"]]
            more = part["count"] - len(part["lines"])
            return (", ".join(shown) + (f", and {more} more" if more else "")) if shown else "none"

        which = (
            ", under an audit key that only one run's events carry"
            + (" or that can carry the change's own mark" if limit else "")
            + " (not by itself the change's own: the verdict says whether it is)"
            if sensor == "auditd"
            else ""
        )
        lines += [f"What sensor `{sensor}` recorded of each step above in one run only{which}:", ""]
        lines += [
            f"- `{cell(row['id'])}` {cell(step_label(row))}: only after, "
            f"{listed(row['records']['new'])}; only before, {listed(row['records']['gone'])}."
            for row in recorded
        ]
        lines.append("")
    if declared and declared.startswith("sensors:"):
        # What a sensor change did to the steps nobody saw, said also when it did nothing.
        def steps_of(rows: list[dict]) -> str:
            return "; ".join(f"`{cell(row['id'])}` {cell(step_label(row))}" for row in rows)

        now = [
            row
            for row in delta["steps"]
            if row["before"]["recorded"] == "no telemetry" and row["after"]["recorded"] == "recorded"
        ]
        still = [
            row
            for row in delta["steps"]
            if row["role"] == "test" and row["before"]["outcome"] == row["after"]["outcome"] == "unseen"
        ]
        lines.append(
            f"Recorded now, and by no sensor before: {steps_of(now)}."
            if now
            else "No step that no sensor recorded before is recorded now."
        )
        if still:
            lines.append(f"Unseen in both runs: {steps_of(still)}.")
        keys = delta.get("audit_keys")
        if keys is not None:

            def mark_words(part: dict) -> str:
                if "mark" not in part:
                    return ""
                return (
                    ", a key that can carry the change's own mark"
                    if part["mark"]
                    else f", no mark: {part['no_mark']}"
                )

            for label, words in (
                ("only_after", "only the after run's events carry"),
                ("only_before", "only the before run's events carry"),
            ):
                found = keys[label]
                lines.append(
                    f"Events of an audit key that {words}: "
                    + "; ".join(
                        f"`{cell(key)}`, {plural(part['events'], 'event')} of "
                        f"{plural(len(part['steps']), 'step')}{cell(mark_words(part))}"
                        for key, part in found.items()
                    )
                    + "."
                    if found
                    else f"No event of an audit key that {words}."
                )
            lines.append(
                "A recording holds only the records tied to a step; the whole audit log of each run is "
                "`audit.txt` in its artifact."
            )
        lines.append("")
    for label in ("new", "gone"):
        if delta[label]:
            names = "; ".join(f"`{step['id']}` {step_label(step)}" for step in delta[label])
            lines += [f"{label.capitalize()}: {cell(names)}.", ""]
    if "why" in delta["race"]:
        lines += [f"No race: {delta['race']['why']}.", ""]
    else:
        times = [
            f"{label}: "
            + (", ".join(f"{key} {seconds}" for key, seconds in delta["race"][label].items()) or NOT_RECORDED)
            for label in ("before", "after")
        ]
        lines += ["Race, in seconds from the first step: " + "; ".join(times) + ".", ""]
    lines += [
        f"All of this rests on {delta.get('claim', CLAIM)}."
        if delta["comparable"] or not once
        else "There is no verdict here: the comparison is refused.",
        "",
    ]
    return "\n".join(lines)


def main(
    before: Path,
    after: Path,
    out: Path,
    declared: str | None = None,
    two_runners: bool = False,
    one_run: bool = False,
) -> int:
    texts = [path.read_bytes() for path in (before, after)]
    recordings = [json.loads(text) for text in texts]
    delta = compare(
        *recordings, tuple(hashlib.sha256(text).hexdigest() for text in texts), declared, two_runners, one_run
    )
    out.mkdir(parents=True, exist_ok=True)
    (out / "delta.json").write_text(json.dumps(delta, indent=1) + "\n", encoding="utf-8")
    text = markdown(delta)
    (out / "delta.md").write_text(text, encoding="utf-8")
    print(text)
    return 0
