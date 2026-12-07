"""A finished range run judged from plain files of alerts, and a run's own alerts written as such files.

A plain alert file is what any product can export: one JSON object a line with
exactly `time`, `host`, `rule`, `severity` and `product`, each a string. `time`
is an ISO 8601 time with its zone, on the clock of the machine that hosted the
range, and `host` is the range's short host name, such as `web`. Severity and
product are opaque descriptions; this reader adds no product threshold and no
native attribution rule.

    bluefire-lab range alert-file <run folder> <file>... --defense <id> --out <report>
    bluefire-lab range alerts <run folder> --defense <id> [--counting] --out <file>

The first places each line on a step by its host and time alone and lays the
answer beside what the named defense of the run made of that step. A line
placed so is on a host of the step inside the step's window, and nothing shows
that it is about the step. A run that did not end sealed is refused, and so is
a file none of whose lines names a host of the run or has a time inside the
run: that is a file in another form or on another clock, not a quiet product.

The second writes that defense's own alerts of the run in the plain form,
every alert or only the alerts at a level that its judging counts, so that
both ways of judging can be read on one run.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ..report import count
from .recording import run_times
from .score import (
    ALERTS_FILE,
    COUNTED,
    GRACE,
    MATCHES_FILE,
    ORDINARY,
    WAZUH_KIND,
    Stretch,
    counts_as_alert,
    stretches,
)
from .spec import WAZUH_RULES

FIELDS = ("time", "host", "rule", "severity", "product")
FIELD_SET = frozenset(FIELDS)
# What an alert file says of a step.
ALERTED, NOT_ALERTED, UNDECIDED = "alerted", "not alerted", "undecided"
# The product of each kind of rules, as a line of a run's own alerts names it.
PRODUCTS = {WAZUH_KIND: "Wazuh", "sigma": "Sigma", "suricata": "Suricata"}
# What the run's own judging tied a line to, beside the step that its host and time placed it on:
# neither is the engine's own work, a cleanup, or nothing.
TIES = ("same step", "another step", "ordinary activity", "neither")
LIMITATION = (
    "Alert files alone cannot determine whether a step was seen without an alert, or whether a line placed "
    "on a step was about it."
)
METHOD = (
    "Each input line is already an alert. A line is placed on a step when it has an exact host on that step "
    "(its host or a declared target) and a time in the existing step window, including its "
    f"{GRACE}-second grace and any recorded cap. A time written to the second, with no fraction or a zero "
    "one, gets the window that the run's own judging gives such a time: it starts at the start of the second "
    "in which the step started and ends a second after the window's end. A line that matches distinct "
    "overlapping steps is reported ambiguous and assigned to neither; no precedence is invented. A step is "
    "alerted when a line is placed on it, undecided when its only matching lines are ambiguous, and not "
    "alerted otherwise. A line placed on a step by host and time is not shown to be about that step. Rule, "
    "severity, and product add no thresholds or tie rules."
)


class AlertFileError(ValueError):
    """A plain alert file or finished run does not meet this command's contract."""


@dataclass(frozen=True)
class Alert:
    """One validated line: its five fields as written, and where it is."""

    time: str
    host: str
    rule: str
    severity: str
    product: str
    # The zoned time as an absolute second, and whether it was written to the second.
    when: float
    whole: bool
    input: int
    line: int


@dataclass(frozen=True)
class Own:
    """One alert of a run's own files in the plain form, with what the run's judging made of it."""

    plain: dict[str, str]
    # An alert at its level counts as an alert for the defense.
    counts: bool
    origin: str | None
    # The step the run tied it to on evidence, never by time alone.
    step: str | None


def _object(where: str):
    def load(pairs: list[tuple[str, object]]) -> dict:
        document: dict = {}
        for key, value in pairs:
            if key in document:
                raise AlertFileError(f"{where}: repeats field {key}")
            document[key] = value
        return document

    return load


def _constant(where: str):
    def refuse(value: str) -> None:
        raise AlertFileError(f"{where}: non-finite JSON number {value} is not allowed")

    return refuse


def _text(document: dict, field: str, where: str) -> str:
    value = document[field]
    if not isinstance(value, str) or not value.strip():
        raise AlertFileError(f"{where}: {field} must be a non-empty string")
    return value


def _time(text: str, where: str) -> tuple[float, bool]:
    """A zoned time as an absolute second, and whether it has no fraction of a second or a zero one."""

    value = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        found = datetime.fromisoformat(value)
    except ValueError as error:
        raise AlertFileError(f"{where}: time must be an ISO 8601 time with a zone") from error
    if found.tzinfo is None or found.utcoffset() is None:
        raise AlertFileError(f"{where}: time must include a zone")
    return found.timestamp(), found.microsecond == 0


def read(files: Iterable[Path]) -> list[Alert]:
    """Read strict five-string-field alert lines, in file and line order."""

    paths = [Path(path) for path in files]
    if not paths:
        raise AlertFileError("give at least one alert file")
    alerts: list[Alert] = []
    for input_number, path in enumerate(paths, 1):
        with path.open(encoding="utf-8") as lines:
            for number, line in enumerate(lines, 1):
                where = f"{path}:{number}"
                try:
                    document = json.loads(
                        line,
                        object_pairs_hook=_object(where),
                        parse_constant=_constant(where),
                    )
                except json.JSONDecodeError as error:
                    raise AlertFileError(f"{where}: not one JSON object: {error.msg}") from error
                if not isinstance(document, dict):
                    raise AlertFileError(f"{where}: each line must be one JSON object")
                keys = frozenset(document)
                if keys != FIELD_SET:
                    missing = ", ".join(sorted(FIELD_SET - keys)) or "none"
                    extra = ", ".join(sorted(keys - FIELD_SET)) or "none"
                    raise AlertFileError(
                        f"{where}: fields must be exactly {', '.join(FIELDS)}; "
                        f"missing: {missing}; extra: {extra}"
                    )
                time = _text(document, "time", where)
                alerts.append(
                    Alert(
                        time,
                        _text(document, "host", where),
                        _text(document, "rule", where),
                        _text(document, "severity", where),
                        _text(document, "product", where),
                        *_time(time, where),
                        input_number,
                        number,
                    )
                )
    return alerts


def _manifest(folder: Path) -> dict:
    """The manifest of a finished run that is a result: one that ended sealed."""

    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise AlertFileError("manifest.json must hold one JSON object")
    if manifest.get("result") != "sealed":
        raise AlertFileError(
            f"the run did not end sealed (result {manifest.get('result')}, exit code "
            f"{manifest.get('exit_code')}, reason {manifest.get('reason')}): it is not a result, and none of "
            "it is judged"
        )
    return manifest


def _step_windows(manifest: dict, folder: Path) -> tuple[list[str], dict[str, list[Stretch]]]:
    records = (manifest.get("path") or {}).get("steps") or []
    if not isinstance(records, list) or not records:
        raise AlertFileError("manifest.json has no path steps")
    windows, _ = stretches(manifest.get("path"), folder)
    grouped: dict[str, list[Stretch]] = {}
    for window in windows:
        grouped.setdefault(window.step, []).append(window)

    step_ids: list[str] = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise AlertFileError("manifest.json has a path step without a string id")
        step = record["id"]
        if step in step_ids:
            raise AlertFileError(f'manifest.json repeats path step "{step}"')
        step_ids.append(step)
    return step_ids, grouped


def _defense(manifest: dict, defense_id: str) -> dict:
    """The one defense of that id that judged the run."""

    defenses = (manifest.get("score") or {}).get("defenses") or []
    found = [defense for defense in defenses if defense.get("id") == defense_id]
    if len(found) != 1:
        available = ", ".join(
            defense.get("id", "") for defense in defenses if isinstance(defense.get("id"), str)
        )
        raise AlertFileError(
            f'manifest.json has no one native defense "{defense_id}"'
            + (f" (available: {available})" if available else "")
        )
    if found[0].get("judged") is not True:
        raise AlertFileError(f'native defense "{defense_id}" was not judged')
    return found[0]


def _native(manifest: dict, defense_id: str, step_ids: Sequence[str]) -> dict[str, tuple[bool, str]]:
    records = _defense(manifest, defense_id).get("steps") or []
    if not isinstance(records, list):
        raise AlertFileError(f'native defense "{defense_id}" has no step results')
    native: dict[str, tuple[bool, str]] = {}
    allowed = {"alert", "telemetry only", "no telemetry", "not applicable"}
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise AlertFileError(f'native defense "{defense_id}" has a step without a string id')
        step = record["id"]
        if step in native:
            raise AlertFileError(f'native defense "{defense_id}" repeats step "{step}"')
        visibility = record.get("visibility")
        if visibility not in allowed:
            raise AlertFileError(f'native defense "{defense_id}" step "{step}" has no completed visibility')
        native[step] = visibility == "alert", visibility
    missing = [step for step in step_ids if step not in native]
    if missing:
        raise AlertFileError(f'native defense "{defense_id}" has no result for steps: {", ".join(missing)}')
    return native


def _sources(folder: Path, defense: dict) -> list[Path]:
    """The run's own alert files of a defense: the manager's alerts, and each of its rule sets' matches."""

    return [
        folder / (ALERTS_FILE if rules == WAZUH_RULES else MATCHES_FILE.format(rules))
        for rules in defense.get("rules") or []
    ]


def own(folder: Path, manifest: dict, defense_id: str) -> list[Own]:
    """Every alert of one defense of a run in the plain form, from the run's own files and in their order.

    Nothing is added and nothing left out: an alert on the engine's own work or
    on a host with no sensor of the defense is a line too, as in a product's
    whole export. `counts` is the run's own judging's decision for the alert's
    level (`score.counts_as_alert`), with the alert level the run was scored at.
    """

    alert_level = (manifest.get("score") or {}).get("alert_level")
    if not isinstance(alert_level, int):
        raise AlertFileError(
            "manifest.json does not say at which level a Wazuh alert counts (score.alert_level)"
        )
    found = []
    for path in _sources(folder, _defense(manifest, defense_id)):
        with path.open(encoding="utf-8") as documents:
            for number, text in enumerate(documents, 1):
                if not text.strip():
                    continue
                document = json.loads(text)
                labels, event, rule = (document.get(key) or {} for key in ("labels", "event", "rule"))
                kind = event.get("module")
                level = event.get("severity") if kind == WAZUH_KIND else labels.get("level")
                plain = {
                    "time": document.get("@timestamp"),
                    "host": (document.get("host") or {}).get("name"),
                    "rule": rule.get("name") or rule.get("description") or document.get("message"),
                    "severity": None if level is None else str(level),
                    "product": PRODUCTS.get(kind),
                }
                lacking = [
                    name for name, value in plain.items() if not isinstance(value, str) or not value.strip()
                ]
                if lacking:
                    raise AlertFileError(f"{path}:{number}: the alert has no {', '.join(lacking)}")
                found.append(
                    Own(
                        plain,
                        counts_as_alert(kind, level, alert_level),
                        labels.get("origin"),
                        labels.get("step_id") if labels.get("tied_by") in COUNTED else None,
                    )
                )
    return found


def _own(folder: Path, manifest: dict, defense_id: str, alerts: list[Alert]) -> list[Own] | None:
    """The run's own alert of each line, when the lines are exactly a file that `write` makes of this run.

    A file with no lines is nobody's: it has no line to look up.
    """

    if not alerts:
        return None
    try:
        every = own(folder, manifest, defense_id)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    given = [{field: getattr(alert, field) for field in FIELDS} for alert in alerts]
    for lines in (every, [line for line in every if line.counts]):
        if given == [line.plain for line in lines]:
            return lines
    return None


def _tie(line: Own, step: str) -> str:
    """What the run's judging tied one of its own alerts to, as seen from the step the line was placed on."""

    if line.step == step:
        return "same step"
    if line.step:
        return "another step"
    return "ordinary activity" if line.origin == ORDINARY else "neither"


def judge(folder: Path, files: Iterable[Path], defense_id: str) -> dict:
    """Compare coarse alert-file presence with one already judged native defense."""

    folder = Path(folder)
    manifest = _manifest(folder)
    alerts = read(files)
    step_ids, grouped = _step_windows(manifest, folder)
    native = _native(manifest, defense_id, step_ids)
    # The hosts that a step ran on or reached, and with them every host the range had.
    hosts = {host for windows in grouped.values() for window in windows for host in (window.host, *window.to)}
    known = sorted(hosts | set(manifest.get("containers") or ()))
    # When the run was, as its recording reads it: the times of its first and last Docker events, which a
    # retained run, and a run that `range rejudge` made of one, keep as `recording_clock`.
    began, finished = run_times(folder, manifest)
    started, ended = (_time(text, "the run's clock")[0] for text in (began, finished))
    # A file with lines of which none is on the run's hosts, or none in its time, is in the wrong form or
    # on the wrong clock: it is not a quiet product.
    if alerts and not any(alert.host in known for alert in alerts):
        none_of = (
            "the 1 alert line names no host"
            if len(alerts) == 1
            else f"none of the {len(alerts)} alert lines names a host"
        )
        raise AlertFileError(
            f"{none_of} of the run ({', '.join(known)}): host must be the range's short host name"
        )
    if alerts and not any(started <= alert.when <= ended for alert in alerts):
        none_of = (
            "the 1 alert line has no time"
            if len(alerts) == 1
            else f"none of the {len(alerts)} alert lines has a time"
        )
        raise AlertFileError(
            f"{none_of} inside the run, which lasted from {began} to {finished}: time must be on the clock "
            "of the machine that hosted the range, with its zone"
        )

    placed: dict[str, list[int]] = {step: [] for step in step_ids}
    doubtful: Counter[str] = Counter()
    ambiguous = []
    outside = unknown = 0
    for index, alert in enumerate(alerts):
        if alert.host not in hosts:
            unknown += 1
            continue
        candidates = [
            step
            for step in step_ids
            if any(
                window.on(alert.host) and window.holds(alert.when, alert.whole)
                for window in grouped.get(step, ())
            )
        ]
        if len(candidates) == 1:
            placed[candidates[0]].append(index)
        elif candidates:
            ambiguous.append({"input": alert.input, "line": alert.line, "steps": candidates})
            doubtful.update(candidates)
        else:
            outside += 1

    # For the run's own alerts, what the run's judging tied each placed line to.
    tied = _own(folder, manifest, defense_id, alerts)
    ties: Counter[str] = Counter()
    results = []
    for step in step_ids:
        lines = placed[step]
        said = ALERTED if lines else UNDECIDED if doubtful[step] else NOT_ALERTED
        native_alerted, visibility = native[step]
        has_window = step in grouped
        result = {
            "step": step,
            "has_window": has_window,
            "alert_file": said,
            "native_alerted": native_alerted,
            "native_visibility": visibility,
            "same": (said == ALERTED) == native_alerted if has_window and said != UNDECIDED else None,
            "lines_placed_by_host_and_time": len(lines),
            "lines_ambiguous": doubtful[step],
        }
        if tied is not None:
            here = Counter(_tie(tied[index], step) for index in lines)
            ties.update(here)
            result["lines_placed_native_same_step"] = here["same step"]
        results.append(result)
    report = {
        "defense": defense_id,
        "products": list(dict.fromkeys(alert.product for alert in alerts)),
        "alert_lines": len(alerts),
        "lines_placed_on_a_step": sum(len(lines) for lines in placed.values()),
        "lines_outside_every_window": outside,
        "lines_on_no_step_host": unknown,
        "ambiguous_alert_lines": ambiguous,
        "method": METHOD,
        "limitation": LIMITATION,
        "steps": results,
    }
    if tied is not None:
        report["lines_placed_by_native_tie"] = {name: ties[name] for name in TIES}
    return report


def _outside(folder: Path, out: Path) -> None:
    """Refuse to write among the run's own files: what either command writes would replace or join them."""

    if out.resolve().is_relative_to(folder.resolve()):
        raise AlertFileError("--out must not be inside the run folder")


def main(
    folder: Path,
    files: Iterable[Path],
    defense_id: str,
    out: Path,
) -> int:
    """Write one alert-file/native comparison report for a finished run."""

    folder, out = Path(folder), Path(out)
    paths = [Path(path) for path in files]
    try:
        _outside(folder, out)
        if any(out.resolve() == path.resolve() for path in paths):
            raise AlertFileError("--out must not be one of the alert files")
        report = judge(folder, paths, defense_id)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{folder}: alert files could not be judged: {error}", file=sys.stderr)
        return 1
    steps = report["steps"]
    said = Counter(step["alert_file"] for step in steps)
    differences = sum(step["same"] is False for step in steps)
    # An undecided step is compared with nothing, so it is not among the differences: say how many of them
    # native judging alerted on.
    missed = sum(step["alert_file"] == UNDECIDED and step["native_alerted"] for step in steps)
    ambiguous = len(report["ambiguous_alert_lines"])
    print(
        f"{out}: {count(report['alert_lines'], 'alert line')} for {defense_id}: "
        f"{report['lines_placed_on_a_step']} placed on a step by host and time, {ambiguous} ambiguous between "
        f"steps, {report['lines_outside_every_window']} outside every step's window, "
        f"{report['lines_on_no_step_host']} on a host no step has"
    )
    print(
        f"{count(len(steps), 'step')}: {said[ALERTED]} alerted, {said[NOT_ALERTED]} not alerted, "
        f"{said[UNDECIDED]} undecided; {differences} different from native judging"
        + (f"; native judging alerted on {missed} of the undecided" if said[UNDECIDED] else "")
    )
    ties = report.get("lines_placed_by_native_tie")
    if ties is not None:
        print(
            f"the run's own alerts: of the lines placed on a step, native judging tied {ties['same step']} to "
            f"that same step, {ties['another step']} to another step, {ties['ordinary activity']} to "
            f"ordinary activity and {ties['neither']} to neither"
        )
    print(LIMITATION)
    return 0


def write(folder: Path, defense_id: str, out: Path, counting: bool = False) -> int:
    """Write one defense's own alerts of a finished run as a plain alert file: every one, or with
    `counting` only those at a level that the run's own judging counts as an alert."""

    folder, out = Path(folder), Path(out)
    try:
        manifest = _manifest(folder)
        _outside(folder, out)
        every = own(folder, manifest, defense_id)
        lines = [line for line in every if line.counts] if counting else every
        out.write_text("".join(json.dumps(line.plain) + "\n" for line in lines), encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{folder}: the alerts could not be written: {error}", file=sys.stderr)
        return 1
    if counting:
        print(
            f"{out}: the alerts of {defense_id} at a level that counts as an alert, {len(lines)} of "
            f"{count(len(every), 'line')}"
        )
    else:
        print(f"{out}: every alert of {defense_id}, {count(len(lines), 'line')}")
    return 0
