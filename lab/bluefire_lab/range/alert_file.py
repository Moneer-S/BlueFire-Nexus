"""Judge plain product alert files against a finished range run's step windows.

Every input line is one alert. Severity and product are opaque descriptions;
this reader adds no product threshold or native attribution rule.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .score import GRACE, Stretch, stretches

FIELDS = ("time", "host", "rule", "severity", "product")
FIELD_SET = frozenset(FIELDS)
LIMITATION = "Alert files alone cannot determine whether a step was seen or unseen."
METHOD = (
    "Each input line is already an alert. A step is alerted when a supplied line has an exact host on "
    f"that step (its host or a declared target) and a time in the existing step window, including its "
    f"{GRACE}-second grace and any recorded cap. A line that matches distinct overlapping steps is "
    "reported ambiguous and assigned to neither; no precedence is invented. Rule, severity, and product "
    "add no thresholds or tie rules."
)


class AlertFileError(ValueError):
    """A plain alert file or finished run does not meet this command's contract."""


@dataclass(frozen=True)
class Alert:
    """One validated line, with its zoned time reduced to an absolute second."""

    when: float
    host: str
    rule: str
    severity: str
    product: str
    input: int
    line: int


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


def _time(text: str, where: str) -> float:
    value = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        found = datetime.fromisoformat(value)
    except ValueError as error:
        raise AlertFileError(f"{where}: time must be an ISO 8601 time with a zone") from error
    if found.tzinfo is None or found.utcoffset() is None:
        raise AlertFileError(f"{where}: time must include a zone")
    return found.timestamp()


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
                        _time(time, where),
                        _text(document, "host", where),
                        _text(document, "rule", where),
                        _text(document, "severity", where),
                        _text(document, "product", where),
                        input_number,
                        number,
                    )
                )
    return alerts


def _step_windows(manifest: dict, folder: Path) -> tuple[list[str], dict[str, list[Stretch]]]:
    records = ((manifest.get("path") or {}).get("steps") or [])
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


def _native(
    manifest: dict, defense_id: str, step_ids: Sequence[str]
) -> dict[str, tuple[bool, str]]:
    defenses = ((manifest.get("score") or {}).get("defenses") or [])
    found = [defense for defense in defenses if defense.get("id") == defense_id]
    if len(found) != 1:
        available = ", ".join(
            defense.get("id", "") for defense in defenses if isinstance(defense.get("id"), str)
        )
        raise AlertFileError(
            f'manifest.json has no one native defense "{defense_id}"'
            + (f" (available: {available})" if available else "")
        )
    defense = found[0]
    if defense.get("judged") is not True:
        raise AlertFileError(f'native defense "{defense_id}" was not judged')
    records = defense.get("steps") or []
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
            raise AlertFileError(
                f'native defense "{defense_id}" step "{step}" has no completed visibility'
            )
        native[step] = visibility == "alert", visibility
    missing = [step for step in step_ids if step not in native]
    if missing:
        raise AlertFileError(
            f'native defense "{defense_id}" has no result for steps: {", ".join(missing)}'
        )
    return native


def judge(folder: Path, files: Iterable[Path], defense_id: str) -> dict:
    """Compare coarse alert-file presence with one already judged native defense."""

    folder = Path(folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise AlertFileError("manifest.json must hold one JSON object")
    alerts = read(files)
    step_ids, grouped = _step_windows(manifest, folder)
    native = _native(manifest, defense_id, step_ids)

    matches: dict[str, list[Alert]] = {step: [] for step in step_ids}
    unmatched = 0
    ambiguous = []
    for alert in alerts:
        candidates = [
            step
            for step in step_ids
            if any(
                window.on(alert.host) and window.holds(alert.when, False)
                for window in grouped.get(step, ())
            )
        ]
        if len(candidates) == 1:
            matches[candidates[0]].append(alert)
        elif candidates:
            ambiguous.append({"input": alert.input, "line": alert.line, "steps": candidates})
        else:
            unmatched += 1

    results = []
    for step in step_ids:
        matched = matches[step]
        alert_file = bool(matched)
        native_alerted, visibility = native[step]
        has_window = step in grouped
        results.append(
            {
                "step": step,
                "has_window": has_window,
                "alert_file_alerted": alert_file,
                "native_alerted": native_alerted,
                "native_visibility": visibility,
                "same": alert_file == native_alerted if has_window else None,
                "matching_alerts": len(matched),
            }
        )
    return {
        "defense": defense_id,
        "products": list(dict.fromkeys(alert.product for alert in alerts)),
        "alert_lines": len(alerts),
        "unmatched_alert_lines": unmatched,
        "ambiguous_alert_lines": ambiguous,
        "method": METHOD,
        "limitation": LIMITATION,
        "steps": results,
    }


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
        protected = [folder / "manifest.json", *paths]
        if any(out.resolve() == path.resolve() for path in protected):
            raise AlertFileError("--out must not overwrite manifest.json or an alert input")
        report = judge(folder, paths, defense_id)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{folder}: alert files could not be judged: {error}", file=sys.stderr)
        return 1
    differences = sum(step["same"] is False for step in report["steps"])
    print(
        f"{out}: {len(report['steps'])} steps for {defense_id}, "
        f"{differences} different from native judging"
    )
    ambiguous = len(report["ambiguous_alert_lines"])
    if ambiguous:
        print(f"ambiguous alert lines: {ambiguous}; assigned to no overlapping step")
    print(LIMITATION)
    return 0
