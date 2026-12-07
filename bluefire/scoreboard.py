"""The scoreboard shipped with BlueFire: the cases of one CI run of a range, side by side.

A scoreboard (``bluefire.scoreboard/1``, defined in ``docs/RECORDING.md``) is one
JSON document that the last job of a full run of a range's cases writes. For each
run of each case it says what stopped the attacker and where, what each defense
made of each step, and what each guard cost ordinary work. The lab checks it
against its JSON schema when it writes it.

At most one ships with BlueFire, as ``bluefire/data/scoreboard.json``. Beside it
may ship ``bluefire/data/alert-file-judging.json``: what plain files of each
defense's alerts said about runs of that scoreboard, as the lab's workflow
``alert files`` wrote it. The service serves both whole and read-only, and says
so when one does not ship. It checks only what the page needs before it lays a
file out: that the scoreboard is a scoreboard and holds its title, its source,
its stages, its defenses and its cases, and that the judging holds the run it
read, its cases, its files and its steps.
"""

from __future__ import annotations

import json
from http import HTTPStatus
from importlib import resources
from typing import Any, Callable, Mapping

from .application_errors import APIError

SCOREBOARD_SCHEMA = "bluefire.scoreboard/1"
ENTRY_SCHEMA = "bluefire.scoreboard-entry.v1"
# What a scoreboard must hold for the page to lay it out, each with its JSON type.
_PARTS: tuple[tuple[str, type], ...] = (
    ("title", str),
    ("source", dict),
    ("stages", list),
    ("defenses", list),
    ("cases", list),
)
# What a judging from plain alert files must hold for the page to lay it out.
_ALERT_FILE_PARTS: tuple[tuple[str, type], ...] = (
    ("source_run", str),
    ("cases", list),
    ("files", list),
    ("steps", list),
)


class ScoreboardError(ValueError):
    """A file that is not a scoreboard the page can lay out, with the reason in plain words."""


def shipped_file() -> Any:
    """Where the scoreboard that ships with BlueFire is, whether or not one ships: a
    path that can say whether it is a file and give its bytes."""

    return resources.files("bluefire.data").joinpath("scoreboard.json")


def shipped_alert_files() -> Any:
    """Where the judging from plain alert files that ships beside the scoreboard is,
    whether or not one ships."""

    return resources.files("bluefire.data").joinpath("alert-file-judging.json")


def _json(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ScoreboardError(f"The file is not UTF-8 JSON: {exc}") from None


def _holding(value: dict[str, Any], parts: tuple[tuple[str, type], ...]) -> dict[str, Any]:
    for key, kind in parts:
        if not isinstance(value.get(key), kind):
            raise ScoreboardError(f"{key} is missing or is not {kind.__name__}.")
    return value


def read(payload: bytes) -> Mapping[str, Any]:
    """Parse one scoreboard file's bytes, or say why it is not a scoreboard."""

    value = _json(payload)
    if not isinstance(value, dict) or value.get("schema") != SCOREBOARD_SCHEMA:
        raise ScoreboardError(f"schema must be {SCOREBOARD_SCHEMA!r}.")
    return _holding(value, _PARTS)


def read_alert_files(payload: bytes) -> Mapping[str, Any]:
    """Parse the bytes of a judging from plain alert files, or say why the page cannot
    lay it out."""

    value = _json(payload)
    if not isinstance(value, dict):
        raise ScoreboardError("The file is not a JSON object.")
    return _holding(value, _ALERT_FILE_PARTS)


def _shipped(file: Any, parse: Callable[[bytes], Mapping[str, Any]], what: str) -> Any:
    """One shipped file, parsed, or None when it does not ship."""

    if not file.is_file():
        return None
    try:
        return parse(file.read_bytes())
    except (OSError, ScoreboardError) as exc:
        raise APIError(
            HTTPStatus.CONFLICT,
            "scoreboard_unreadable",
            f"The shipped {what} could not be read: {exc}",
        ) from exc


def entry() -> dict[str, Any]:
    """What ``GET /api/v1/scoreboard`` returns: the shipped scoreboard whole and the
    judging from plain alert files whole, each ``null`` in its place when it does not
    ship. Without a scoreboard the judging has no runs to be about, and is ``null``."""

    board = _shipped(shipped_file(), read, "scoreboard")
    if board is None:
        return {"schema_version": ENTRY_SCHEMA, "scoreboard": None, "alert_files": None}
    judging = _shipped(shipped_alert_files(), read_alert_files, "judging from plain alert files")
    return {"schema_version": ENTRY_SCHEMA, "scoreboard": board, "alert_files": judging}
