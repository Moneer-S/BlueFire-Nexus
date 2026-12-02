"""The scoreboard shipped with BlueFire: the cases of one CI run of a range, side by side.

A scoreboard (``bluefire.scoreboard/1``, defined in ``docs/RECORDING.md``) is one
JSON document that the last job of a full run of a range's cases writes. For each
run of each case it says what stopped the attacker and where, what each defense
made of each step, and what each guard cost ordinary work. The lab checks it
against its JSON schema when it writes it.

At most one ships with BlueFire, as ``bluefire/data/scoreboard.json``. The service
serves it whole and read-only, and says so when none ships. It checks only what
the page needs before it lays the file out: that the file is a scoreboard and
holds its title, its source, its stages, its defenses and its cases.
"""

from __future__ import annotations

import json
from http import HTTPStatus
from importlib import resources
from typing import Any, Mapping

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


class ScoreboardError(ValueError):
    """A file that is not a scoreboard the page can lay out, with the reason in plain words."""


def shipped_file() -> Any:
    """Where the scoreboard that ships with BlueFire is, whether or not one ships: a
    path that can say whether it is a file and give its bytes."""

    return resources.files("bluefire.data").joinpath("scoreboard.json")


def read(payload: bytes) -> Mapping[str, Any]:
    """Parse one scoreboard file's bytes, or say why it is not a scoreboard."""

    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ScoreboardError(f"The file is not UTF-8 JSON: {exc}") from None
    if not isinstance(value, dict) or value.get("schema") != SCOREBOARD_SCHEMA:
        raise ScoreboardError(f"schema must be {SCOREBOARD_SCHEMA!r}.")
    for key, kind in _PARTS:
        if not isinstance(value.get(key), kind):
            raise ScoreboardError(f"{key} is missing or is not {kind.__name__}.")
    return value


def entry() -> dict[str, Any]:
    """What ``GET /api/v1/scoreboard`` returns: the shipped scoreboard whole, or
    ``null`` in its place when none ships."""

    file = shipped_file()
    if not file.is_file():
        return {"schema_version": ENTRY_SCHEMA, "scoreboard": None}
    try:
        board = read(file.read_bytes())
    except (OSError, ScoreboardError) as exc:
        raise APIError(
            HTTPStatus.CONFLICT,
            "scoreboard_unreadable",
            f"The shipped scoreboard could not be read: {exc}",
        ) from exc
    return {"schema_version": ENTRY_SCHEMA, "scoreboard": board}
