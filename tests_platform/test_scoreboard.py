from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterator

import pytest

from bluefire import scoreboard
from bluefire.api import generate_browser_bootstrap_capability
from bluefire.service import BlueFireService
from tests_platform.test_api import json_body, request, running_server

ROOT = Path(__file__).resolve().parents[1]


def small_scoreboard() -> dict[str, Any]:
    """One case with one run, written here in the shape the lab writes a scoreboard. No
    run made it and it is no result."""

    return {
        "schema": "bluefire.scoreboard/1",
        "title": "A range of one case",
        "source": {"repeats": 1},
        "stages": [{"id": "door", "title": "The front door"}],
        "defenses": [{"id": "rules", "name": "A rule set", "judged": "after"}],
        "cases": [
            {
                "id": "door-locked",
                "title": "The front door first, with a lock",
                "first_stage": "door",
                "guards": [{"id": "lock", "name": "A lock on the front door", "kind": "lock"}],
                "runs": [
                    {
                        "run_id": "run-1",
                        "recording_sha256": "a" * 64,
                        "goal_reached": False,
                        "goal_seconds": None,
                        "stops": [{"step": "s1", "stage": "door", "guard": "lock"}],
                        "steps": [
                            {
                                "id": "s1",
                                "stage": "door",
                                "happened": "blocked",
                                "verdicts": {"rules": "stopped"},
                            }
                        ],
                        "not_reached": ["s2"],
                        "guard_costs": [],
                        "defenses": [
                            {
                                "id": "rules",
                                "alerted": 0,
                                "seen": 0,
                                "unseen": 0,
                                "false_alerts": 0,
                                "first_alert_seconds": None,
                            }
                        ],
                    }
                ],
                "agreement": {"runs": 1, "differences": []},
            }
        ],
        "left_out": [],
    }


@pytest.fixture
def service(tmp_path: Path) -> Iterator[BlueFireService]:
    instance = BlueFireService(
        project_root=ROOT, runs_dir=tmp_path / "runs", product_db_path=tmp_path / "product.sqlite3"
    )
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture
def shipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The place the service reads its shipped scoreboard from, moved to a file a test
    writes: no scoreboard is there until the test puts one."""

    path = tmp_path / "scoreboard.json"
    monkeypatch.setattr(scoreboard, "shipped_file", lambda: path)
    return path


def test_the_route_says_that_no_scoreboard_ships_when_none_does(
    service: BlueFireService, shipped: Path
) -> None:
    with running_server(
        service,  # type: ignore[arg-type]
        bootstrap_capability=generate_browser_bootstrap_capability(),
    ) as (server, _):
        status, headers, payload = request(server, "GET", "/api/v1/scoreboard")

    assert status == 200
    assert headers["Content-Type"] == "application/json; charset=utf-8"
    assert json_body(payload) == {
        "schema_version": "bluefire.scoreboard-entry.v1",
        "scoreboard": None,
    }


def test_the_route_serves_the_shipped_scoreboard_whole_and_only_reads(
    service: BlueFireService, shipped: Path
) -> None:
    board = small_scoreboard()
    shipped.write_text(json.dumps(board), encoding="utf-8")
    with running_server(
        service,  # type: ignore[arg-type]
        bootstrap_capability=generate_browser_bootstrap_capability(),
    ) as (server, _):
        served = request(server, "GET", "/api/v1/scoreboard")
        with_query = request(server, "GET", "/api/v1/scoreboard?case=door-locked")
        written = request(server, "POST", "/api/v1/scoreboard", body={"scoreboard": board})
        unauthenticated = request(server, "GET", "/api/v1/scoreboard", authenticated=False)

    assert served[0] == 200
    assert json_body(served[2]) == {
        "schema_version": "bluefire.scoreboard-entry.v1",
        "scoreboard": board,
    }
    assert with_query[0] == 400
    assert json_body(with_query[2])["error"]["code"] == "invalid_management_query"
    assert written[0] == 405 and written[1]["Allow"] == "GET"
    assert unauthenticated[0] in {401, 403}
    # The route wrote nothing: the file is as the test left it.
    assert json.loads(shipped.read_text(encoding="utf-8")) == board


def test_the_scoreboard_that_ships_is_served_and_opens_each_run_shipped_beside_it(
    service: BlueFireService,
) -> None:
    """The Scoreboard page opens a run in the live view where the app keeps its recording:
    each run of a case of range one shipped with the app is a run of the shipped scoreboard,
    the same file, and the first run of its case, the one the page draws and prices. The
    scripted stand-in's run through range one is of no case and is not on the scoreboard."""

    payload = (ROOT / "bluefire" / "data" / "scoreboard.json").read_bytes()
    entry = scoreboard.entry()
    board = entry["scoreboard"]
    runs = {run["run_id"]: run for case in board["cases"] for run in case["runs"]}
    first = {case["id"]: case["runs"][0]["run_id"] for case in board["cases"] if case["runs"]}
    kept = {item["id"] for item in service.recordings()["recordings"]}
    folder = ROOT / "bluefire" / "data" / "recordings"
    range_files = sorted(folder.glob("range-one-*.json"))
    case_files = [path for path in range_files if "case" in json.loads(path.read_bytes())]

    assert board == json.loads(payload)
    assert case_files
    for path in range_files:
        if path not in case_files:
            assert json.loads(path.read_bytes())["id"] not in runs
    for path in case_files:
        recording = json.loads(path.read_bytes())
        run = runs[recording["id"]]
        assert run["recording_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert recording["id"] in kept
        assert run["goal_reached"] == recording["score"]["goal_reached"]
        assert first[recording["case"]["id"]] == recording["id"]


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b"{not json", "The file is not UTF-8 JSON"),
        (json.dumps({"schema": "bluefire.recording/1"}).encode(), "schema must be"),
        (
            json.dumps({**small_scoreboard(), "cases": "none"}).encode(),
            "cases is missing or is not list.",
        ),
    ],
)
def test_a_shipped_file_that_is_no_scoreboard_is_refused_with_the_reason(
    service: BlueFireService, shipped: Path, payload: bytes, reason: str
) -> None:
    shipped.write_bytes(payload)
    with running_server(
        service,  # type: ignore[arg-type]
        bootstrap_capability=generate_browser_bootstrap_capability(),
    ) as (server, _):
        status, _, body = request(server, "GET", "/api/v1/scoreboard")

    assert status == 409
    error = json_body(body)["error"]
    assert error["code"] == "scoreboard_unreadable"
    assert reason in error["message"]
