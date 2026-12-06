"""The measurement of plain alert files on kept runs: its two tables, and the three things that fail it."""

import json
from pathlib import Path

import pytest
import range_alert_files as measured
from test_range_alert_file import own_run


def test_each_file_and_each_step_is_a_row_beside_the_runs_own_judging(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    own_run(tmp_path / "run")
    out = tmp_path / "judging.json"

    code = measured.main(
        [str(out), str(tmp_path / "work"), str(tmp_path / "run"), "--every-alert-lines", "small=7"]
    )

    found = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    assert found["source_run"] == "https://github.com/example/lab/actions/runs/1"
    assert found["cases"] == [{"case": "small", "run_id": "20261201T000000Z-abc123", "steps": 3}]
    file = {"case": "small", "defense": "chosen"}
    assert found["files"] == [
        {
            **file,
            "file": "every alert",
            "lines": 7,
            "placed_on_a_step": 5,
            "ambiguous": 0,
            "outside_every_window": 1,
            "on_a_host_no_step_has": 1,
            "placed_and_tied_to_that_step": 2,
            "placed_and_tied_to_another_step": 1,
            "placed_and_tied_to_ordinary_activity": 1,
            "placed_and_tied_to_neither": 1,
        },
        {
            **file,
            "file": "counting alerts",
            "lines": 2,
            "placed_on_a_step": 2,
            "ambiguous": 0,
            "outside_every_window": 0,
            "on_a_host_no_step_has": 0,
            "placed_and_tied_to_that_step": 2,
            "placed_and_tied_to_another_step": 0,
            "placed_and_tied_to_ordinary_activity": 0,
            "placed_and_tied_to_neither": 0,
        },
    ]
    assert [
        (
            row["step"],
            row["full_judging"],
            row["every_alert"],
            row["every_alert_lines_placed"],
            row["every_alert_lines_placed_and_tied_to_the_step"],
            row["counting_alerts"],
            row["counting_alerts_lines_placed"],
            row["counting_alerts_lines_placed_and_tied_to_the_step"],
        )
        for row in found["steps"]
    ] == [
        ("t01", "alerted", "alerted", 2, 1, "alerted", 1, 1),
        ("t02", "alerted", "alerted", 3, 1, "alerted", 1, 1),
        ("t03", "not run", "not alerted", 0, 0, "not alerted", 0, 0),
    ]
    said = capsys.readouterr()
    assert "| `chosen` | 2: t01, t02 | 2: t01, t02 | 2: t01, t02 | 5 of 7 | 2 |" in said.out
    assert "They differ from the full judging on no step." in said.out
    # What the lab's commands print is in the log, and not in the summary.
    assert "every alert of chosen, 7 lines" in said.err and "every alert of chosen" not in said.out
    # The same run folder gives the same bytes again: nothing of the moment or the place is in them.
    again = tmp_path / "again.json"
    assert measured.main([str(again), str(tmp_path / "elsewhere"), str(tmp_path / "run")]) == 0
    assert again.read_bytes() == out.read_bytes()


def test_a_file_of_every_alert_that_says_more_than_the_runs_judging_is_printed_and_fails_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    own_run(tmp_path / "run")
    # The run's judging counted no alert on t02, though alerts fall in its window.
    manifest = json.loads((tmp_path / "run" / "manifest.json").read_text(encoding="utf-8"))
    manifest["score"]["defenses"][0]["steps"][1]["visibility"] = "telemetry only"
    (tmp_path / "run" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    matches = tmp_path / "run" / "alerts.sigma.ecs.ndjson"
    matches.write_text(matches.read_text(encoding="utf-8").replace('"high"', '"medium"'), encoding="utf-8")

    code = measured.main([str(tmp_path / "judging.json"), str(tmp_path / "work"), str(tmp_path / "run")])

    said = capsys.readouterr().out
    assert code == 0
    assert "| `chosen` | 1: t01 | 2: t01, t02 | 1: t01 | 5 of 7 | 2 |" in said
    assert (
        "The files of every alert said alerted on 1 step (`chosen` t02) that the full judging did not count as "
        "alerted. On 1 of them the file of counting alerts placed no line"
    ) in said
    assert "0 as not seen and 1 as not run" in said


def test_a_file_of_counting_alerts_with_no_line_on_a_step_the_run_counted_as_alerted_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    own_run(tmp_path / "run")
    # The one alert on t02 at a level that counts is no longer at one, and the manifest still says alerted.
    matches = tmp_path / "run" / "alerts.sigma.ecs.ndjson"
    matches.write_text(matches.read_text(encoding="utf-8").replace('"high"', '"medium"'), encoding="utf-8")

    code = measured.main([str(tmp_path / "judging.json"), str(tmp_path / "work"), str(tmp_path / "run")])

    assert code == 1
    assert (
        "small, chosen: the file of counting alerts has no line on t02, which the run's own judging counted as "
        "alerted"
    ) in capsys.readouterr().err


def test_another_number_of_lines_than_the_caller_gave_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    own_run(tmp_path / "run")

    code = measured.main(
        [
            str(tmp_path / "judging.json"),
            str(tmp_path / "work"),
            str(tmp_path / "run"),
            "--every-alert-lines",
            "small=8",
        ]
    )

    assert code == 1
    assert "small: the files of every alert have [7] lines, and [8] were expected" in capsys.readouterr().err


def test_a_command_that_refuses_fails_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    own_run(tmp_path / "run")
    manifest = json.loads((tmp_path / "run" / "manifest.json").read_text(encoding="utf-8"))
    (tmp_path / "run" / "manifest.json").write_text(
        json.dumps({**manifest, "result": "invalid"}), encoding="utf-8"
    )

    code = measured.main([str(tmp_path / "judging.json"), str(tmp_path / "work"), str(tmp_path / "run")])

    said = capsys.readouterr()
    assert code == 1
    assert not (tmp_path / "judging.json").exists()
    assert "plain alert files could not be judged: `bluefire-lab range alerts" in said.err
    assert "refused, with exit code 1" in said.err
    assert said.out == ""
