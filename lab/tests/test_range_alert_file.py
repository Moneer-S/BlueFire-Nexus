"""Plain alert-file parsing and step-window judging, and a run's own alerts written as plain files."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from bluefire_lab import __main__ as cli
from bluefire_lab.range import alert_file

START = datetime(2026, 12, 1, tzinfo=UTC)
# The fixture's run, on its machine's clock: its steps are within it.
BEGAN, FINISHED = "2026-11-30T23:59:00.000000Z", "2026-12-01T00:10:00.000000Z"


def _ns(seconds: float) -> int:
    return int((START.timestamp() + seconds) * 1e9)


def _line(
    time: str,
    host: str,
    rule: str = "rule-1",
    severity: str = "low",
    product: str = "Sigma",
) -> dict:
    return {
        "time": time,
        "host": host,
        "rule": rule,
        "severity": severity,
        "product": product,
    }


def _write(path: Path, lines: list[dict]) -> None:
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")


# t01's window runs to 6 s and t02's from 5 s to 11 s, so they overlap; t03 never started.
STEPS = [
    {"id": "t01", "host": "attacker", "to": "web", "started_ns": _ns(0), "ended_ns": _ns(1)},
    {"id": "t02", "host": "web", "started_ns": _ns(5), "ended_ns": _ns(6)},
    {"id": "t03", "host": "web"},
]
# Steps that start and end inside a second: t02 starts in the second that t01's window ends in, and t03
# is alone on its host.
INSIDE_SECONDS = [
    {"id": "t01", "host": "web", "started_ns": _ns(0.2), "ended_ns": _ns(1.3)},
    {"id": "t02", "host": "web", "started_ns": _ns(6.6), "ended_ns": _ns(7.0)},
    {"id": "t03", "host": "build", "started_ns": _ns(20.6), "ended_ns": _ns(21.0)},
]


def _run(
    folder: Path,
    steps: list[dict] = STEPS,
    visibility: tuple[str, ...] = ("alert", "no telemetry", "not applicable"),
    result: str = "sealed",
) -> None:
    folder.mkdir()
    manifest = {
        "case": "small",
        "run_id": "20261201T000000Z-abc123",
        "run_url": "https://github.com/example/lab/actions/runs/1",
        "result": result,
        "exit_code": 0 if result == "sealed" else 3,
        "reason": None if result == "sealed" else "after path: a host reached an address outside the range",
        "containers": {
            host: {"name": f"bluefire-lab-small-{host}"} for host in ("attacker", "web", "build", "manager")
        },
        "path": {"steps": steps},
        "score": {
            "alert_level": 12,
            "defenses": [
                {
                    "id": "chosen",
                    "name": "The stock rules and a rule set",
                    "judged": True,
                    "rules": ["wazuh", "sigma"],
                    "steps": [
                        {"id": step["id"], "visibility": seen}
                        for step, seen in zip(steps, visibility, strict=True)
                    ],
                }
            ],
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    # Its first and last Docker events, at BEGAN and FINISHED: when the run was, as its recording reads it.
    _write(folder / "docker-events.ndjson", [{"timeNano": _ns(-60)}, {"timeNano": _ns(600)}])


def _judge(folder: Path, out: Path, *files: Path) -> int:
    return cli.main(
        ["range", "alert-file", str(folder), *map(str, files), "--defense", "chosen", "--out", str(out)]
    )


def _steps(out: Path) -> dict[str, tuple]:
    """What a report says of each step: the file's word, whether that is the native answer, and its lines."""

    report = json.loads(out.read_text(encoding="utf-8"))
    return {
        step["step"]: (
            step["alert_file"],
            step["same"],
            step["lines_placed_by_host_and_time"],
            step["lines_ambiguous"],
        )
        for step in report["steps"]
    }


def test_reader_accepts_exact_five_string_fields_and_zoned_times(tmp_path: Path) -> None:
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"
    _write(first, [_line("2026-12-01T00:00:00Z", "web", severity="12", product="Wazuh")])
    _write(
        second,
        [_line("2026-11-30T18:00:00-06:00", "build", severity="high", product="Sigma")],
    )

    read = alert_file.read([first, second])

    assert [alert.product for alert in read] == ["Wazuh", "Sigma"]
    assert read[0].when == read[1].when


@pytest.mark.parametrize(
    ("time", "microseconds", "whole"),
    [
        # A zone with no colon, as Wazuh writes the times of its alerts.
        ("2026-12-01T00:00:00.787+0000", 787000, False),
        ("2026-11-30T18:00:00-0600", 0, True),
        # A fraction of a second of other than three or six digits. Digits after the sixth are dropped.
        ("2026-12-01T00:00:00.5Z", 500000, False),
        ("2026-12-01T00:00:00.25Z", 250000, False),
        ("2026-12-01T00:00:00.1234+0000", 123400, False),
        ("2026-12-01T00:00:00.12345Z", 123450, False),
        ("2026-12-01T00:00:00.123456789Z", 123456, False),
        # A fraction of zeros is a time to the second.
        ("2026-12-01T00:00:00.0Z", 0, True),
        ("2026-12-01T00:00:00.000000000+0000", 0, True),
    ],
)
def test_a_zone_with_no_colon_and_a_fraction_of_any_number_of_digits_are_read(
    tmp_path: Path, time: str, microseconds: int, whole: bool
) -> None:
    path = tmp_path / "alerts.jsonl"
    _write(path, [_line(time, "web")])

    [alert] = alert_file.read([path])

    assert (alert.when, alert.whole) == ((START + timedelta(microseconds=microseconds)).timestamp(), whole)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            json.dumps(
                {
                    "time": "2026-12-01T00:00:00Z",
                    "host": "web",
                    "rule": "r",
                    "product": "Sigma",
                }
            ),
            "missing: severity",
        ),
        (
            json.dumps({**_line("2026-12-01T00:00:00Z", "web"), "detector": "d"}),
            "extra: detector",
        ),
        (
            json.dumps({**_line("2026-12-01T00:00:00Z", "web"), "severity": 12}),
            "severity must be a non-empty string",
        ),
        (
            json.dumps(_line("2026-12-01T00:00:00", "web")),
            "time must include a zone",
        ),
        (
            '{"time":"2026-12-01T00:00:00Z","host":"web","host":"build",'
            '"rule":"r","severity":"high","product":"Sigma"}',
            "repeats field host",
        ),
        ("[]", "each line must be one JSON object"),
    ],
)
def test_reader_refuses_any_line_outside_the_exact_contract(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "alerts.jsonl"
    path.write_text(text + "\n", encoding="utf-8")

    with pytest.raises(alert_file.AlertFileError, match=message):
        alert_file.read([path])


def test_cli_compares_each_step_by_exact_host_and_the_existing_window(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    sigma, suricata = tmp_path / "sigma.jsonl", tmp_path / "suricata.jsonl"
    _write(
        sigma,
        [
            # This is inside both overlapping windows, so it is ambiguous.
            _line("2026-12-01T00:00:06Z", "web"),
        ],
    )
    _write(
        suricata,
        [
            # t02's window ends at 11 s, and a second later for a time to the second. Severity remains
            # descriptive.
            _line(
                "2026-12-01T00:00:11Z",
                "web",
                rule="packet-1",
                severity="informational",
                product="Suricata",
            ),
            # With a fraction of a second, the window ends at 11 s.
            _line(
                "2026-12-01T00:00:11.001Z",
                "web",
                rule="outside",
                severity="critical",
                product="Suricata",
            ),
            _line(
                "2026-12-01T00:00:06Z",
                "Web",
                rule="wrong-case",
                severity="critical",
                product="Suricata",
            ),
        ],
    )
    out = tmp_path / "comparison.json"

    code = _judge(folder, out, sigma, suricata)

    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    assert report["products"] == ["Sigma", "Suricata"]
    assert report["alert_lines"] == 4
    assert report["lines_placed_on_a_step"] == 1
    assert report["lines_outside_every_window"] == 1
    assert report["lines_on_no_step_host"] == 1
    assert report["ambiguous_alert_lines"] == [{"input": 1, "line": 1, "steps": ["t01", "t02"]}]
    assert [
        (
            step["step"],
            step["has_window"],
            step["alert_file"],
            step["native_alerted"],
            step["native_visibility"],
            step["same"],
            step["lines_placed_by_host_and_time"],
            step["lines_ambiguous"],
        )
        for step in report["steps"]
    ] == [
        # Its only matching line is ambiguous: the file says neither that it alerted nor that it did not.
        ("t01", True, "undecided", True, "alert", None, 0, 1),
        ("t02", True, "alerted", False, "no telemetry", False, 1, 1),
        ("t03", False, "not alerted", False, "not applicable", None, 0, 0),
    ]
    said = capsys.readouterr().out
    assert (
        "4 alert lines for chosen: 1 placed on a step by host and time, 1 ambiguous between steps, 1 outside "
        "every step's window, 1 on a host no step has"
    ) in said
    assert (
        "3 steps: 1 alerted, 1 not alerted, 1 undecided; 1 different from native judging; native judging "
        "alerted on 1 of the undecided"
    ) in said
    assert alert_file.LIMITATION in said


@pytest.mark.parametrize("time", ["2026-12-01T00:00:06Z", "2026-12-01T00:00:06.000000Z"])
def test_a_time_to_the_second_near_a_boundary_is_ambiguous_and_leaves_its_steps_undecided(
    tmp_path: Path, capsys: pytest.CaptureFixture, time: str
) -> None:
    folder = tmp_path / "run"
    _run(folder, INSIDE_SECONDS, ("no telemetry", "alert", "no telemetry"))
    # The second in which t02 started, at 6.6 s: t01's window ends in it, at 6.3 s. A line that t02
    # caused, written to the second, reads 6 s.
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    _write(alerts, [_line(time, "web")])

    code = _judge(folder, out, alerts)

    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["ambiguous_alert_lines"] == [
        {"input": 1, "line": 1, "steps": ["t01", "t02"]}
    ]
    assert _steps(out) == {
        "t01": ("undecided", None, 0, 1),
        "t02": ("undecided", None, 0, 1),
        "t03": ("not alerted", True, 0, 0),
    }
    # No line was placed: the counts say where the line went, and the step that native judging alerted on is
    # said to be left undecided, so that "0 different" does not read as agreement.
    said = capsys.readouterr().out
    assert (
        "for chosen: 0 placed on a step by host and time, 1 ambiguous between steps, 0 outside every step's "
        "window, 0 on a host no step has"
    ) in said
    assert (
        "3 steps: 0 alerted, 1 not alerted, 2 undecided; 0 different from native judging; native judging "
        "alerted on 1 of the undecided"
    ) in said


def test_a_time_to_the_second_is_anywhere_in_its_second_and_one_with_a_fraction_is_not(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "run"
    _run(folder, INSIDE_SECONDS, ("no telemetry", "alert", "alert"))
    # t03 started at 20.6 s, alone on its host.
    whole, exact, out = tmp_path / "whole.jsonl", tmp_path / "exact.jsonl", tmp_path / "comparison.json"
    _write(whole, [_line("2026-12-01T00:00:20Z", "build")])
    _write(exact, [_line("2026-12-01T00:00:20.300Z", "build")])

    assert _judge(folder, out, whole) == 0
    assert _steps(out)["t03"] == ("alerted", True, 1, 0)
    assert _judge(folder, out, exact) == 0
    assert _steps(out)["t03"] == ("not alerted", False, 0, 0)
    assert json.loads(out.read_text(encoding="utf-8"))["lines_outside_every_window"] == 1


@pytest.mark.parametrize("host", ["WEB", "web.lab.example", "bluefire-lab-web", "172.18.0.4", "web "])
def test_a_file_none_of_whose_lines_names_a_host_of_the_run_is_refused_with_those_hosts(
    tmp_path: Path, capsys: pytest.CaptureFixture, host: str
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    _write(alerts, [_line("2026-12-01T00:00:00.500Z", host), _line("2026-12-01T00:00:07.500Z", host)])

    code = _judge(folder, out, alerts)

    said = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert (
        "none of the 2 alert lines names a host of the run (attacker, build, manager, web): host must be the "
        "range's short host name"
    ) in said.err
    assert "different from native judging" not in said.out


def test_lines_on_a_host_of_the_run_that_no_step_has_are_counted_and_are_a_result(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    # The range has a manager and a build host, and no step of this path ran on either or reached it.
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    _write(alerts, [_line("2026-12-01T00:00:00.500Z", "manager"), _line("2026-12-01T00:00:07.500Z", "build")])

    code = _judge(folder, out, alerts)

    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["lines_on_no_step_host"] == 2
    assert {said for said, *_ in _steps(out).values()} == {"not alerted"}
    assert (
        "0 placed on a step by host and time, 0 ambiguous between steps, 0 outside every step's window, 2 on a "
        "host no step has"
    ) in capsys.readouterr().out


@pytest.mark.parametrize("hour", ["01", "23"])
def test_a_file_none_of_whose_lines_is_inside_the_run_is_refused_with_when_the_run_was(
    tmp_path: Path, capsys: pytest.CaptureFixture, hour: str
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    # The run's alerts on a clock an hour ahead of the range machine's, or written an hour behind it.
    day = "2026-12-01" if hour == "01" else "2026-11-30"
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    _write(alerts, [_line(f"{day}T{hour}:00:00.500Z", "web"), _line(f"{day}T{hour}:00:07.500Z", "web")])

    code = _judge(folder, out, alerts)

    said = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert (
        f"none of the 2 alert lines has a time inside the run, which lasted from {BEGAN} to {FINISHED}"
        in (said.err)
    )
    assert "time must be on the clock of the machine that hosted the range, with its zone" in said.err


def test_a_rejudged_retained_run_is_judged_on_the_docker_times_it_keeps(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    # A retained run keeps the first and last times of its Docker events, not the events, and so does a run
    # that `range rejudge` made of it.
    (folder / "docker-events.ndjson").unlink()
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    manifest["recording_clock"] = {"started": BEGAN, "ended": FINISHED}
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    inside, later = tmp_path / "inside.jsonl", tmp_path / "later.jsonl"
    _write(inside, [_line("2026-12-01T00:00:00.500Z", "web")])
    _write(later, [_line("2026-12-01T01:00:00.500Z", "web")])

    assert _judge(folder, tmp_path / "inside.json", inside) == 0
    assert _steps(tmp_path / "inside.json")["t01"] == ("alerted", True, 1, 0)
    assert _judge(folder, tmp_path / "later.json", later) == 1
    assert (
        f"the 1 alert line has no time inside the run, which lasted from {BEGAN} to {FINISHED}"
        in capsys.readouterr().err
    )


def test_lines_on_the_runs_hosts_and_in_its_time_but_in_no_window_are_a_result(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    # Two lines inside the run, and one an hour before it: an export that spans more than the run is judged.
    _write(
        alerts,
        [
            _line("2026-12-01T00:00:30.500Z", "web"),
            _line("2026-12-01T00:05:00.500Z", "attacker"),
            _line("2026-11-30T23:00:00.500Z", "web"),
        ],
    )

    code = _judge(folder, out, alerts)

    assert code == 0
    assert _steps(out) == {
        "t01": ("not alerted", False, 0, 0),
        "t02": ("not alerted", True, 0, 0),
        "t03": ("not alerted", None, 0, 0),
    }
    said = capsys.readouterr().out
    assert (
        "3 alert lines for chosen: 0 placed on a step by host and time, 0 ambiguous between steps, 3 outside "
        "every step's window"
    ) in said
    assert "3 steps: 0 alerted, 3 not alerted, 0 undecided; 1 different from native judging" in said


def test_a_file_with_no_lines_is_a_quiet_product_and_a_result(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    alerts, out = tmp_path / "alerts.jsonl", tmp_path / "comparison.json"
    alerts.write_text("", encoding="utf-8")

    code = _judge(folder, out, alerts)

    assert code == 0
    assert {said for said, *_ in _steps(out).values()} == {"not alerted"}
    assert "0 alert lines for chosen: 0 placed on a step by host and time" in capsys.readouterr().out


def test_a_run_that_did_not_end_sealed_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    folder = tmp_path / "run"
    _run(folder, result="invalid")
    alerts, out, plain = tmp_path / "alerts.jsonl", tmp_path / "comparison.json", tmp_path / "own.jsonl"
    _write(alerts, [_line("2026-12-01T00:00:00.500Z", "web")])

    judged = _judge(folder, out, alerts)
    written = cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(plain)])

    said = capsys.readouterr()
    assert (judged, written) == (1, 1)
    assert not out.exists() and not plain.exists()
    assert said.err.count("the run did not end sealed (result invalid, exit code 3, reason after path") == 2
    assert "it is not a result, and none of it is judged" in said.err
    assert said.out == ""


def _alert(time: str, host: str, kind: str, level: object, rule: str, **labels: str) -> dict:
    """One alert as a run's own files hold it, with the fields the plain form is made of."""

    event = {"kind": "alert", "module": kind}
    if kind == "wazuh":
        # The manager's alert carries its rule's level as a number and its description as the rule's name.
        return {
            "@timestamp": time,
            "host": {"name": host},
            "event": {**event, "severity": level},
            "rule": {"id": "5712", "description": rule},
            "labels": labels,
        }
    return {
        "@timestamp": time,
        "host": {"name": host},
        "event": event,
        "rule": {"id": "a-rule", "name": rule},
        "labels": {**labels, "level": level},
    }


def own_run(folder: Path) -> None:
    """A run whose one defense has seven alerts of its own: four placed on a step it was tied to or not,
    one of ordinary activity, one on the manager and one after the last step."""

    _run(folder, visibility=("alert", "alert", "not applicable"))
    manager = [
        _alert(
            "2026-12-01T00:00:00.500000Z",
            "web",
            "wazuh",
            12,
            "brute force",
            origin="step",
            step_id="t01",
            tied_by="session",
        ),
        _alert("2026-12-01T00:00:02.500000Z", "web", "wazuh", 5, "cron job", origin="ordinary"),
        _alert("2026-12-01T00:00:08.250000Z", "manager", "wazuh", 3, "agent started", origin="unattributed"),
    ]
    matches = [
        _alert(
            "2026-12-01T00:00:09.100000Z",
            "web",
            "sigma",
            "high",
            "Shell From Web Server",
            origin="step",
            step_id="t02",
            tied_by="content",
        ),
        # In t02's window and tied to it by nothing more: that never counts for the step.
        _alert(
            "2026-12-01T00:00:09.200000Z",
            "web",
            "sigma",
            "low",
            "Curl Usage",
            origin="step",
            step_id="t02",
            tied_by="window",
        ),
        # Tied on evidence to another step than the one its time is in.
        _alert(
            "2026-12-01T00:00:09.300000Z",
            "web",
            "sigma",
            "medium",
            "Later Line",
            origin="step",
            step_id="t01",
            tied_by="account",
        ),
        _alert("2026-12-01T00:00:30.000000Z", "web", "sigma", "informational", "Idle", origin="ordinary"),
    ]
    _write(folder / "alerts.ecs.ndjson", manager)
    _write(folder / "alerts.sigma.ecs.ndjson", matches)


def test_a_runs_own_alerts_are_written_as_a_plain_file_with_nothing_added_or_left_out(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder, plain = tmp_path / "run", tmp_path / "every.jsonl"
    own_run(folder)

    code = cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(plain)])

    assert code == 0
    assert [json.loads(line) for line in plain.read_text(encoding="utf-8").splitlines()] == [
        _line("2026-12-01T00:00:00.500000Z", "web", "brute force", "12", "Wazuh"),
        _line("2026-12-01T00:00:02.500000Z", "web", "cron job", "5", "Wazuh"),
        _line("2026-12-01T00:00:08.250000Z", "manager", "agent started", "3", "Wazuh"),
        _line("2026-12-01T00:00:09.100000Z", "web", "Shell From Web Server", "high", "Sigma"),
        _line("2026-12-01T00:00:09.200000Z", "web", "Curl Usage", "low", "Sigma"),
        _line("2026-12-01T00:00:09.300000Z", "web", "Later Line", "medium", "Sigma"),
        _line("2026-12-01T00:00:30.000000Z", "web", "Idle", "informational", "Sigma"),
    ]
    assert len(alert_file.read([plain])) == 7
    assert f"{plain}: every alert of chosen, 7 lines" in capsys.readouterr().out


def test_counting_keeps_only_the_alerts_at_a_level_the_runs_judging_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder, plain = tmp_path / "run", tmp_path / "counting.jsonl"
    own_run(folder)
    # The range's alert level is in the manifest: an alert of the manager at 11 is below it, and one at
    # 12 is not. A rule set's alert counts at high or critical.
    below = _alert("2026-12-01T00:00:03.500000Z", "web", "wazuh", 11, "almost", origin="ordinary")
    with (folder / "alerts.ecs.ndjson").open("a", encoding="utf-8") as alerts:
        alerts.write(json.dumps(below) + "\n")

    code = cli.main(
        ["range", "alerts", str(folder), "--defense", "chosen", "--counting", "--out", str(plain)]
    )

    assert code == 0
    assert [json.loads(line) for line in plain.read_text(encoding="utf-8").splitlines()] == [
        _line("2026-12-01T00:00:00.500000Z", "web", "brute force", "12", "Wazuh"),
        _line("2026-12-01T00:00:09.100000Z", "web", "Shell From Web Server", "high", "Sigma"),
    ]
    said = capsys.readouterr().out
    assert f"{plain}: the alerts of chosen at a level that counts as an alert, 2 of 8 lines" in said


def test_the_runs_own_file_is_judged_with_how_many_placed_lines_the_run_tied_to_that_step(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder, plain, out = tmp_path / "run", tmp_path / "every.jsonl", tmp_path / "comparison.json"
    own_run(folder)
    # A second line of the ordinary activity, in t02's window: the ordinary activity and neither differ in count.
    ordinary = _alert("2026-12-01T00:00:10.500000Z", "web", "sigma", "low", "Health Check", origin="ordinary")
    with (folder / "alerts.sigma.ecs.ndjson").open("a", encoding="utf-8") as matches:
        matches.write(json.dumps(ordinary) + "\n")
    assert cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(plain)]) == 0

    code = _judge(folder, out, plain)

    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    counted = ("lines_placed_on_a_step", "lines_outside_every_window", "lines_on_no_step_host")
    assert [report[name] for name in counted] == [6, 1, 1]
    # Two lines are on t01 and four on t02 by host and time; the run tied one of each to that step.
    assert [
        (step["step"], step["lines_placed_by_host_and_time"], step["lines_placed_native_same_step"])
        for step in report["steps"]
    ] == [
        ("t01", 2, 1),
        ("t02", 4, 1),
        ("t03", 0, 0),
    ]
    assert report["lines_placed_by_native_tie"] == {
        "same step": 2,
        "another step": 1,
        "ordinary activity": 2,
        "neither": 1,
    }
    assert (
        "the run's own alerts: of the lines placed on a step, native judging tied 2 to that same step, "
        "1 to another step, 2 to ordinary activity and 1 to neither"
    ) in capsys.readouterr().out


def test_a_file_that_is_not_the_runs_own_says_nothing_of_the_runs_ties(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder, plain, out = tmp_path / "run", tmp_path / "every.jsonl", tmp_path / "comparison.json"
    own_run(folder)
    assert cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(plain)]) == 0
    # The same alerts as another product would export them: one rule under another name.
    lines = [json.loads(line) for line in plain.read_text(encoding="utf-8").splitlines()]
    _write(plain, [{**lines[0], "rule": "sshd brute force"}, *lines[1:]])

    code = _judge(folder, out, plain)

    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    assert report["lines_placed_on_a_step"] == 5
    assert "lines_placed_by_native_tie" not in report
    assert not any("lines_placed_native_same_step" in step for step in report["steps"])
    assert "the run's own alerts" not in capsys.readouterr().out


@pytest.mark.parametrize("name", ["alerts.sigma.ecs.ndjson", "recording.json", "manifest.json"])
def test_the_converter_refuses_to_write_inside_the_run_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture, name: str
) -> None:
    folder = tmp_path / "run"
    own_run(folder)
    # The defense's own alerts and the manifest, which the converter reads, and the run's recording, which it
    # does not.
    (folder / "recording.json").write_text('{"kept": true}\n', encoding="utf-8")
    before = (folder / name).read_text(encoding="utf-8")

    code = cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(folder / name)])

    assert code == 1
    assert (folder / name).read_text(encoding="utf-8") == before
    assert "--out must not be inside the run folder" in capsys.readouterr().err


@pytest.mark.parametrize(
    "out",
    [
        "run/recording.json",
        "run/manifest.json",
        "run/alerts.sigma.ecs.ndjson",
        "run/comparison.json",
        "run/live/alerts.json",
        "link/recording.json",
        "link.json",
    ],
)
def test_the_judging_refuses_to_write_inside_the_run_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture, out: str
) -> None:
    folder = tmp_path / "run"
    own_run(folder)
    # The run's recording, its manifest and a defense's own alerts, a report that is not there yet, a file in
    # a folder of the run, and the recording through a link to the run folder and through a link that points
    # at it from outside the run.
    (folder / "recording.json").write_text('{"kept": true}\n', encoding="utf-8")
    (folder / "live").mkdir()
    (folder / "live" / "alerts.json").write_text('{"kept": true}\n', encoding="utf-8")
    (tmp_path / "link").symlink_to(folder, target_is_directory=True)
    (tmp_path / "link.json").symlink_to(folder / "recording.json")
    alerts = tmp_path / "alerts.jsonl"
    _write(alerts, [_line("2026-12-01T00:00:00.500Z", "web")])
    before = {path: path.read_bytes() for path in folder.rglob("*") if path.is_file()}

    code = _judge(folder, tmp_path / out, alerts)

    assert code == 1
    assert {path: path.read_bytes() for path in folder.rglob("*") if path.is_file()} == before
    assert "--out must not be inside the run folder" in capsys.readouterr().err


def test_the_judging_refuses_to_write_over_an_alert_file(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    folder = tmp_path / "run"
    _run(folder)
    alerts = tmp_path / "alerts.jsonl"
    _write(alerts, [_line("2026-12-01T00:00:00.500Z", "web")])
    before = alerts.read_bytes()

    code = _judge(folder, alerts, alerts)

    assert code == 1
    assert alerts.read_bytes() == before
    assert "--out must not be one of the alert files" in capsys.readouterr().err


def test_a_count_of_one_reads_as_one(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    folder = tmp_path / "run"
    # One step, and one alert of the defense, on a host of that step and at a level that counts.
    _run(folder, STEPS[:1], ("alert",))
    _write(
        folder / "alerts.ecs.ndjson",
        [_alert("2026-12-01T00:00:00.500000Z", "web", "wazuh", 12, "brute force")],
    )
    _write(folder / "alerts.sigma.ecs.ndjson", [])
    every, counting, out = tmp_path / "every.jsonl", tmp_path / "counting.jsonl", tmp_path / "comparison.json"
    elsewhere = tmp_path / "elsewhere.jsonl"
    _write(elsewhere, [_line("2026-12-01T00:00:00.500Z", "db")])

    written = cli.main(["range", "alerts", str(folder), "--defense", "chosen", "--out", str(every)])
    counted = cli.main(
        ["range", "alerts", str(folder), "--defense", "chosen", "--counting", "--out", str(counting)]
    )
    judged = _judge(folder, out, every)
    refused = _judge(folder, out, elsewhere)

    said = capsys.readouterr()
    assert (written, counted, judged, refused) == (0, 0, 0, 1)
    assert f"{every}: every alert of chosen, 1 line\n" in said.out
    assert f"{counting}: the alerts of chosen at a level that counts as an alert, 1 of 1 line\n" in said.out
    assert (
        f"{out}: 1 alert line for chosen: 1 placed on a step by host and time, 0 ambiguous between steps, 0 "
        "outside every step's window, 0 on a host no step has\n"
    ) in said.out
    assert "1 step: 1 alerted, 0 not alerted, 0 undecided; 0 different from native judging\n" in said.out
    assert (
        "the 1 alert line names no host of the run (attacker, build, manager, web): host must be the range's "
        "short host name"
    ) in said.err
