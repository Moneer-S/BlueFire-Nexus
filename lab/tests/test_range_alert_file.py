"""Plain alert-file parsing and step-window judging."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bluefire_lab import __main__ as cli
from bluefire_lab.range import alert_file

START = datetime(2026, 12, 1, tzinfo=timezone.utc)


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


def _run(folder: Path) -> None:
    folder.mkdir()
    manifest = {
        "path": {
            "steps": [
                {
                    "id": "t01",
                    "host": "attacker",
                    "to": "web",
                    "started_ns": _ns(0),
                    "ended_ns": _ns(1),
                },
                {
                    "id": "t02",
                    "host": "web",
                    "started_ns": _ns(5),
                    "ended_ns": _ns(6),
                },
                {"id": "t03", "host": "web"},
            ]
        },
        "score": {
            "defenses": [
                {
                    "id": "chosen",
                    "judged": True,
                    "steps": [
                        {"id": "t01", "visibility": "alert", "outcome": "stopped"},
                        {"id": "t02", "visibility": "no telemetry", "outcome": "unseen"},
                        {"id": "t03", "visibility": "not applicable", "outcome": "not run"},
                    ],
                }
            ]
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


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
def test_reader_refuses_any_line_outside_the_exact_contract(
    tmp_path: Path, text: str, message: str
) -> None:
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
            # t02's exact high boundary. Severity remains descriptive.
            _line(
                "2026-12-01T00:00:11Z",
                "web",
                rule="packet-1",
                severity="informational",
                product="Suricata",
            ),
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

    code = cli.main(
        [
            "range",
            "alert-file",
            str(folder),
            str(sigma),
            str(suricata),
            "--defense",
            "chosen",
            "--out",
            str(out),
        ]
    )

    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    assert report["products"] == ["Sigma", "Suricata"]
    assert report["alert_lines"] == 4
    assert report["unmatched_alert_lines"] == 2
    assert report["ambiguous_alert_lines"] == [{"input": 1, "line": 1, "steps": ["t01", "t02"]}]
    assert [
        (
            step["step"],
            step["has_window"],
            step["alert_file_alerted"],
            step["native_alerted"],
            step["native_visibility"],
            step["same"],
            step["matching_alerts"],
        )
        for step in report["steps"]
    ] == [
        ("t01", True, False, True, "alert", False, 0),
        ("t02", True, True, False, "no telemetry", False, 1),
        ("t03", False, False, False, "not applicable", None, 0),
    ]
    said = capsys.readouterr().out
    assert "2 different from native judging" in said
    assert "ambiguous alert lines: 1; assigned to no overlapping step" in said
    assert alert_file.LIMITATION in said
