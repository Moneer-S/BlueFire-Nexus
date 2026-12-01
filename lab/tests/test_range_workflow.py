from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "range-one.yml"
RETAINED_PACKET = ROOT / ".github" / "workflows" / "retained-packet.yml"
LAB_WORKFLOW = ROOT / ".github" / "workflows" / "lab.yml"
RECORDING_WORKFLOW = ROOT / ".github" / "workflows" / "recording-contract.yml"


def workflow(path: Path = WORKFLOW) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def named_step(job: dict, name: str) -> dict:
    return next(step for step in job["steps"] if step.get("name") == name)


def test_box_only_changes_do_not_start_unaffected_lab_workflows() -> None:
    exclusions = [
        "!lab/bluefire_lab/box/**",
        "!lab/box/**",
        "!lab/tests/test_box_*.py",
    ]
    expected_by_workflow = {
        WORKFLOW: ["lab/**", ".github/workflows/range-one.yml", *exclusions],
        LAB_WORKFLOW: ["lab/**", ".github/workflows/lab.yml", *exclusions],
        RECORDING_WORKFLOW: [
            "bluefire/**",
            "lab/**",
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            ".github/workflows/recording-contract.yml",
            *exclusions,
        ],
    }

    for path, expected in expected_by_workflow.items():
        document = workflow(path)
        assert document["on"]["pull_request"]["paths"] == expected
        assert document["on"]["push"]["paths"] == expected


def atomic_selector_source() -> str:
    job = workflow()["jobs"]["atomic-parity"]
    script = named_step(job, "Fetch the tests and the executor at the spec's pins")["run"]
    _, after_marker = script.split("<<'PY' |\n", 1)
    source, _ = after_marker.split("\nPY\n", 1)
    return source


def run_atomic_selector(tmp_path: Path, routes: list[dict]) -> subprocess.CompletedProcess[str]:
    spec = tmp_path / "range.yaml"
    spec.write_text(yaml.safe_dump({"path": {"routes": routes}}), encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-", str(spec)],
        input=atomic_selector_source(),
        text=True,
        capture_output=True,
        check=False,
    )


def test_each_named_route_runs_every_hosted_range_gate() -> None:
    document = workflow()
    job = document["jobs"]["range-one"]

    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] == "60"
    assert job["strategy"] == {
        "fail-fast": "false",
        "matrix": {
            "include": [
                {"case": "ssh-open", "route": "ssh", "ssh_response": "off", "web_firewall": "detection"},
                {"case": "shop-open", "route": "shop", "ssh_response": "off", "web_firewall": "detection"},
                {
                    "case": "ssh-account",
                    "route": "ssh",
                    "ssh_response": "account",
                    "web_firewall": "detection",
                },
                {
                    "case": "both-guards",
                    "route": "ssh",
                    "ssh_response": "account",
                    "web_firewall": "blocking",
                },
            ]
        },
    }
    assert job["env"]["CASE"] == "${{ matrix.case }}"
    assert job["env"]["ROUTE"] == "${{ matrix.route }}"
    assert job["env"]["SSH_RESPONSE"] == "${{ matrix.ssh_response }}"
    assert job["env"]["WEB_FIREWALL"] == "${{ matrix.web_firewall }}"

    install = named_step(job, "Install the lab")["run"]
    render = named_step(job, "Render the images")["run"]
    run = named_step(job, "Run the range")["run"]
    path_gate = named_step(job, "The path followed its declared route and recorded each stop")["run"]
    delivery_gate = named_step(job, "The defense saw every mark and every line, and every plant is in place")[
        "run"
    ]
    defense_gate = named_step(job, "Every defense has a complete or measured incomplete result")["run"]
    recording_gate = named_step(job, "Every step is scored, and the recording plays")["run"]
    upload = named_step(job, "Upload the run")["with"]

    assert 'echo "OUT=$RUNNER_TEMP/range-one-$CASE"' in install
    assert 'range render "$SPEC" --out range-build' in render
    assert '--ssh-response-mode "$SSH_RESPONSE"' in render
    assert '--web-firewall-mode "$WEB_FIREWALL"' in render
    assert 'range run "$SPEC" --route "$ROUTE" --out "$OUT/run"' in run
    assert '--ssh-response-mode "$SSH_RESPONSE"' in run
    assert '--web-firewall-mode "$WEB_FIREWALL"' in run
    assert "--build-context range-build" in run
    assert 'range_path_case.py "$CASE" "$OUT/run/manifest.json"' in path_gate
    assert '.result == "sealed"' in delivery_gate
    assert ".plants.passed == true" in delivery_gate
    assert ".judged == false" in defense_gate
    assert '.incomplete."packet delivery gaps" == $packet_delivery_gaps' in defense_gate
    assert '.judged == true and (has("incomplete") | not)' in defense_gate
    assert "[input.score.defenses[] | select(.judged) | .id]" in defense_gate
    assert r'kernel dropped \(."dropped by kernel"), unaccounted \(.unaccounted)' in defense_gate
    assert 'contains("packet-capture was incomplete")' in defense_gate
    assert '"packet drops"' not in defense_gate
    assert '{name: "sqlmap", version: "1.8.4-1", role: "executor"}' in recording_gate
    assert upload["name"] == "range-one-${{ matrix.case }}-run"
    assert upload["path"] == "${{ runner.temp }}/range-one-${{ matrix.case }}"

    gate_names = {step.get("name") for step in job["steps"]}
    assert {
        "A packet burst and final packet survive capture",
        "The path followed its declared route and recorded each stop",
        "Later tests reached web through their opened SSH door",
        "The published tool version is declared and observed",
        "The defense saw every mark and every line, and every plant is in place",
        "Every packet capture is reconciled and bounded",
        "Every job of the ordinary activity ran and reached the archive",
        "The SSH response and ordinary cost were observed",
        "The web firewall and its audit evidence were observed",
        "Ordinary browsing responses and refusals were measured",
        "Every archived event and alert is an ECS line, and the ordinary day is scored",
        "Every step is scored, and the recording plays",
        "Every defense has a complete or measured incomplete result",
        "The complete run artifact stays bounded",
    } <= gate_names

    seal_names = {step.get("name") for step in document["jobs"]["seal"]["steps"]}
    assert {
        "The seal holds",
        "Planted breaks fail the seal",
        "A network connect after the seal makes the run invalid",
    } <= seal_names


def test_both_packet_gates_require_exact_reconciled_delivery_gaps() -> None:
    packet_gates = [
        named_step(workflow()["jobs"]["range-one"], "Every packet capture is reconciled and bounded")["run"],
        named_step(
            workflow(RETAINED_PACKET)["jobs"]["make-fixture"],
            "Check the packet closure and network events",
        )["run"],
    ]

    for gate in packet_gates:
        assert "sort_by(.host, .interface)) as $packet_delivery_gaps" in gate
        assert "captured: $tcpdump.captured" in gate
        assert '"received by filter": $tcpdump."received by filter"' in gate
        assert '"dropped by kernel": $tcpdump."dropped by kernel"' in gate
        assert 'unaccounted: ($tcpdump."received by filter" - $tcpdump.captured' in gate
        assert ".delivery_gap == (($packet_delivery_gaps | length) > 0)" in gate
        assert "$capture.delivery_findings == $gap_findings" in gate
        assert "tcpdump received" in gate and "packets by the filter, captured" in gate
        assert "packets dropped by the kernel" in gate
        assert '.tcpdump."received by filter"' in gate
        assert '>= (.tcpdump.captured + .tcpdump."dropped by kernel")' in gate


def test_both_hosted_bakes_are_reused_by_their_matching_range_run() -> None:
    main_steps = workflow()["jobs"]["range-one"]["steps"]
    retained_steps = workflow(RETAINED_PACKET)["jobs"]["make-fixture"]["steps"]

    assert (
        [step["name"] for step in main_steps].index("Render the images")
        < [step["name"] for step in main_steps].index("Build the images")
        < [step["name"] for step in main_steps].index("Run the range")
    )
    retained_render = named_step(workflow(RETAINED_PACKET)["jobs"]["make-fixture"], "Render the host images")[
        "run"
    ]
    retained_run = named_step(workflow(RETAINED_PACKET)["jobs"]["make-fixture"], "Run the sealed range")[
        "run"
    ]
    assert "--ssh-response-mode off --web-firewall-mode detection" in retained_render
    assert "--ssh-response-mode off --web-firewall-mode detection" in retained_run
    assert "--build-context range-build" in retained_run
    assert (
        [step["name"] for step in retained_steps].index("Render the host images")
        < [step["name"] for step in retained_steps].index("Build the images")
        < [step["name"] for step in retained_steps].index("Run the sealed range")
    )


def test_the_published_tool_probe_is_exact_and_observed() -> None:
    job = workflow()["jobs"]["range-one"]
    gate = named_step(job, "The published tool version is declared and observed")["run"]

    for field, value in {
        "package": "sqlmap",
        "host": "attacker",
        "declared_version": "1.8.4-1",
        "observed_version": "1.8.4-1",
        "snapshot": "20261120T000000Z",
    }.items():
        assert f'"{field}": "{value}"' in gate
    assert ".tools == [{" in gate


def test_atomic_sparse_checkout_unions_routes_without_passing_tools_to_the_executor(tmp_path: Path) -> None:
    result = run_atomic_selector(
        tmp_path,
        [
            {"name": "ssh", "steps": [{"technique": "T1110.004"}, {"technique": "T1059.004"}]},
            {
                "name": "shop",
                "steps": [
                    {"tool": "sqlmap"},
                    {"technique": "T1059.004"},
                    {"technique": "T1105"},
                ],
            },
        ],
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "atomics/T1059.004",
        "atomics/T1105",
        "atomics/T1110.004",
    ]
    assert "sqlmap" not in result.stdout


@pytest.mark.parametrize(
    "steps",
    [
        [{}],
        [{"technique": "T1110.004", "tool": "sqlmap"}],
        [{"technique": ""}],
        [{"technique": "../T1110.004"}],
        [{"tool": ""}],
        [{"tool": "another"}],
        [{"tool": "sqlmap"}],
    ],
)
def test_atomic_sparse_checkout_fails_closed_on_malformed_or_tool_only_paths(
    tmp_path: Path, steps: list[dict]
) -> None:
    result = run_atomic_selector(tmp_path, [{"name": "route", "steps": steps}])

    assert result.returncode != 0
