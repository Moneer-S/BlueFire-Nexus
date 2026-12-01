import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("build_range_stability.py")
SPEC = importlib.util.spec_from_file_location("build_range_stability", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
stability = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = stability
SPEC.loader.exec_module(stability)

HEAD = "a" * 40
TREE = "b" * 40
REPOSITORY = "example/bluefire"
WORKFLOW = "range one"
WORKFLOW_PATH = ".github/workflows/range-one.yml"
HOST_DEFENSE = "future-host-rules"
PACKET_DEFENSE = "future-packet-rules"
EXPECTED_CLI = [
    "--expected-repository",
    REPOSITORY,
    "--expected-head",
    HEAD,
    "--expected-tree",
    TREE,
    "--expected-workflow-name",
    WORKFLOW,
    "--expected-workflow-path",
    WORKFLOW_PATH,
]


def build(roots: list[Path]) -> dict:
    return stability.build(
        roots,
        expected_repository=REPOSITORY,
        expected_head=HEAD,
        expected_tree=TREE,
        expected_workflow_name=WORKFLOW,
        expected_workflow_path=WORKFLOW_PATH,
    )


def write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def judged_defense(
    identifier: str,
    sensor: str,
    detector: str,
    step: str,
    verdict: str,
    visibility: str,
    goal_seconds: float | None,
    *,
    first_alert: bool,
    ordinary_events: int,
    false_alerts: int,
) -> dict:
    first = "2026-11-30T00:00:01Z" if first_alert else None
    race = {"result": True}
    if first_alert:
        race.update(
            {
                "first_alert_seconds": 1.0,
                "first_alert": {"step": step, "moment": first},
            }
        )
    if goal_seconds is not None:
        race["goal_seconds"] = goal_seconds
    return {
        "id": identifier,
        "name": f"Future defense {identifier}",
        "sensors": [sensor],
        "rules": [detector],
        "detectors": [detector],
        "judged": True,
        "steps": [
            {
                "id": step,
                "visibility": visibility,
                "outcome": verdict,
                "events": ordinary_events,
                "first_event": "2026-11-30T00:00:00.500Z",
                "matches": int(first_alert),
                "rules": [],
                "first_alert": {"moment": first} if first_alert else None,
            }
        ],
        "outcomes": {verdict: 1},
        "race": race,
        "ordinary": {
            "scored": True,
            "not scored": None,
            "minutes": 4.0,
            "events": ordinary_events,
            "matches": [
                {
                    "detector": detector,
                    "rule": "future-rule",
                    "matches": false_alerts + 1,
                    "counts": bool(false_alerts),
                }
            ],
            "false alerts": false_alerts,
        },
    }


def recording_view(defense: dict) -> dict:
    step = defense["steps"][0]
    score = {"false_alerts": defense["ordinary"]["false alerts"]}
    for key in ("first_alert_seconds", "goal_seconds"):
        if key in defense["race"]:
            score[key] = defense["race"][key]
    return {
        "id": defense["id"],
        "name": defense["name"],
        "sensors": defense["sensors"],
        "detectors": defense["detectors"],
        "steps": {
            step["id"]: {
                "visibility": {"answer": step["visibility"], "basis": "synthetic fixture"},
                "outcome": step["outcome"],
                "first_event": step["first_event"],
                "first_alert": (step.get("first_alert") or {}).get("moment"),
            }
        },
        "ordinary": {
            "events": defense["ordinary"]["events"],
            "matches": [
                {
                    "rule": "future-rule",
                    "level": "high",
                    "count": defense["ordinary"]["matches"][0]["matches"],
                }
            ],
        },
        "score": score,
    }


def evidence(
    folder: Path,
    run_id: int,
    case: str,
    *,
    head: str = HEAD,
    blocked: bool = False,
    host_verdict: str = "alerted",
    host_visibility: str = "alert",
    packet_judged: bool = True,
    drops: int = 0,
    ordinary_events: int = 2,
    false_alerts: int = 0,
) -> None:
    step = f"{case}_step"
    happened = "blocked" if blocked else "took effect"
    why = "a proved future response blocked it" if blocked else "the effect check passed"
    goal_seconds = None if blocked else 3.0
    path_step = {"id": step, "happened": happened, "why": why}
    if blocked:
        path_step["block"] = {
            "response": "future-response",
            "result": "pass",
            "basis": why,
            "evidence": [{"kind": "future-proof"}],
        }
    host = judged_defense(
        HOST_DEFENSE,
        "future-host-sensor",
        "future-host-detector",
        step,
        host_verdict,
        host_visibility,
        goal_seconds,
        first_alert=True,
        ordinary_events=ordinary_events,
        false_alerts=false_alerts,
    )
    packet = judged_defense(
        PACKET_DEFENSE,
        "packet-capture-edge",
        "future-packet-detector",
        step,
        "seen" if not blocked else "stopped",
        "telemetry only",
        goal_seconds,
        first_alert=False,
        ordinary_events=ordinary_events + 1,
        false_alerts=0,
    )
    if not packet_judged:
        packet = {
            "id": PACKET_DEFENSE,
            "name": f"Future defense {PACKET_DEFENSE}",
            "sensors": ["packet-capture-edge"],
            "rules": ["future-packet-detector"],
            "detectors": ["future-packet-detector"],
            "judged": False,
            "not judged": "its packet sensor was incomplete",
            "incomplete": {
                "packet delivery gaps": [
                    {
                        "host": "edge",
                        "interface": "eth0",
                        "received by filter": 100 + drops,
                        "captured": 100,
                        "dropped by kernel": drops,
                        "unaccounted": 0,
                    }
                ]
            },
        }
    findings = [f"edge: eth0.pcap: {drops} packets dropped by the kernel"] if drops else []
    run_url = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
    manifest = {
        "run_id": f"range-{run_id}-{case}",
        "run_url": run_url,
        "environment": "GitHub-hosted runner",
        "result": "sealed",
        "reason": None,
        "exit_code": 0,
        "teardown_complete": True,
        "teardown": [{"object": "range", "removed": True, "error": None}],
        "recording": {
            "file": "recording.json",
            "error": None,
            "steps": 1,
            "events": 0,
            "alerts": 0,
        },
        "path": {
            "route": f"future-route-{case}",
            "planned": [step],
            "steps": [path_step],
            "turns": [],
            "stopped": None,
            "goal": {
                "plain": "reach the synthetic goal",
                "after": step,
                "passed": None if blocked else True,
                "why": "not checked after the proved block" if blocked else "the goal check passed",
            },
        },
        "packet_capture": {
            "analysed": True,
            "delivery_gap": bool(drops),
            "delivery_findings": findings,
            "hosts": {
                "edge": {
                    "files": {
                        "eth0.pcap": {
                            "tcpdump": {
                                "captured": 100,
                                "received by filter": 100 + drops,
                                "dropped by kernel": drops,
                            }
                        }
                    }
                }
            },
        },
        "score": {
            "scored": True,
            "path": {
                "clock": {"agree": True},
                "steps": [{"id": step, "happened": happened, "why": why}],
                "race": {
                    "result": True,
                    "start": "2026-11-30T00:00:00Z",
                    "first_alert_seconds": 1.0,
                    "first_alert": {"step": step},
                    **({"goal_seconds": goal_seconds} if goal_seconds is not None else {}),
                },
            },
            "defenses named": True,
            "defenses": [host, packet],
        },
    }
    judged = [defense for defense in (host, packet) if defense["judged"]]
    views = [recording_view(defense) for defense in judged]
    recording = {
        "schema": "bluefire.recording/1",
        "id": manifest["run_id"],
        "source": {
            "run_url": run_url,
            "repository": REPOSITORY,
            "commit": head,
            "finished": "2026-11-30T00:04:00Z",
        },
        "steps": [
            {
                "id": step,
                "happened": {"answer": happened, "basis": why},
                "turn": None,
                **views[0]["steps"][step],
            }
        ],
        "events": [],
        "alerts": [],
        "defenses": views,
        "ordinary": views[0]["ordinary"],
        "score": views[0]["score"],
    }
    write(folder / "manifest.json", manifest)
    write(folder / "recording.json", recording)
    write(folder / "future-waf-cost.json", {"raw_detail": "must not leak", "count": 3})


def stage(
    root: Path,
    run_id: int,
    cases: dict[str, dict],
    *,
    head: str = HEAD,
    workflow_conclusion: str = "success",
    event: str = "workflow_dispatch",
) -> Path:
    run_url = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
    run = {
        "id": run_id,
        "run_attempt": 1,
        "event": event,
        "head_branch": "main",
        "status": "completed",
        "conclusion": workflow_conclusion,
        "created_at": f"2026-11-30T00:{run_id % 60:02d}:00Z",
        "updated_at": f"2026-11-30T01:{run_id % 60:02d}:00Z",
        "html_url": run_url,
        "repository": {"full_name": REPOSITORY},
        "head_sha": head,
        "head_commit": {"tree_id": TREE},
        "workflow_id": 77,
        "name": WORKFLOW,
        "path": WORKFLOW_PATH,
    }
    jobs = [
        {
            "id": run_id * 100,
            "run_id": run_id,
            "head_sha": head,
            "name": "the range is sealed",
            "status": "completed",
            "conclusion": "success" if workflow_conclusion == "success" else "failure",
            "started_at": run["created_at"],
            "completed_at": run["updated_at"],
        }
    ]
    artifacts = []
    for number, (case, settings) in enumerate(sorted(cases.items()), 1):
        conclusion = settings.get("job_conclusion", "success")
        jobs.append(
            {
                "id": run_id * 100 + number,
                "run_id": run_id,
                "head_sha": head,
                "name": f"range one's {case} path, sealed and watched",
                "status": "completed",
                "conclusion": conclusion,
                "started_at": run["created_at"] if settings.get("started", True) else None,
                "completed_at": run["updated_at"] if settings.get("started", True) else None,
            }
        )
        if settings.get("evidence", True):
            artifacts.append(
                {
                    "id": run_id * 1000 + number,
                    "name": f"range-one-{case}-run",
                    "digest": "sha256:" + format(run_id * 1000 + number, "064x")[-64:],
                    "size_in_bytes": 2048 + number,
                    "expired": False,
                    "created_at": run["created_at"],
                    "expires_at": "2026-12-30T00:00:00Z",
                    "workflow_run": {"id": run_id, "head_sha": head},
                }
            )
            evidence(
                root / "cases" / case,
                run_id,
                case,
                head=head,
                **{
                    key: value
                    for key, value in settings.items()
                    if key
                    in {
                        "blocked",
                        "host_verdict",
                        "host_visibility",
                        "packet_judged",
                        "drops",
                        "ordinary_events",
                        "false_alerts",
                    }
                },
            )
    (root / "cases").mkdir(parents=True, exist_ok=True)
    write(root / "run.json", run)
    write(root / "jobs.json", {"total_count": len(jobs), "jobs": jobs})
    write(root / "artifacts.json", {"total_count": len(artifacts), "artifacts": artifacts})
    return root


def three_runs(tmp_path: Path) -> list[Path]:
    case = "future-waf-falco"
    return [
        stage(
            tmp_path / "one",
            101,
            {
                case: {
                    "host_verdict": "alerted",
                    "packet_judged": True,
                    "drops": 0,
                    "ordinary_events": 2,
                    "false_alerts": 0,
                }
            },
            event="push",
        ),
        stage(
            tmp_path / "two",
            102,
            {
                case: {
                    "blocked": True,
                    "host_verdict": "stopped",
                    "host_visibility": "telemetry only",
                    "packet_judged": False,
                    "drops": 5,
                    "ordinary_events": 4,
                    "false_alerts": 1,
                    "job_conclusion": "failure",
                }
            },
            workflow_conclusion="failure",
        ),
        stage(
            tmp_path / "three",
            103,
            {
                case: {
                    "blocked": True,
                    "host_verdict": "stopped",
                    "host_visibility": "telemetry only",
                    "packet_judged": False,
                    "drops": 7,
                    "ordinary_events": 4,
                    "false_alerts": 1,
                }
            },
        ),
    ]


def test_future_cases_defenses_and_changed_stop_verdict_drop_are_generic(tmp_path: Path) -> None:
    made = build(three_runs(tmp_path))

    assert made["source"]["case_matrix"] == ["future-waf-falco"]
    second = made["runs"][1]
    observation = second["cases"][0]
    assert second["gate"]["workflow"]["conclusion"] == "failure"
    assert observation["state"] == "incomplete"
    assert observation["gate"]["conclusion"] == "failure"
    assert observation["evidence"]["path"]["outcome"] == "stopped"
    assert observation["evidence"]["path"]["blocked_steps"][0]["response"] == "future-response"
    interfaces = observation["evidence"]["packets"]["interfaces"]
    assert interfaces == [
        {
            "host": "edge",
            "interface": "eth0",
            "captured": 100,
            "received_by_filter": 105,
            "dropped_by_kernel": 5,
            "unaccounted": 0,
        }
    ]
    defenses = {item["id"]: item for item in observation["evidence"]["defenses"]}
    assert defenses[HOST_DEFENSE]["judgement"] == "judged"
    assert defenses[PACKET_DEFENSE]["judgement"] == "not judged"
    assert defenses[PACKET_DEFENSE]["steps"] == [
        {
            "id": "future-waf-falco_step",
            "verdict": "not judged",
            "visibility": None,
        }
    ]

    changed = made["changes"][0]["cases"][0]
    assert changed["physical"]["outcome"] == {"from": "reached", "to": "stopped"}
    assert changed["physical"]["physical_steps"]["from"][0]["stopped"] is False
    assert changed["physical"]["physical_steps"]["to"][0]["stopped"] is True
    host = next(item for item in changed["defenses"] if item["id"] == HOST_DEFENSE)
    assert host["step_verdicts"] == [
        {
            "id": "future-waf-falco_step",
            "verdict": {"from": "alerted", "to": "stopped"},
            "visibility": {"from": "alert", "to": "telemetry only"},
        }
    ]
    packet = next(item for item in changed["defenses"] if item["id"] == PACKET_DEFENSE)
    assert packet["judgement"] == {"from": "judged", "to": "not judged"}
    assert changed["packets"]["interfaces"][0]["delta"]["dropped_by_kernel"] == 5
    assert host["ordinary"]["events"]["delta"] == 2
    assert "must not leak" not in json.dumps(made)
    assert observation["file_receipts"]["summaries"][0]["file"] == "future-waf-cost.json"


def test_deterministic_output_for_the_same_ordered_inputs(tmp_path: Path) -> None:
    roots = three_runs(tmp_path)
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    assert (
        stability.main(
            [
                "--input-run",
                str(roots[0]),
                "--input-run",
                str(roots[1]),
                "--input-run",
                str(roots[2]),
                *EXPECTED_CLI,
                "--out",
                str(first),
            ]
        )
        == 0
    )
    assert (
        stability.main(
            [
                "--input-run",
                str(roots[0]),
                "--input-run",
                str(roots[1]),
                "--input-run",
                str(roots[2]),
                *EXPECTED_CLI,
                "--out",
                str(second),
            ]
        )
        == 0
    )

    assert first.read_bytes() == second.read_bytes()


def test_run_roots_must_be_chronological(tmp_path: Path) -> None:
    roots = three_runs(tmp_path)
    with pytest.raises(stability.StabilityError, match="chronological"):
        build([roots[1], roots[0], roots[2]])


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("event", "pull_request", "neither push nor workflow_dispatch"),
        ("head_branch", "feature", "not exact main"),
        ("run_attempt", 2, "first workflow attempts"),
    ],
)
def test_run_receipts_enforce_the_fixed_launch_policy(
    tmp_path: Path, field: str, value: object, message: str
) -> None:
    roots = three_runs(tmp_path)
    run_path = roots[0] / "run.json"
    run = json.loads(run_path.read_text(encoding="utf-8"))
    run[field] = value
    write(run_path, run)
    with pytest.raises(stability.StabilityError, match=message):
        build(roots)


def test_failed_case_without_artifact_is_explicitly_not_comparable(tmp_path: Path) -> None:
    case = "future-host-only"
    roots = [
        stage(tmp_path / "one", 201, {case: {}}),
        stage(
            tmp_path / "two",
            202,
            {
                case: {
                    "evidence": False,
                    "job_conclusion": "skipped",
                    "started": False,
                }
            },
            workflow_conclusion="failure",
        ),
        stage(tmp_path / "three", 203, {case: {}}),
    ]

    made = build(roots)

    missing = made["runs"][1]["cases"][0]
    assert missing["state"] == "incomplete" and missing["evidence"] is None
    assert missing["gate"]["started"] is False
    assert made["changes"][0]["cases"][0]["comparable"] is False
    assert made["changes"][0]["cases"][0]["changed"] is None
    assert made["changes"][1]["cases"][0]["comparable"] is False


def test_failed_case_with_partial_artifact_keeps_receipts_without_evidence(tmp_path: Path) -> None:
    case = "future-partial"
    roots = [
        stage(tmp_path / "one", 211, {case: {}}),
        stage(
            tmp_path / "two",
            212,
            {case: {"job_conclusion": "failure"}},
            workflow_conclusion="failure",
        ),
        stage(tmp_path / "three", 213, {case: {}}),
    ]
    (roots[1] / "cases" / case / "recording.json").unlink()

    made = build(roots)

    partial = made["runs"][1]["cases"][0]
    assert partial["state"] == "incomplete"
    assert partial["evidence_status"] == "invalid"
    assert partial["evidence_error"] == "structural validation failed"
    assert partial["evidence"] is None
    assert partial["artifact"] is not None
    assert partial["file_receipts"]["manifest"] is not None
    assert partial["file_receipts"]["recording"] is None


@pytest.mark.parametrize(("passed", "outcome"), [(False, "not reached"), (None, "not checked")])
def test_unblocked_goal_false_and_unchecked_are_distinct(
    tmp_path: Path, passed: bool | None, outcome: str
) -> None:
    case = "future-goal"
    roots = [stage(tmp_path / str(number), 220 + number, {case: {}}) for number in range(1, 4)]
    for root in roots:
        manifest_path = root / "cases" / case / "manifest.json"
        recording_path = root / "cases" / case / "recording.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        recording = json.loads(recording_path.read_text(encoding="utf-8"))
        manifest["path"]["goal"]["passed"] = passed
        manifest["score"]["path"]["race"].pop("goal_seconds")
        for defense in manifest["score"]["defenses"]:
            if defense["judged"]:
                defense["race"].pop("goal_seconds")
        for defense in recording["defenses"]:
            defense["score"].pop("goal_seconds")
        recording["score"].pop("goal_seconds")
        write(manifest_path, manifest)
        write(recording_path, recording)

    made = build(roots)

    assert made["runs"][0]["cases"][0]["evidence"]["path"]["outcome"] == outcome


def test_future_physical_outcome_phrase_is_preserved_without_an_allowlist(tmp_path: Path) -> None:
    case = "future-outcome"
    roots = [stage(tmp_path / str(number), 230 + number, {case: {}}) for number in range(1, 4)]
    for root in roots:
        manifest_path = root / "cases" / case / "manifest.json"
        recording_path = root / "cases" / case / "recording.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        recording = json.loads(recording_path.read_text(encoding="utf-8"))
        manifest["path"]["steps"][0]["happened"] = "deferred by policy"
        manifest["score"]["path"]["steps"][0]["happened"] = "deferred by policy"
        recording["steps"][0]["happened"]["answer"] = "deferred by policy"
        write(manifest_path, manifest)
        write(recording_path, recording)

    made = build(roots)

    physical = made["runs"][0]["cases"][0]["evidence"]["path"]["physical_steps"][0]
    assert physical["happened"] == "deferred by policy"
    assert physical["stopped"] is False


def test_planned_suffix_change_is_not_hidden_as_stable(tmp_path: Path) -> None:
    case = "future-plan"
    roots = [stage(tmp_path / str(number), 240 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[1] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["path"]["planned"].append("future-suffix")
    write(manifest_path, manifest)

    made = build(roots)

    changed = made["changes"][0]["cases"][0]
    assert changed["changed"] is True
    assert changed["physical"]["planned_steps"] == {
        "from": ["future-plan_step"],
        "to": ["future-plan_step", "future-suffix"],
    }


def test_successful_case_without_its_exact_artifact_is_rejected(tmp_path: Path) -> None:
    case = "future-case"
    root = stage(tmp_path / "one", 301, {case: {"evidence": False}})

    with pytest.raises(stability.StabilityError, match="successful case job"):
        build([root, root, root])


def test_successful_case_without_start_metadata_is_rejected(tmp_path: Path) -> None:
    case = "future-case"
    roots = [
        stage(
            tmp_path / "one",
            311,
            {case: {"evidence": False, "started": False}},
        ),
        stage(tmp_path / "two", 312, {case: {}}),
        stage(tmp_path / "three", 313, {case: {}}),
    ]

    with pytest.raises(stability.StabilityError, match="has no start metadata"):
        build(roots)


@pytest.mark.parametrize("passed", [False, None])
def test_unreached_or_unchecked_goal_cannot_retain_goal_timing(
    tmp_path: Path, passed: bool | None
) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 320 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["path"]["goal"]["passed"] = passed
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match="present exactly when the goal passed"):
        build(roots)


@pytest.mark.parametrize("mutation", ["missing capture", "missing counters"])
def test_successful_case_requires_complete_analysed_packet_counters(
    tmp_path: Path, mutation: str
) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 330 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if mutation == "missing capture":
        manifest["packet_capture"] = None
        expected = "packet_capture is missing"
    else:
        del manifest["packet_capture"]["hosts"]["edge"]["files"]["eth0.pcap"]["tcpdump"]
        expected = "tcpdump is not a JSON object"
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match=expected):
        build(roots)


@pytest.mark.parametrize("mutation", ["unjudged host", "judged packet incomplete"])
def test_only_packet_delivery_gaps_can_make_a_defense_incomplete(
    tmp_path: Path, mutation: str
) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 340 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    recording_path = roots[0] / "cases" / case / "recording.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    recording = json.loads(recording_path.read_text(encoding="utf-8"))
    if mutation == "unjudged host":
        host = manifest["score"]["defenses"][0]
        host["judged"] = False
        host["not judged"] = "synthetic host evidence was incomplete"
        for key in ("steps", "outcomes", "race", "ordinary"):
            host.pop(key)
        packet_view = recording["defenses"][1]
        packet_step = packet_view["steps"][f"{case}_step"]
        recording["defenses"] = [packet_view]
        recording["steps"][0].update(packet_step)
        recording["ordinary"] = packet_view["ordinary"]
        recording["score"] = packet_view["score"]
    else:
        manifest["score"]["defenses"][1]["incomplete"] = {"packet delivery gaps": []}
    write(manifest_path, manifest)
    write(recording_path, recording)

    with pytest.raises(stability.StabilityError, match="not completely judged without packet gaps"):
        build(roots)


@pytest.mark.parametrize("mutation", ["empty evidence", "different basis"])
def test_a_blocked_physical_step_requires_consistent_positive_evidence(
    tmp_path: Path, mutation: str
) -> None:
    case = "future-block"
    settings = {
        "blocked": True,
        "host_verdict": "stopped",
        "packet_judged": True,
    }
    roots = [
        stage(tmp_path / str(number), 350 + number, {case: settings}) for number in range(1, 4)
    ]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    block = manifest["path"]["steps"][0]["block"]
    if mutation == "empty evidence":
        block["evidence"] = []
        expected = "nonempty list"
    else:
        block["basis"] = "a different synthetic basis"
        expected = "inconsistent positive evidence"
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match=expected):
        build(roots)


@pytest.mark.parametrize("drift", ["head", "matrix"])
def test_exact_head_and_case_matrix_drift_are_rejected(tmp_path: Path, drift: str) -> None:
    case = "future-case"
    roots = [
        stage(tmp_path / "one", 401, {case: {}}),
        stage(tmp_path / "two", 402, {case: {}}),
    ]
    if drift == "head":
        roots.append(stage(tmp_path / "three", 403, {case: {}}, head="c" * 40))
        expected = "exact head"
    else:
        roots.append(
            stage(
                tmp_path / "three",
                403,
                {
                    case: {},
                    "future-extra": {"evidence": False, "job_conclusion": "failure"},
                },
            )
        )
        expected = "matrix drifted"

    with pytest.raises(stability.StabilityError, match=expected):
        build(roots)


def test_three_equal_runs_must_match_the_explicit_expected_provenance(tmp_path: Path) -> None:
    roots = three_runs(tmp_path)
    with pytest.raises(stability.StabilityError, match="expected repository, head, or workflow"):
        stability.build(
            roots,
            expected_repository=REPOSITORY,
            expected_head="c" * 40,
            expected_tree=TREE,
            expected_workflow_name=WORKFLOW,
            expected_workflow_path=WORKFLOW_PATH,
        )


def test_defense_definition_drift_is_rejected_at_one_exact_head(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 450 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[1] / "cases" / case / "manifest.json"
    recording_path = roots[1] / "cases" / case / "recording.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    recording = json.loads(recording_path.read_text(encoding="utf-8"))
    manifest["score"]["defenses"][0]["sensors"] = ["future-host-sensor-two"]
    recording["defenses"][0]["sensors"] = ["future-host-sensor-two"]
    write(manifest_path, manifest)
    write(recording_path, recording)

    with pytest.raises(stability.StabilityError, match="defense-set drift"):
        build(roots)


def test_duplicate_keys_symlinks_and_case_path_mismatch_are_rejected(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 500 + number, {case: {}}) for number in range(1, 4)]

    roots[0].joinpath("run.json").write_text('{"id":501,"id":501}\n', encoding="utf-8")
    with pytest.raises(stability.StabilityError, match="duplicate JSON key"):
        build(roots)

    roots = [stage(tmp_path / f"path-{number}", 510 + number, {case: {}}) for number in range(1, 4)]
    roots[0].joinpath("cases", case).rename(roots[0] / "cases" / "wrong-case")
    with pytest.raises(stability.StabilityError, match="case directories"):
        build(roots)

    roots = [stage(tmp_path / f"link-{number}", 520 + number, {case: {}}) for number in range(1, 4)]
    recording = roots[0] / "cases" / case / "recording.json"
    target = roots[0] / "recording-target.json"
    recording.rename(target)
    recording.symlink_to(target)
    with pytest.raises(stability.StabilityError, match="unexpected entry"):
        build(roots)


@pytest.mark.parametrize("location", ["defense", "top-level"])
def test_recording_and_manifest_defense_facts_must_agree(tmp_path: Path, location: str) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 600 + number, {case: {}}) for number in range(1, 4)]
    recording_path = roots[0] / "cases" / case / "recording.json"
    recording = json.loads(recording_path.read_text(encoding="utf-8"))
    if location == "defense":
        recording["defenses"][0]["steps"][f"{case}_step"]["outcome"] = "unseen"
    else:
        recording["steps"][0]["outcome"] = "unseen"
    write(recording_path, recording)

    with pytest.raises(stability.StabilityError, match="differ"):
        build(roots)


def test_ordinary_match_counts_must_be_explicit_and_typed(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 700 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["score"]["defenses"][0]["ordinary"]["matches"][0]["matches"]
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match="not an integer"):
        build(roots)

    roots = [
        stage(tmp_path / f"contradiction-{number}", 710 + number, {case: {}})
        for number in range(1, 4)
    ]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["score"]["defenses"][0]["ordinary"]["false alerts"] = 1
    write(manifest_path, manifest)
    with pytest.raises(stability.StabilityError, match="differs from its counting rules"):
        build(roots)


@pytest.mark.parametrize(
    ("scored", "reason", "message"),
    [
        (True, "contradictory reason", "is set for a scored result"),
        (False, None, "not a nonempty string"),
    ],
)
def test_ordinary_scored_flag_and_reason_must_agree(
    tmp_path: Path, scored: bool, reason: str | None, message: str
) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 715 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ordinary = manifest["score"]["defenses"][0]["ordinary"]
    ordinary["scored"] = scored
    ordinary["not scored"] = reason
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match=message):
        build(roots)


def test_first_alert_timing_names_an_executed_step(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 720 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["score"]["defenses"][0]["race"]["first_alert"]["step"] = "bogus-step"
    write(manifest_path, manifest)

    with pytest.raises(stability.StabilityError, match="unexecuted step"):
        build(roots)


@pytest.mark.parametrize("mutation", ["missing step alert", "different moment"])
def test_defense_race_first_alert_must_match_its_per_step_alerts(
    tmp_path: Path, mutation: str
) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 725 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    recording_path = roots[0] / "cases" / case / "recording.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    recording = json.loads(recording_path.read_text(encoding="utf-8"))
    if mutation == "missing step alert":
        manifest["score"]["defenses"][0]["steps"][0]["first_alert"] = None
        recording["defenses"][0]["steps"][f"{case}_step"]["first_alert"] = None
        recording["steps"][0]["first_alert"] = None
    else:
        manifest["score"]["defenses"][0]["race"]["first_alert"]["moment"] = "2026-11-30T00:00:02Z"
    write(manifest_path, manifest)
    write(recording_path, recording)

    with pytest.raises(stability.StabilityError, match="does not match its per-step alerts"):
        build(roots)


def test_defense_goal_timing_must_match_the_physical_race(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 730 + number, {case: {}}) for number in range(1, 4)]
    manifest_path = roots[0] / "cases" / case / "manifest.json"
    recording_path = roots[0] / "cases" / case / "recording.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    recording = json.loads(recording_path.read_text(encoding="utf-8"))
    manifest["score"]["defenses"][0]["race"]["goal_seconds"] = 9.0
    recording["defenses"][0]["score"]["goal_seconds"] = 9.0
    recording["score"]["goal_seconds"] = 9.0
    write(manifest_path, manifest)
    write(recording_path, recording)

    with pytest.raises(stability.StabilityError, match="physical goal timing"):
        build(roots)


def test_all_consumed_json_is_strict_and_api_counts_are_exact_integers(tmp_path: Path) -> None:
    case = "future-case"
    roots = [stage(tmp_path / str(number), 750 + number, {case: {}}) for number in range(1, 4)]
    summary = roots[0] / "cases" / case / "future-waf-cost.json"
    summary.write_text('{"count":1,"count":2}\n', encoding="utf-8")
    with pytest.raises(stability.StabilityError, match="duplicate JSON key"):
        build(roots)

    roots = [
        stage(tmp_path / f"count-{number}", 760 + number, {case: {}}) for number in range(1, 4)
    ]
    jobs_path = roots[0] / "jobs.json"
    jobs = json.loads(jobs_path.read_text(encoding="utf-8"))
    jobs["total_count"] = True
    write(jobs_path, jobs)
    with pytest.raises(stability.StabilityError, match="not an integer"):
        build(roots)

    nonfinite = tmp_path / "nonfinite.json"
    nonfinite.write_text('{"value":1e400}\n', encoding="utf-8")
    with pytest.raises(stability.StabilityError, match="non-finite"):
        stability._json(nonfinite)


def test_authenticated_artifact_prose_is_not_copied_to_public_output(tmp_path: Path) -> None:
    case = "future-case"
    marker = "HOSTILE /private/path 10.0.0.7 command --secret"
    roots = [stage(tmp_path / str(number), 800 + number, {case: {}}) for number in range(1, 4)]
    for root in roots:
        manifest_path = root / "cases" / case / "manifest.json"
        recording_path = root / "cases" / case / "recording.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        recording = json.loads(recording_path.read_text(encoding="utf-8"))
        manifest["path"]["goal"]["plain"] = marker
        manifest["path"]["goal"]["why"] = marker
        manifest["path"]["steps"][0]["why"] = marker
        manifest["score"]["path"]["steps"][0]["why"] = marker
        manifest["score"]["defenses"][0]["name"] = marker
        recording["steps"][0]["happened"]["basis"] = marker
        recording["defenses"][0]["name"] = marker
        write(manifest_path, manifest)
        write(recording_path, recording)

    made = build(roots)

    assert marker not in json.dumps(made, allow_nan=False)
