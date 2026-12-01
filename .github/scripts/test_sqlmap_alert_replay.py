import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("build_sqlmap_alert_replay.py")
SPEC = importlib.util.spec_from_file_location("build_sqlmap_alert_replay", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
replay = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = replay
SPEC.loader.exec_module(replay)

VERIFY_SCRIPT = Path(__file__).with_name("verify_sqlmap_alert_replay.py")
VERIFY_SPEC = importlib.util.spec_from_file_location("verify_sqlmap_alert_replay", VERIFY_SCRIPT)
assert VERIFY_SPEC is not None and VERIFY_SPEC.loader is not None
verify = importlib.util.module_from_spec(VERIFY_SPEC)
sys.modules[VERIFY_SPEC.name] = verify
VERIFY_SPEC.loader.exec_module(verify)


def match(
    rule: str,
    *,
    detector: str = "pinned",
    title: str = "A rule",
    native: int | str = 6,
    level: str | None = None,
    event_id: str = "event-1",
    origin: str = "step",
    step: str | None = "t01",
    tied_by: str | None = "address",
) -> dict:
    return {
        "detector": detector,
        "rule": rule,
        "title": title,
        "sensor": "wazuh-agent-web",
        "native_severity": native,
        "level": level,
        "event_id": event_id,
        "origin": origin,
        "step": step,
        "tied_by": tied_by,
    }


def test_wazuh_cutoff_turns_level_six_into_counting_alerts_and_measures_cost() -> None:
    matches = [
        match("31106", event_id="step-1"),
        match("31171", event_id="step-2"),
        match("550", native=7, event_id="ordinary-1", origin="ordinary", step=None, tied_by=None),
        match("554", native=5, event_id="ordinary-2", origin="ordinary", step=None, tied_by=None),
    ]
    before = replay._state(matches, lambda item: item["native_severity"] >= 12)
    after = replay._state(matches, lambda item: item["native_severity"] >= 6)

    assert before["step"]["outcome"] == "seen"
    assert before["step"]["rule_match_occurrences"] == 2
    assert before["step"]["counting_alert_occurrences"] == 0
    assert after["step"]["outcome"] == "alerted"
    assert after["step"]["counting_alert_occurrences"] == 2
    assert after["step"]["unique_counting_source_events"] == 2
    assert after["ordinary"]["counting_alert_occurrences"] == 1
    assert after["ordinary"]["benchmark_false_alert_rules"] == 1


def test_et_policy_counterfactual_counts_medium_step_and_ordinary_matches() -> None:
    matches = [
        match(
            "1:2008538",
            detector="et-open",
            native=2,
            level="medium",
            event_id="step-packet",
        ),
        match(
            "1:2001219",
            detector="et-open",
            native=2,
            level="medium",
            event_id="ordinary-packet",
            origin="ordinary",
            step=None,
            tied_by=None,
        ),
    ]
    before = replay._state(matches, lambda item: item["level"] in replay.POST_RUN_STOCK_LEVELS)
    after = replay._state(matches, lambda item: item["level"] in replay.ET_AFTER_LEVELS)

    assert before["step"]["outcome"] == "seen"
    assert after["step"]["counting_alert_occurrences"] == 1
    assert after["ordinary"]["counting_alert_occurrences"] == 1
    assert replay._delta(before, after)["ordinary"] == {
        "additional_counting_alert_occurrences": 1,
        "additional_unique_counting_source_events": 1,
        "additional_distinct_counting_rules": 1,
        "additional_benchmark_false_alert_rules": 1,
    }


def test_stock_high_match_is_a_counting_alert_but_medium_is_telemetry_only() -> None:
    matches = [
        match(
            "high",
            detector="sigma",
            native="high",
            level="high",
            event_id="event-high",
        ),
        match(
            "medium",
            detector="sigma",
            native="medium",
            level="medium",
            event_id="event-medium",
        ),
    ]
    state = replay._state(matches, lambda item: item["level"] in replay.POST_RUN_STOCK_LEVELS)

    assert state["step"]["rule_match_occurrences"] == 2
    assert state["step"]["counting_alert_occurrences"] == 1
    assert state["step"]["counting_rules"][0]["id"] == "high"


def test_fresh_evaluator_result_keeps_its_separate_source_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = {
        "engine": {"name": "Zircolite", "version": "4.7.1"},
        "groups": [
            {
                "folder": "public",
                "kind": "atomic",
                "rules": 1,
                "loaded": 1,
                "given": 1,
                "read": 1,
                "matches": 1,
                "rules that matched": 1,
                "rules loaded": [{"rule": replay.CANDIDATE_ID, "title": replay.CANDIDATE_TITLE}],
            }
        ],
        "matches": [
            {
                "event": 0,
                "rule": {
                    "id": replay.CANDIDATE_ID,
                    "title": replay.CANDIDATE_TITLE,
                    "level": "high",
                },
            }
        ],
    }
    monkeypatch.setattr(replay.sigma_engine, "evaluate_set", lambda *args, **kwargs: made)
    events = [
        {
            "event": {"id": "archive-1"},
            "labels": {"origin": "step", "step_id": "t01", "tied_by": "address"},
            "agent": {"name": "web"},
        }
    ]

    matches, run = replay._evaluate(
        tmp_path / "engine",
        tmp_path,
        ["public"],
        [{}],
        events,
        tmp_path / "work",
        {replay.CANDIDATE_ID},
        "ordered-credential-public-addition",
        replay.CANDIDATE_RECEIPT,
    )

    assert matches[0]["source_receipt"] == replay.CANDIDATE_RECEIPT
    assert matches[0]["detector"] == "ordered-credential-public-addition"
    assert run["total_matches"] == 1


def test_fresh_evaluator_refuses_a_different_loaded_rule_closure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = {
        "engine": {"name": "Zircolite", "version": "4.7.1"},
        "groups": [{"rules loaded": [{"rule": "another-rule"}]}],
        "matches": [],
    }
    monkeypatch.setattr(replay.sigma_engine, "evaluate_set", lambda *args, **kwargs: made)

    with pytest.raises(replay.ReplayError, match="different rule closure"):
        replay._evaluate(
            tmp_path / "engine",
            tmp_path,
            ["public"],
            [{}],
            [{"event": {"id": "archive-1"}}],
            tmp_path / "work",
            {replay.CANDIDATE_ID},
            "ordered-credential-public-addition",
            replay.CANDIDATE_RECEIPT,
        )


def test_rule_receipts_keep_bluefire_and_sigmahq_provenance_separate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ordered = tmp_path / "rules" / "ordered-credential"
    ordered.mkdir(parents=True)
    (ordered / "SOURCE").write_text(replay.ORDERED_SOURCE + "\n", encoding="utf-8")
    lines = []
    for number in range(4):
        name = f"rule-{number}.yml"
        data = f"title: Rule {number}\nid: rule-{number}\nlogsource: {{product: linux}}\ndetection: {{keywords: [x], condition: keywords}}\nlevel: informational\n"
        (ordered / name).write_text(data, encoding="utf-8")
        lines.append(f"{hashlib.sha256(data.encode()).hexdigest()}  {name}")
    manifest = "\n".join(lines) + "\n"
    (ordered / "SHA256SUMS").write_text(manifest, encoding="utf-8")
    monkeypatch.setattr(
        replay, "ORDERED_MANIFEST_SHA256", hashlib.sha256(manifest.encode()).hexdigest()
    )

    sigma = tmp_path / "rules" / "sigma"
    candidate_path = sigma / replay.CANDIDATE_PATH
    candidate_path.parent.mkdir(parents=True)
    candidate = (
        f"title: {replay.CANDIDATE_TITLE}\n"
        f"id: {replay.CANDIDATE_ID}\n"
        f"author: {replay.CANDIDATE_AUTHOR}\n"
        "status: test\nlogsource: {category: webserver}\n"
        "detection: {keywords: [select], condition: keywords}\nlevel: high\n"
    )
    candidate_path.write_text(candidate, encoding="utf-8")
    (sigma / "SOURCE").write_text(
        f"{replay.CANDIDATE_REPOSITORY}@{replay.CANDIDATE_COMMIT}\n", encoding="utf-8"
    )
    (sigma / "LICENSE").write_text("Detection Rule License (DRL) 1.1\n", encoding="utf-8")
    monkeypatch.setattr(replay, "CANDIDATE_SHA256", hashlib.sha256(candidate.encode()).hexdigest())

    ordered_receipt, candidate_receipt, _ = replay._rule_receipts(tmp_path)

    assert ordered_receipt["id"] == replay.ORDERED_RECEIPT
    assert ordered_receipt["repository_authored"] is True
    assert candidate_receipt["id"] == replay.CANDIDATE_RECEIPT
    assert candidate_receipt["status"] == "test"
    assert candidate_receipt["license"] == "Detection Rule License 1.1"


def test_independent_verifier_counts_unique_events_not_rule_matches() -> None:
    matches = [
        match(
            replay.CANDIDATE_ID,
            detector="ordered-credential-public-addition",
            title=replay.CANDIDATE_TITLE,
            native="high",
            level="high",
            event_id="same-event",
        ),
        match(
            "another-high-rule",
            detector="ordered-credential-public-addition",
            native="high",
            level="high",
            event_id="same-event",
        ),
    ]
    state = verify._state(matches, lambda item: item["level"] in verify.POST_RUN_LEVELS)

    assert state["step"]["counting_alert_occurrences"] == 2
    assert state["step"]["unique_counting_source_events"] == 1
    assert state["step"]["distinct_counting_rules"] == 2
