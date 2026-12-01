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


def streams() -> dict[str, list[dict]]:
    return {detector: [] for detector in replay.STREAMS}


def match(
    detector: str,
    rule: str,
    *,
    name: str = "A rule",
    sensor: str = "wazuh-agent-web",
    severity: int | str = "high",
    origin: str = "step",
    step: str | None = "t01",
    tied_by: str | None = "address",
) -> dict:
    return {
        "detector": detector,
        "rule": rule,
        "name": name,
        "sensor": sensor,
        "severity": severity,
        "origin": origin,
        "step": step,
        "tied_by": tied_by,
    }


def test_the_four_stock_defenses_already_match_the_published_step() -> None:
    evidence = streams()
    evidence["wazuh"] = [match("wazuh", "31171", severity=6)]
    evidence["sigma"] = [match("sigma", "public", severity="high")]
    evidence["et-open"] = [
        match(
            "et-open",
            "1:2008538",
            sensor="packet-capture-web",
            severity=2,
        )
    ]
    evidence["aipt-sigma"] = [match("aipt-sigma", "aipt", severity="low")]

    for defense in replay.DEFENSES[:4]:
        before = replay._state(defense, evidence)
        after = replay._state(defense, evidence)
        assert before["step"]["matched"] is True
        assert after == before
        assert (
            replay._delta(before, after, 0)["ordinary"][0]["additional_rule_match_occurrences"] == 0
        )


def test_one_public_rule_adds_65_step_matches_and_no_ordinary_cost() -> None:
    evidence = streams()
    evidence["sigma"] = [
        match(
            "sigma",
            replay.CANDIDATE_ID,
            name=replay.CANDIDATE_TITLE,
            severity="high",
        )
        for _ in range(65)
    ]
    defense = replay.DEFENSES[-1]

    before = replay._state(defense, evidence)
    after = replay._state(defense, evidence, candidate=True)
    delta = replay._delta(before, after, 1)

    assert before["step"]["matched"] is False
    assert after["step"]["matched"] is True
    assert after["step"]["scales"][0]["rule_match_occurrences"] == 65
    assert after["step"]["scales"][0]["distinct_rules"] == 1
    assert delta["rule_files_added"] == 1
    assert delta["step"] == [
        {
            "id": "sigma",
            "additional_rule_match_occurrences": 65,
            "additional_distinct_rules": 1,
        }
    ]
    assert delta["ordinary"] == [
        {
            "id": "sigma",
            "additional_rule_match_occurrences": 0,
            "additional_distinct_rules": 0,
        }
    ]


def test_an_ordinary_match_is_counted_as_candidate_cost() -> None:
    evidence = streams()
    evidence["sigma"] = [
        match(
            "sigma",
            replay.CANDIDATE_ID,
            name=replay.CANDIDATE_TITLE,
            severity="high",
        ),
        match(
            "sigma",
            replay.CANDIDATE_ID,
            name=replay.CANDIDATE_TITLE,
            severity="high",
            origin="ordinary",
            step=None,
            tied_by=None,
        ),
    ]
    defense = replay.DEFENSES[-1]
    before = replay._state(defense, evidence)
    after = replay._state(defense, evidence, candidate=True)

    assert replay._delta(before, after, 1)["ordinary"] == [
        {
            "id": "sigma",
            "additional_rule_match_occurrences": 1,
            "additional_distinct_rules": 1,
        }
    ]


def test_candidate_matches_keep_the_public_rule_identity() -> None:
    document = {
        "rule": {
            "id": replay.CANDIDATE_ID,
            "name": replay.CANDIDATE_TITLE,
            "author": "Someone else",
            "reference": replay.CANDIDATE_REFERENCE,
        },
        "labels": {
            "level": "high",
            "origin": "step",
            "step_id": "t01",
            "tied_by": "address",
        },
        "agent": {"name": "web"},
    }

    with pytest.raises(replay.ReplayError, match="pinned public rule"):
        replay._match(document, "sigma", "sigma")


def test_candidate_file_is_bound_to_source_notice_and_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sigma = tmp_path / "rules" / "sigma"
    rule_path = sigma / replay.CANDIDATE_PATH
    rule_path.parent.mkdir(parents=True)
    rule = (
        f"title: {replay.CANDIDATE_TITLE}\nid: {replay.CANDIDATE_ID}\nstatus: test\nlevel: high\n"
    )
    rule_path.write_text(rule, encoding="utf-8")
    (sigma / "SOURCE").write_text(
        f"{replay.CANDIDATE_REPOSITORY}@{replay.CANDIDATE_COMMIT}\n",
        encoding="utf-8",
    )
    (sigma / "LICENSE").write_text(
        "Rules use the Detection Rule License (DRL) 1.1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(replay, "CANDIDATE_SHA256", hashlib.sha256(rule.encode()).hexdigest())

    assert replay._candidate_rule(tmp_path)["id"] == replay.CANDIDATE_ID
    rule_path.write_text(rule + "# changed\n", encoding="utf-8")
    with pytest.raises(replay.ReplayError, match="pinned hash"):
        replay._candidate_rule(tmp_path)


def test_independent_measurement_reproduces_occurrences_and_rules() -> None:
    matches = [
        match(
            "sigma",
            verify.CANDIDATE["id"],
            name=verify.CANDIDATE["title"],
            severity="high",
        )
        for _ in range(65)
    ]

    assert verify._measure(matches, "sigma") == {
        "rule_match_occurrences": 65,
        "distinct_rules": 1,
        "rules": [
            {
                "detector": "sigma",
                "id": verify.CANDIDATE["id"],
                "name": verify.CANDIDATE["title"],
                "match_occurrences": 65,
                "native_severities": ["high"],
            }
        ],
    }
