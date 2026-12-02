"""What a recording says of its run as a whole: the case, the stages, the plan, the guards, what
stopped a step, how each defense judged and what it gave its reader to read.

Every one of these keys is optional, so a recording written before them is still valid: the
shipped recordings, which have none, are checked in ``test_recordings.py``. The recordings here
are small ones made up for the tests.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

from bluefire import recordings
from bluefire.application_errors import APIError
from bluefire.service import BlueFireService
from tests_platform.test_recording_defenses import judged_twice, problems_of
from tests_platform.test_recordings import attack_path, small_recording

ROOT = Path(__file__).resolve().parents[1]


def turned_path() -> dict[str, Any]:
    """A path of two steps through two stages: a ban stopped the first step, and the path went on
    at the second, by the other way in. One more step of the first stage was never reached."""

    value = attack_path("rec-turned-path")
    first, second = value["steps"]
    first["happened"] = {"answer": "blocked", "basis": "the target refused the connection"}
    first["outcome"] = "stopped"
    first["turn"] = {"outcome": "blocked", "to_step": "2"}
    first["stage"] = "ssh"
    first["stopped_by"] = {
        "guard": "fail2ban-sshd",
        "at": "target",
        "plain": "fail2ban had banned the attacker's address, and the target refused the connection.",
    }
    second["stage"] = "shop"
    value["score"].update(took_effect=1, alerted=0, stopped=1, goal_reached=False)
    value["case"] = {
        "id": "ssh-fail2ban",
        "title": "The SSH door first, with fail2ban on the target",
        "plain": "The SSH door was tried first, with fail2ban on the target switched on.",
    }
    value["stages"] = [
        {"id": "ssh", "title": "The SSH door", "plain": "Guess a password, then work inward."},
        {"id": "shop", "title": "The shop's door", "plain": "Open the search page, then work inward."},
    ]
    value["guards"] = [
        {
            "id": "fail2ban-sshd",
            "name": "fail2ban on the target's SSH server",
            "kind": "ban",
            "host": "target",
            "plain": "Bans an address for 10 minutes after 5 failed logins within 10 minutes.",
            "stock": True,
            "cost": {
                "plain": "5 of 23 ordinary SSH logins were refused.",
                "ordinary": [{"what": "SSH logins from the staff machine", "tried": 23, "refused": 5}],
            },
        }
    ]
    value["plan"] = [
        {"id": "1", "stage": "ssh", "title": first["title"]},
        {"id": "3", "stage": "ssh", "title": "A step the run never reached"},
        {"id": "2", "stage": "shop", "title": second["title"]},
    ]
    return value


def counted() -> dict[str, Any]:
    """One run judged by two defenses, the first of which says how it judged and what it wrote."""

    value = judged_twice()
    first = value["defenses"][0]
    first["judged"] = "live"
    first["alert_cost"] = {
        "scales": [
            {
                "id": "wazuh-level",
                "title": "Wazuh rule level",
                "order": "higher is more severe",
                "counts_from": "12",
                "unit": "alerts written",
                "levels": [
                    {"level": "12", "counts": True, "on_steps": 1, "on_ordinary": 0, "on_neither": 4},
                    {"level": "5", "counts": False, "on_steps": 30, "on_ordinary": 117, "on_neither": 2},
                ],
            }
        ],
        "steps": {
            step["id"]: {"scale": "wazuh-level", "level": "12"} if step["id"] == "s01" else None
            for step in value["steps"]
        },
        "unit": "alerts written",
    }
    return value


@pytest.fixture
def service(tmp_path: Path) -> Iterator[BlueFireService]:
    instance = BlueFireService(
        project_root=ROOT, runs_dir=tmp_path / "runs", product_db_path=tmp_path / "product.sqlite3"
    )
    try:
        yield instance
    finally:
        instance.close()


def test_a_recording_that_says_how_its_run_went_is_imported_and_read_back_whole(
    service: BlueFireService,
) -> None:
    for recording in (turned_path(), counted()):
        stored = service.import_recording({"recording": recording})

        assert stored["created"] is True
        assert service.recording(recording["id"])["recording"] == recording


def test_the_list_entry_of_a_path_says_which_step_a_guard_stopped_and_where() -> None:
    origin = {"kind": "imported", "note": "Imported."}

    stopped = recordings.summarize(turned_path(), origin)
    unnamed = turned_path()
    del unnamed["steps"][0]["stopped_by"], unnamed["steps"][0]["stage"]

    assert stopped["stops"] == [
        {"test": 1, "stage": "The SSH door", "place": 1, "guard": "fail2ban on the target's SSH server"}
    ]
    # A stop is told with what the recording has of it, and a path no guard stopped has no such key.
    assert recordings.summarize(unnamed, origin)["stops"] == [{"test": 1}]
    assert "stops" not in recordings.summarize(attack_path("rec-open-path"), origin)


def test_a_stop_at_a_stage_is_placed_among_the_stage_s_planned_steps_not_the_run_s() -> None:
    origin = {"kind": "imported", "note": "Imported."}
    both = turned_path()
    second = both["steps"][1]
    second["happened"] = {"answer": "blocked", "basis": "the target refused the connection"}
    second["outcome"] = "stopped"
    second["stopped_by"] = {"guard": "fail2ban-sshd"}
    both["score"].update(took_effect=0, seen=0, stopped=2)
    # A shop step planned before it that the run never reached: the second step of the run is the
    # second planned at the shop's door.
    both["plan"].insert(2, {"id": "4", "stage": "shop", "title": "Look at the shop first"})

    def places(value: dict[str, Any]) -> list[tuple[int, int]]:
        return [(stop["test"], stop["place"]) for stop in recordings.summarize(value, origin)["stops"]]

    assert places(both) == [(1, 1), (2, 2)]
    # With no plan, a step is placed among the steps of its stage in the order they ran.
    del both["plan"]
    assert places(both) == [(1, 1), (2, 1)]


def test_the_list_entry_names_the_run_s_case_and_the_defense_its_score_is_of() -> None:
    origin = {"kind": "imported", "note": "Imported."}

    path = recordings.summarize(turned_path(), origin)
    judged = recordings.summarize(counted(), origin)

    assert path["case"] == {
        "id": "ssh-fail2ban",
        "title": "The SSH door first, with fail2ban on the target",
    }
    assert "first_defense" not in path
    first = counted()["defenses"][0]
    assert judged["first_defense"] == {"id": first["id"], "name": first["name"], "judged": "live"}
    assert "case" not in recordings.summarize(attack_path("rec-open-path"), origin)


def test_a_guard_needs_only_its_id_and_its_name_and_a_run_can_have_none() -> None:
    bare = turned_path()
    bare["guards"] = [{"id": "fail2ban-sshd", "name": "fail2ban"}]
    del bare["steps"][0]["stopped_by"]["at"], bare["steps"][0]["stopped_by"]["plain"]
    none = attack_path("rec-no-guard")
    none["guards"] = []

    assert recordings.validate_recording(bare) is bare
    assert recordings.validate_recording(none) is none


def _a_case_id_with_a_space(value: dict[str, Any]) -> list[str]:
    value["case"]["id"] = "ssh fail2ban"
    return ["case.id must be 1 to 64 letters, digits, '-' or '_'."]


def _a_case_without_its_sentence(value: dict[str, Any]) -> list[str]:
    del value["case"]["plain"]
    return ["case.plain is missing."]


def _a_stage_twice(value: dict[str, Any]) -> list[str]:
    value["stages"][1]["id"] = "ssh"
    return [
        "stages[1].id repeats the id 'ssh'.",
        "plan[2].stage names stage 'shop' that the recording does not have.",
        "steps[1].stage names stage 'shop' that the recording does not have.",
    ]


def _a_stage_of_a_step_the_run_lacks(value: dict[str, Any]) -> list[str]:
    value["steps"][1]["stage"] = "back door"
    return ["steps[1].stage names stage 'back door' that the recording does not have."]


def _a_stage_of_the_plan_the_run_lacks(value: dict[str, Any]) -> list[str]:
    value["plan"][1]["stage"] = "back door"
    return ["plan[1].stage names stage 'back door' that the recording does not have."]


def _a_planned_step_twice(value: dict[str, Any]) -> list[str]:
    value["plan"][1]["id"] = "1"
    return ["plan[1].id repeats the id '1'."]


def _a_guard_on_a_host_the_network_lacks(value: dict[str, Any]) -> list[str]:
    value["guards"][0]["host"] = "web"
    return ["guards[0].host names host 'web' that the recording does not have."]


def _a_guard_without_a_name(value: dict[str, Any]) -> list[str]:
    del value["guards"][0]["name"]
    return ["guards[0].name is missing."]


def _more_refused_than_tried(value: dict[str, Any]) -> list[str]:
    value["guards"][0]["cost"]["ordinary"][0]["refused"] = 24
    return ["guards[0].cost.ordinary[0].refused is 24, more than the 23 that were tried."]


def _a_cost_that_is_not_a_count(value: dict[str, Any]) -> list[str]:
    value["guards"][0]["cost"]["ordinary"][0]["tried"] = "23"
    return ["guards[0].cost.ordinary[0].tried must be a whole number from 0 to 1000000000."]


def _stopped_by_a_guard_the_run_lacks(value: dict[str, Any]) -> list[str]:
    value["steps"][0]["stopped_by"]["guard"] = "account-lock"
    return ["steps[0].stopped_by.guard names guard 'account-lock' that the recording does not have."]


def _stopped_at_a_host_the_network_lacks(value: dict[str, Any]) -> list[str]:
    value["steps"][0]["stopped_by"]["at"] = "web"
    return ["steps[0].stopped_by.at names host 'web' that the recording does not have."]


def _a_step_that_took_effect_and_says_what_stopped_it(value: dict[str, Any]) -> list[str]:
    value["steps"][1]["stopped_by"] = {"guard": "fail2ban-sshd"}
    return ["steps[1].stopped_by is set, but the step did not happen blocked."]


def _a_goal_time_for_a_goal_that_was_not_reached(value: dict[str, Any]) -> list[str]:
    value["score"]["goal_seconds"] = 1.5
    return ["score.goal_seconds is set, but goal_reached says the goal was not reached."]


@pytest.mark.parametrize(
    "change",
    [
        _a_case_id_with_a_space,
        _a_case_without_its_sentence,
        _a_stage_twice,
        _a_stage_of_a_step_the_run_lacks,
        _a_stage_of_the_plan_the_run_lacks,
        _a_planned_step_twice,
        _a_guard_on_a_host_the_network_lacks,
        _a_guard_without_a_name,
        _more_refused_than_tried,
        _a_cost_that_is_not_a_count,
        _stopped_by_a_guard_the_run_lacks,
        _stopped_at_a_host_the_network_lacks,
        _a_step_that_took_effect_and_says_what_stopped_it,
        _a_goal_time_for_a_goal_that_was_not_reached,
    ],
    ids=lambda change: change.__name__.strip("_").replace("_", " "),
)
def test_what_a_recording_says_of_its_run_is_refused_when_it_names_what_the_run_lacks(
    change: Callable[[dict[str, Any]], list[str]],
) -> None:
    """Each change is to one thing, and gives the sentences it returns and no other."""

    recording = turned_path()
    expected = change(recording)

    assert problems_of(recording) == expected


def test_more_stages_or_guards_than_one_run_has_are_refused() -> None:
    stages, guards = turned_path(), turned_path()
    stages["stages"] = [
        {"id": f"stage-{number}", "title": f"Stage {number}"} for number in range(recordings.MAX_STAGES + 1)
    ]
    guards["guards"] = [
        {"id": f"guard-{number}", "name": f"Guard {number}"} for number in range(recordings.MAX_GUARDS + 1)
    ]

    assert problems_of(stages)[0] == "stages has 17 entries; at most 16 are allowed."
    assert problems_of(guards)[0] == "guards has 17 entries; at most 16 are allowed."


def _judged_after_with_rules_that_ran_live(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["judged"] = "after"
    return [
        "defenses[0].judged is after, which holds only when the defense has rule sets and every one "
        "of them ran after the run."
    ]


def _judged_live_with_no_rule_set(value: dict[str, Any]) -> list[str]:
    value["defenses"][1]["judged"] = "live"
    return [
        "defenses[1].judged is live, which holds only when the defense has rule sets and every one "
        "of them ran live."
    ]


def _judged_in_another_word(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["judged"] = "during the run"
    return ["defenses[0].judged must be one of: live, after."]


def _judged_live_by_a_rule_set_whose_time_is_a_list(value: dict[str, Any]) -> list[str]:
    # The bad value is reported where it stands, and nothing more is concluded from it.
    value["network"]["detectors"][0]["when"] = []
    return ["network.detectors[0].when must be non-empty text."]


def _a_scale_that_runs_no_way(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["scales"][0]["order"] = "bigger is worse"
    return [
        "defenses[0].alert_cost.scales[0].order must be one of: higher is more severe, lower is "
        "more severe."
    ]


def _a_level_twice(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["scales"][0]["levels"][1]["level"] = "12"
    return ["defenses[0].alert_cost.scales[0].levels[1].level repeats the level '12'."]


def _a_group_left_out_of_a_level(value: dict[str, Any]) -> list[str]:
    del value["defenses"][0]["alert_cost"]["scales"][0]["levels"][0]["on_neither"]
    return ["defenses[0].alert_cost.scales[0].levels[0].on_neither is missing."]


def _a_count_below_zero(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["scales"][0]["levels"][0]["on_steps"] = -1
    return [
        "defenses[0].alert_cost.scales[0].levels[0].on_steps must be a whole number from 0 to "
        "1000000000."
    ]


def _a_unit_the_format_does_not_have(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["unit"] = "distinct rules"
    return ["defenses[0].alert_cost.unit must be one of: alerts written, rule matches."]


def _a_level_of_a_step_the_run_lacks(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["steps"]["s99"] = None
    return ["defenses[0].alert_cost.steps names step 's99' that the recording does not have."]


def _a_step_on_a_scale_the_defense_lacks(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["steps"]["s01"]["scale"] = "sigma-level"
    return [
        "defenses[0].alert_cost.steps.s01.scale names a scale that this alert_cost does not have."
    ]


def _a_step_at_a_level_its_scale_does_not_list(value: dict[str, Any]) -> list[str]:
    value["defenses"][0]["alert_cost"]["steps"]["s01"]["level"] = "10"
    return ["defenses[0].alert_cost.steps.s01.level names a level that its scale does not list."]


def _a_goal_reached_for_one_defense_only(value: dict[str, Any]) -> list[str]:
    value["score"]["goal_reached"] = True
    value["defenses"][0]["score"]["goal_reached"] = True
    value["defenses"][1]["score"].pop("goal_reached", None)
    return [
        "defenses[1].score.goal_reached differs from defenses[0].score.goal_reached: the goal was "
        "reached for every defense or for none."
    ]


@pytest.mark.parametrize(
    "change",
    [
        _judged_after_with_rules_that_ran_live,
        _judged_live_with_no_rule_set,
        _judged_in_another_word,
        _judged_live_by_a_rule_set_whose_time_is_a_list,
        _a_scale_that_runs_no_way,
        _a_level_twice,
        _a_group_left_out_of_a_level,
        _a_count_below_zero,
        _a_unit_the_format_does_not_have,
        _a_level_of_a_step_the_run_lacks,
        _a_step_on_a_scale_the_defense_lacks,
        _a_step_at_a_level_its_scale_does_not_list,
        _a_goal_reached_for_one_defense_only,
    ],
    ids=lambda change: change.__name__.strip("_").replace("_", " "),
)
def test_how_a_defense_judged_and_what_it_wrote_is_refused_when_it_does_not_hold_together(
    change: Callable[[dict[str, Any]], list[str]],
) -> None:
    recording = counted()
    expected = change(recording)

    assert problems_of(recording) == expected


@pytest.mark.parametrize(
    ("when", "problem"),
    [
        ([], "must be non-empty text."),
        ({}, "must be non-empty text."),
        (["live"], "must be non-empty text."),
        (7, "must be non-empty text."),
        (None, "is null; it must be given."),
    ],
)
def test_a_shipped_recording_whose_rule_set_ran_at_no_time_the_format_has_is_refused_at_import(
    service: BlueFireService, when: Any, problem: str
) -> None:
    # A list or an object cannot be in a set, and comparing the times of a judged defense's rule
    # sets as a set made the import end in a TypeError that it does not catch.
    shipped = ROOT / "bluefire" / "data" / "recordings" / "range-one-ssh-open.json"
    recording = json.loads(shipped.read_text(encoding="utf-8"))
    recording["id"] = "range-one-ssh-open-changed"
    recording["defenses"][0]["judged"] = "live"
    recording["network"]["detectors"][0]["when"] = when

    with pytest.raises(APIError) as refused:
        service.import_recording({"recording": recording})

    assert (refused.value.status, refused.value.code) == (422, "recording_invalid")
    assert isinstance(refused.value.details, dict)
    # The one bad value is the one problem: nothing is concluded from it about the defense.
    assert refused.value.details["problems"] == [f"network.detectors[0].when {problem}"]


def test_whether_the_goal_was_reached_is_said_only_of_an_attack_path_with_a_goal() -> None:
    reached = attack_path("rec-goal-reached")
    reached["score"].update(goal_reached=True, goal_seconds=1.5)
    listed = small_recording("rec-list-with-a-goal")
    listed["score"]["goal_reached"] = False
    no_goal = attack_path("rec-no-goal")
    no_goal["attacker"]["goal"] = None
    no_goal["score"]["goal_reached"] = False
    in_words = attack_path("rec-goal-in-words")
    in_words["score"]["goal_reached"] = "yes"

    assert recordings.validate_recording(reached) is reached
    assert problems_of(listed) == ["score.goal_reached is written only for an attack path."]
    assert problems_of(no_goal) == ["score.goal_reached is set, but the attacker has no goal."]
    assert problems_of(in_words) == ["score.goal_reached must be true or false."]


def test_any_path_can_say_that_its_time_comparison_is_unverified_and_then_holds_no_race_seconds() -> None:
    # Two steps that both took effect, with a goal that was reached: the clocks of the steps and of
    # the alerts were not shown to agree, so the recording gives no seconds, and still says the goal.
    value = attack_path("rec-unverified")
    value["source"]["setup"] = {"time_comparison": "unverified"}
    value["score"]["goal_reached"] = True

    assert recordings.validate_recording(value) is value

    timed = copy.deepcopy(value)
    timed["score"]["goal_seconds"] = 1.5
    assert problems_of(timed) == [
        "score.goal_seconds is set, but source.setup.time_comparison says cross-clock timing is unverified."
    ]
    another = copy.deepcopy(value)
    another["source"]["setup"]["time_comparison"] = "verified"
    assert problems_of(another) == ["source.setup.time_comparison must be one of: unverified."]
