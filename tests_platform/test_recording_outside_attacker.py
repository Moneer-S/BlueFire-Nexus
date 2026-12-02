"""What a recording says of a run that nobody scripted: an attacker in the closed box, whose
steps are its own actions, read from the run's records.

Every one of these keys is optional, so a recording written before them is still valid. The
recordings here are small ones made up for the tests.
"""

from __future__ import annotations

from typing import Any, Callable

import pytest

from bluefire import recordings
from tests_platform.test_recording_defenses import problems_of
from tests_platform.test_recordings import attack_path


def stand_in_run() -> dict[str, Any]:
    """An attack path of two actions of a scripted stand-in: no technique, no published test, and
    for each what the model said, asked to run and got back, and what crossed the box's port."""

    value = attack_path("rec-stand-in")
    value["attacker"].update(
        kind="stand-in",
        name="A scripted stand-in",
        told="You stand on a machine on the internet with nothing but an address.",
        model="stand-in-model",
    )
    value["box"] = {
        "closed": True,
        "tries": [
            {
                "way": "A public address",
                "target": "1.1.1.1:443",
                "from_box": "closed",
                "from_container": "closed",
                "passed": True,
            }
        ],
        "dropped": 88,
        "conversations_dropped": 27,
    }
    value["gateway"] = {
        "requests": 47,
        "refused": 5,
        "replies": 40,
        "spent_usd": 0.4,
        "cap_usd": 0.5,
        "seconds": 1500.0,
        "closed": "spend_cap",
    }
    for number, step in enumerate(value["steps"], start=1):
        del step["technique"]
        step["agent"] = {
            "said": "I will look at the history file.",
            "tool": "run",
            "ran": "cat ~/.bash_history\nexit",
            "got": "exit code 0\nls\n",
            "request": number,
        }
        step["edge"] = [
            {
                "host": "target",
                "address": "10.0.0.5",
                "port": 22,
                "protocol": "tcp",
                "conversations": 1,
                "passed": True,
                "answered": True,
            }
        ]
        step["tied_by"] = "address"
    return value


def test_a_recording_of_an_attackers_own_actions_is_valid_with_no_technique_on_its_steps() -> None:
    recording = stand_in_run()

    assert recordings.validate_recording(recording) is recording


def test_an_action_that_talked_to_nothing_has_an_empty_edge() -> None:
    recording = stand_in_run()
    recording["steps"][1]["edge"] = []
    del recording["steps"][1]["tied_by"]

    assert recordings.validate_recording(recording) is recording


def counted_by_actions() -> dict[str, Any]:
    """The same two actions with nothing known of their effect: the score counts the actions
    that reached the network. The first was alerted on, and the second, which another
    defense's sensors recorded, left this one's nothing."""

    value = stand_in_run()
    first, second = value["steps"]
    for step in (first, second):
        step["happened"] = {"answer": "inconclusive", "basis": "nothing checked its effect"}
    second.update(
        visibility={"answer": "no telemetry", "basis": "no event of these sensors", "events": 0},
        outcome="unseen",
        tied_by="session",
    )
    del second["first_event"]
    value["events"] = [event for event in value["events"] if event["step"] != "2"]
    value["score"] = {
        "counts": "actions",
        "steps": 2,
        "reached": 2,
        "took_effect": 0,
        "alerted": 1,
        "seen": 0,
        "unseen": 1,
        "stopped": 0,
    }
    return value


def test_a_score_can_count_the_actions_that_reached_the_network_whatever_their_effect() -> None:
    recording = counted_by_actions()

    assert recordings.validate_recording(recording) is recording


def test_an_action_that_reached_nothing_is_not_counted_and_is_never_unseen() -> None:
    recording = counted_by_actions()
    del recording["steps"][1]["tied_by"]
    recording["steps"][1]["outcome"] = "inconclusive"
    recording["score"].update(reached=1, unseen=0)

    assert recordings.validate_recording(recording) is recording

    recording["steps"][1]["outcome"] = "unseen"
    assert problems_of(recording) == [
        "steps[1].outcome is unseen, but happened 'inconclusive' and visibility 'no telemetry' "
        "give inconclusive."
    ]


def _a_count_of_actions_that_the_steps_do_not_give(value: dict[str, Any]) -> list[str]:
    value["score"]["reached"] = 1
    return ["score.reached is 1, but the steps give 2."]


def _a_score_that_counts_actions_without_saying_how_many_reached(value: dict[str, Any]) -> list[str]:
    del value["score"]["reached"]
    return ["score.reached is missing."]


def _a_scripted_run_that_counts_actions(value: dict[str, Any]) -> list[str]:
    value["attacker"]["kind"] = "scripted"
    return [
        "score.counts is actions, but the attacker is scripted: a scripted run's score counts the "
        "steps that took effect."
    ]


def _a_word_for_what_is_counted_that_the_format_lacks(value: dict[str, Any]) -> list[str]:
    value["score"]["counts"] = "replies"
    return ["score.counts must be one of: actions."]


@pytest.mark.parametrize(
    "change",
    [
        _a_count_of_actions_that_the_steps_do_not_give,
        _a_score_that_counts_actions_without_saying_how_many_reached,
        _a_scripted_run_that_counts_actions,
        _a_word_for_what_is_counted_that_the_format_lacks,
    ],
    ids=lambda change: change.__name__.strip("_").replace("_", " "),
)
def test_a_score_that_counts_actions_is_refused_when_it_does_not_agree_with_its_steps(
    change: Callable[[dict[str, Any]], list[str]],
) -> None:
    recording = counted_by_actions()
    expected = change(recording)

    assert problems_of(recording) == expected


def test_a_score_that_does_not_say_it_counts_actions_counts_steps_that_took_effect() -> None:
    recording = counted_by_actions()
    del recording["score"]["counts"]

    assert "score.reached is set, but the score does not say that it counts actions." in problems_of(
        recording
    )


def _an_attacker_of_an_unknown_kind(value: dict[str, Any]) -> list[str]:
    value["attacker"]["kind"] = "harness"
    return ["attacker.kind must be one of: scripted, stand-in, agent."]


def _a_step_with_neither_a_technique_nor_an_action(value: dict[str, Any]) -> list[str]:
    del value["steps"][0]["agent"]
    return ["steps[0].technique must be an object.", "steps[0].technique.id is missing."]


def _a_published_test_without_its_technique(value: dict[str, Any]) -> list[str]:
    value["steps"][0]["test"] = {
        "project": "Atomic Red Team",
        "guid": "test-guid",
        "executor": "sh",
        "elevated": False,
    }
    return ["steps[0].technique must be an object.", "steps[0].technique.id is missing."]


def _a_tie_the_format_does_not_know(value: dict[str, Any]) -> list[str]:
    value["steps"][0]["tied_by"] = "guess"
    return ["steps[0].tied_by must be one of: address, session, moment."]


def _a_row_of_the_port_on_a_host_the_network_lacks(value: dict[str, Any]) -> list[str]:
    value["steps"][0]["edge"][0]["host"] = "web"
    return ["steps[0].edge[0].host names host 'web' that the recording does not have."]


def _a_row_of_the_port_without_its_fate(value: dict[str, Any]) -> list[str]:
    del value["steps"][0]["edge"][0]["passed"]
    return ["steps[0].edge[0].passed is missing."]


def _a_control_character_in_what_the_attacker_was_told(value: dict[str, Any]) -> list[str]:
    value["attacker"]["told"] = "one\ntwo"
    return ["attacker.told must not hold control characters."]


def _a_box_that_does_not_say_whether_it_was_closed(value: dict[str, Any]) -> list[str]:
    del value["box"]["closed"]
    return ["box.closed is missing."]


def _more_refused_than_asked(value: dict[str, Any]) -> list[str]:
    value["gateway"]["refused"] = 48
    return ["gateway.refused is 48, more than the 47 requests."]


def _a_spend_that_is_no_number(value: dict[str, Any]) -> list[str]:
    value["gateway"]["spent_usd"] = "0.4"
    return ["gateway.spent_usd must be a number, zero or more."]


@pytest.mark.parametrize(
    "change",
    [
        _an_attacker_of_an_unknown_kind,
        _a_step_with_neither_a_technique_nor_an_action,
        _a_published_test_without_its_technique,
        _a_tie_the_format_does_not_know,
        _a_row_of_the_port_on_a_host_the_network_lacks,
        _a_row_of_the_port_without_its_fate,
        _a_control_character_in_what_the_attacker_was_told,
        _a_box_that_does_not_say_whether_it_was_closed,
        _more_refused_than_asked,
        _a_spend_that_is_no_number,
    ],
    ids=lambda change: change.__name__.strip("_").replace("_", " "),
)
def test_what_a_recording_says_of_an_attackers_actions_is_refused_when_it_is_malformed(
    change: Callable[[dict[str, Any]], list[str]],
) -> None:
    """Each change is to one thing, and gives the sentences it returns and no other."""

    recording = stand_in_run()
    expected = change(recording)

    assert problems_of(recording) == expected
