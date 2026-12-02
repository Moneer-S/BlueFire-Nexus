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
