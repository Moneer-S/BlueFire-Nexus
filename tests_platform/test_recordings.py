from __future__ import annotations

import base64
import copy
import hashlib
import json
import threading
from pathlib import Path
from typing import Any, Iterator

import pytest

from bluefire import cli, recordings
from bluefire.api import MAX_RECORDING_REQUEST_BODY, generate_browser_bootstrap_capability
from bluefire.application_errors import APIError
from bluefire.service import BlueFireService
from bluefire.util import canonical_json_bytes
from tests_platform.conftest import wait_scale
from tests_platform.test_api import json_body, request, running_server

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "bluefire" / "data" / "recordings" / "lab-linux-host.json"
SHIPPED_RUN = "https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/45227119895"
SHIPPED_PATH = ROOT / "bluefire" / "data" / "recordings" / "range-one-ssh-open.json"
SHIPPED_PATH_RUN = "https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46941819615"


def small_recording(recording_id: str = "rec-small") -> dict[str, Any]:
    """Two steps of a test list, in the shape the lab writes them: one alerted, one seen."""

    def step(step_id: str, title: str, answer: str, events: int, outcome: str) -> dict[str, Any]:
        return {
            "id": step_id,
            "order": int(step_id),
            "role": "test",
            "title": title,
            "technique": {"id": "T1070.003"},
            "host": "target",
            "started": f"2026-11-17T17:07:2{step_id}.000Z",
            "ended": f"2026-11-17T17:07:2{step_id}.500Z",
            "happened": {"answer": "took effect", "basis": "the effect check exited with 0"},
            "visibility": {
                "answer": answer,
                "basis": "what the sensors and rules said",
                "events": events,
            },
            "outcome": outcome,
            "first_event": f"2026-11-17T17:07:2{step_id}.100Z",
            **({"first_alert": f"2026-11-17T17:07:2{step_id}.100Z"} if answer == "alert" else {}),
        }

    def event(
        event_id: str, step_id: str, time: str, kind: str, text: str, **extra: Any
    ) -> dict[str, Any]:
        return {
            "id": event_id,
            "time": time,
            "host": "target",
            "sensor": "sysmon",
            "kind": kind,
            "text": text,
            "step": step_id,
            "tied_by": "session",
            **extra,
        }

    return {
        "schema": "bluefire.recording/1",
        "id": recording_id,
        "title": "Two published tests on one Linux host",
        "kind": "test list",
        "source": {
            "engine": "bluefire-lab",
            "environment": "GitHub-hosted runner",
            "started": "2026-11-17T17:07:20Z",
            "finished": "2026-11-17T17:08:14Z",
            "tools": [{"name": "Sysmon for Linux", "version": "1.6.0", "role": "sensor"}],
        },
        "network": {
            "hosts": [{"id": "target", "name": "runner", "role": "Linux host under test", "kind": "host"}],
            "sensors": [{"id": "sysmon", "name": "Sysmon for Linux 1.6.0", "host": "target", "records": "process starts"}],
            "detectors": [{"id": "pinned", "name": "Published Sigma rules", "rules": 1, "when": "after the run"}],
        },
        "attacker": {"kind": "scripted", "description": "A list of published tests.", "goal": None},
        "steps": [
            step("1", "Clear Bash history (rm)", "alert", 2, "alerted"),
            step("2", "List running processes", "telemetry only", 1, "seen"),
        ],
        "events": [
            event("1-1", "1", "2026-11-17T17:07:21.100Z", "process start", "rm /tmp/lab/.bash_history",
                  user="lab", image="/usr/bin/rm", fields={"ProcessId": "41"}),
            event("1-2", "1", "2026-11-17T17:07:21.102Z", "file deleted", "/tmp/lab/.bash_history"),
            event("2-1", "2", "2026-11-17T17:07:22.100Z", "process start", "ps aux", image="/usr/bin/ps"),
        ],
        "alerts": [
            {"id": "alert-1", "time": "2026-11-17T17:07:21.100Z", "host": "target", "detector": "pinned",
             "rule": {"id": "rule-1", "title": "History File Deletion", "level": "high", "origin": "pinned"},
             "counts": True, "step": "1", "events": ["1-1"]},
        ],
        "score": {"steps": 2, "took_effect": 2, "alerted": 1, "seen": 1, "unseen": 0, "stopped": 0},
        "notes": [],
    }  # fmt: skip


def attack_path(recording_id: str = "rec-path") -> dict[str, Any]:
    """The same two tests as an attack path toward a goal: its race counts from test 1's start."""

    value = small_recording(recording_id)
    value["kind"] = "attack path"
    value["attacker"]["goal"] = "Read the history file of another account."
    return value


def correlated_recording(recording_id: str = "rec-correlation") -> dict[str, Any]:
    """An after-run match whose earlier evidence belongs to the preceding step."""

    value = small_recording(recording_id)
    first, terminal = value["steps"]
    first["visibility"]["answer"] = "telemetry only"
    first["outcome"] = "seen"
    first.pop("first_alert")
    terminal["visibility"]["answer"] = "alert"
    terminal["outcome"] = "alerted"
    terminal["first_alert"] = "2026-11-17T17:07:22.100Z"
    value["events"][1]["user"] = "lab"
    value["events"][2]["user"] = "lab"
    value["alerts"][0].update(
        time="2026-11-17T17:07:22.100Z",
        step="2",
        events=["1-1", "1-2", "2-1"],
    )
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


def imported_of(listed: Any) -> list[dict[str, Any]]:
    return [entry for entry in listed["recordings"] if entry["origin"]["kind"] == "imported"]


def imported(service: BlueFireService) -> list[dict[str, Any]]:
    return imported_of(service.recordings())


def refusal(service: BlueFireService, recording: dict[str, Any]) -> tuple[str, list[str]]:
    """The message and the problems of a refused import; nothing is stored."""

    with pytest.raises(APIError) as refused:
        service.import_recording({"recording": recording})
    assert refused.value.status == 422
    assert refused.value.code == "recording_invalid"
    assert imported(service) == []
    assert isinstance(refused.value.details, dict)
    return refused.value.message, list(refused.value.details["problems"])


def test_the_shipped_lab_recording_is_listed_with_its_origin_and_read_back_whole(
    service: BlueFireService,
) -> None:
    listed = service.recordings()

    assert listed["unreadable_count"] == 0
    # The example, the two runs of the pair shipped with the app, the run evaluated twice,
    # listed once by its first file, and the runs through range one: each shipped file is
    # listed, once for each id, as shipped.
    folder = ROOT / "bluefire" / "data" / "recordings"
    shipped_ids = {json.loads(path.read_bytes())["id"] for path in folder.glob("*.json")}
    assert sorted(item["id"] for item in listed["recordings"]) == sorted(shipped_ids)
    assert {item["origin"]["kind"] for item in listed["recordings"]} == {"shipped"}
    [entry] = [item for item in listed["recordings"] if item["id"] == json.loads(SHIPPED.read_bytes())["id"]]
    assert entry["origin"] == {
        "kind": "shipped",
        "run_url": SHIPPED_RUN,
        "note": "Shipped with BlueFire. A workflow of this repository recorded it in the CI "
        f"run at {SHIPPED_RUN}. BlueFire checked that it follows the recording format and "
        "that its parts agree with each other.",
    }
    assert entry["running"] is False
    assert entry["counts"]["steps"] == 91
    assert {key: entry["score"][key] for key in ("steps", "alerted", "seen", "unseen")} == {
        "steps": 60,
        "alerted": 3,
        "seen": 56,
        "unseen": 1,
    }
    detail = service.recording(entry["id"])
    assert detail["summary"] == entry
    assert detail["recording"] == json.loads(SHIPPED.read_bytes())
    # The file a comparison would name it by.
    assert detail["sha256"] == hashlib.sha256(SHIPPED.read_bytes()).hexdigest()

    shipped = json.loads(SHIPPED.read_bytes())
    again = service.import_recording({"recording": shipped})
    # Another run under the shipped id: a source of its own, so not another evaluation of it.
    shipped["source"]["commit"] = "f" * 40
    with pytest.raises(APIError) as refused:
        service.import_recording({"recording": shipped})
    assert again["created"] is False and again["summary"]["origin"]["kind"] == "shipped"
    assert refused.value.code == "recording_id_taken"
    assert imported(service) == []


def test_the_shipped_path_through_range_one_is_listed_and_served_as_its_ci_run_wrote_it(
    service: BlueFireService,
) -> None:
    payload = SHIPPED_PATH.read_bytes()
    whole = json.loads(payload)
    [entry] = [item for item in service.recordings()["recordings"] if item["id"] == whole["id"]]

    assert entry["kind"] == "attack path"
    assert entry["origin"]["kind"] == "shipped"
    # Shipped as a CI run of this repository wrote it, named by the run the file itself names.
    assert entry["origin"]["run_url"] == SHIPPED_PATH_RUN
    assert entry["origin"]["run_url"] == whole["source"]["run_url"]
    assert entry["source"]["environment"] == "GitHub-hosted runner"
    assert entry["running"] is False
    # The score and the race as the CI run measured them, every step accounted for, and the
    # goal reached: a path's score holds the moment of its first alert and of its goal.
    assert entry["score"] == whole["score"]
    assert entry["score"]["steps"] == len(whole["steps"]) > 0
    assert sum(entry["score"][key] for key in ("alerted", "seen", "unseen")) == entry["score"]["took_effect"]
    assert entry["score"]["first_alert_seconds"] > 0 and entry["score"]["goal_seconds"] > 0
    detail = service.recording(entry["id"])
    assert detail["summary"] == entry
    assert detail["recording"] == whole
    assert detail["sha256"] == hashlib.sha256(payload).hexdigest()
    # The network and the complete set of sensors the five defense views draw.
    assert [host["name"] for host in detail["recording"]["network"]["hosts"]] == [
        "attacker", "inet", "client", "web", "db", "build", "manager",
    ]  # fmt: skip
    assert [(sensor["id"], sensor["host"]) for sensor in whole["network"]["sensors"]] == [
        ("wazuh-agent-web", "web"),
        ("wazuh-agent-db", "db"),
        ("wazuh-agent-build", "build"),
        ("packet-capture-web", "web"),
    ]
    assert [(detector["id"], detector["when"]) for detector in whole["network"]["detectors"]] == [
        ("pinned", "live"),
        ("sigma", "after the run"),
        ("et-open", "after the run"),
        ("aipt-sigma", "after the run"),
        ("aipt-suricata", "after the run"),
        ("agentic-sigma", "after the run"),
        ("agentic-suricata", "after the run"),
        ("ordered-credential", "after the run"),
    ]
    detectors = {detector["id"]: detector for detector in whole["network"]["detectors"]}
    assert detectors["ordered-credential"]["name"].startswith("Repository-authored Sigma rules")
    assert detectors["sigma"]["name"].startswith("Published Sigma rules (SigmaHQ/sigma at ")
    counted_ordered = [
        alert
        for alert in whole["alerts"]
        if alert["detector"] == "ordered-credential" and alert["counts"]
    ]
    assert [
        (alert["step"], alert["rule"]["origin"], alert["rule"]["title"])
        for alert in counted_ordered
    ] == [("s08", "pinned", "Credential Search Followed By Remote Archive Collection")]
    expected = [
        ("wazuh-stock", ["pinned"], (5, 6, 0, 0)),
        ("sigma-public", ["sigma"], (0, 11, 0, 0)),
        ("packets-et-open", ["et-open"], (0, 11, 0, 0)),
        (
            "ai-tool-packs",
            ["aipt-sigma", "aipt-suricata", "agentic-sigma", "agentic-suricata"],
            (0, 11, 0, 0),
        ),
        ("ordered-credential", ["ordered-credential"], (1, 10, 0, 0)),
    ]
    assert [
        (
            defense["id"],
            defense["detectors"],
            tuple(defense["score"][key] for key in ("alerted", "seen", "unseen", "stopped")),
        )
        for defense in whole["defenses"]
    ] == expected
    assert all(defense["score"]["false_alerts"] == 0 for defense in whole["defenses"])
    assert all(defense["ordinary"]["events"] > 0 for defense in whole["defenses"])


@pytest.mark.parametrize(
    ("name", "stops"),
    [
        # Wazuh's account lock stopped step 2 at the SSH door; the attacker turned to the
        # shop's door, where the lock stopped its third step, step 5 of the run.
        (
            "range-one-ssh-account.json",
            [
                {"test": 2, "stage": "The SSH door", "place": 2, "guard": "Wazuh's account lock on web"},
                {"test": 5, "stage": "The shop's door", "place": 3, "guard": "Wazuh's account lock on web"},
            ],
        ),
        # fail2ban stopped the first step at the SSH door, and the second at the shop's door.
        (
            "range-one-ssh-fail2ban.json",
            [
                {"test": 1, "stage": "The SSH door", "place": 1, "guard": "fail2ban on web's SSH server"},
                {"test": 3, "stage": "The shop's door", "place": 2, "guard": "fail2ban on web's SSH server"},
            ],
        ),
        # The web firewall stopped the one step it let start, the first at the shop's door.
        (
            "range-one-shop-waf-pl1.json",
            [
                {
                    "test": 1,
                    "stage": "The shop's door",
                    "place": 1,
                    "guard": "Web firewall in front of the shop on web",
                }
            ],
        ),
    ],
)
def test_a_shipped_run_that_a_guard_stopped_is_listed_with_where_and_by_which_guard(
    service: BlueFireService, name: str, stops: list[dict[str, Any]]
) -> None:
    whole = json.loads((ROOT / "bluefire" / "data" / "recordings" / name).read_bytes())
    [entry] = [item for item in service.recordings()["recordings"] if item["id"] == whole["id"]]

    assert entry["origin"]["run_url"] == SHIPPED_PATH_RUN
    assert entry["score"]["goal_reached"] is False and "goal_seconds" not in entry["score"]
    assert entry["stops"] == stops
    assert entry["score"]["stopped"] == len(stops)
    # The list names the run by its case, and its score as the defense that scored it.
    assert entry["case"] == {"id": whole["case"]["id"], "title": whole["case"]["title"]}
    assert entry["first_defense"] == {
        "id": "wazuh-stock",
        "name": "Wazuh with its stock rules",
        "judged": "live",
    }


def test_the_shipped_run_of_a_scripted_stand_in_is_listed_as_one_and_counts_its_actions(
    service: BlueFireService,
) -> None:
    """Range one handed to a scripted stand-in in the box: listed under a title that names
    the stand-in, from the CI run of the box that recorded it, with a score over the
    actions that reached the range and the goal the engine's own check found reached."""

    path = ROOT / "bluefire" / "data" / "recordings" / "range-one-stand-in.json"
    whole = json.loads(path.read_bytes())
    [entry] = [item for item in service.recordings()["recordings"] if item["id"] == whole["id"]]
    box_run = "https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46907943308"

    assert whole["attacker"]["kind"] == "stand-in"
    assert whole["attacker"]["name"] == "A scripted stand-in"
    assert entry["title"] == whole["title"]
    assert "scripted stand-in" in entry["title"]
    assert entry["origin"]["kind"] == "shipped"
    assert entry["origin"]["run_url"] == box_run == whole["source"]["run_url"]
    assert "case" not in entry and "stops" not in entry
    assert entry["score"]["counts"] == "actions"
    assert entry["score"]["goal_reached"] is True
    assert entry["score"]["reached"] == 11 and entry["score"]["steps"] == len(whole["steps"]) == 14


def test_a_recording_is_imported_listed_and_read_back_whole(
    service: BlueFireService, monkeypatch: pytest.MonkeyPatch
) -> None:
    recording = small_recording()

    first = service.import_recording({"recording": recording})
    again = service.import_recording({"recording": copy.deepcopy(recording)})
    service.import_recording({"recording": small_recording("rec-other")})
    entries = imported(service)
    detail = service.recording("rec-small")
    monkeypatch.setattr(recordings, "MAX_LISTED", 1)
    bounded = service.recordings()

    assert first["created"] is True and again["created"] is False
    assert [entry["id"] for entry in entries] == ["rec-other", "rec-small"]
    # Past the bound the list says how many imported files it left out.
    assert [entry["id"] for entry in imported_of(bounded)] == ["rec-other"]
    assert bounded["omitted_count"] == 1 and bounded["unreadable_count"] == 0
    entry = entries[1]
    assert entry["counts"] == {"steps": 2, "events": 3, "alerts": 1}
    assert entry["score"] == recording["score"]
    assert entry["running"] is False
    assert "cannot confirm that the steps ran" in entry["origin"]["note"]
    assert detail["recording"] == recording


def test_a_running_recording_grows_by_import_and_is_frozen_once_finished(
    service: BlueFireService,
) -> None:
    recording = small_recording("rec-live")
    del recording["source"]["finished"]
    service.import_recording({"recording": recording})
    running = service.recording("rec-live")["summary"]["running"]
    # A running recording is replaced as it grows: its file has no SHA-256 to name it by yet.
    running_file = service.recording("rec-live").get("sha256")

    growing = copy.deepcopy(recording)
    growing["notes"] = ["Two steps have run."]
    still_running = service.import_recording({"recording": growing})
    other_run = copy.deepcopy(growing)
    other_run["source"]["started"] = "2026-11-17T17:07:19Z"
    with pytest.raises(APIError) as other_refused:
        service.import_recording({"recording": other_run})

    grown = small_recording("rec-live")
    grown["notes"] = ["The run has ended."]
    replaced = service.import_recording({"recording": grown})
    changed = small_recording("rec-live")
    changed["source"]["commit"] = "f" * 40
    with pytest.raises(APIError) as refused:
        service.import_recording({"recording": changed})

    assert running is True and running_file is None
    assert still_running["replaced"] is True and still_running["summary"]["running"] is True
    assert other_refused.value.status == 409
    assert other_refused.value.code == "recording_id_taken"
    assert replaced["replaced"] is True and replaced["summary"]["running"] is False
    assert refused.value.status == 409 and refused.value.code == "recording_id_taken"
    assert service.recording("rec-live")["recording"] == grown


def test_another_evaluation_of_a_finished_run_is_kept_beside_it_by_its_file(
    service: BlueFireService,
) -> None:
    first = small_recording("rec-twice")
    payload = json.dumps(first, indent=1).encode("utf-8")
    service.import_recording({"recording_file": base64.b64encode(payload).decode("ascii")})
    # The same run, its telemetry evaluated with other rules: the same source, other notes.
    other = copy.deepcopy(first)
    other["notes"] = ["Evaluated with the head commit's rules."]
    other_payload = json.dumps(other, indent=1).encode("utf-8")
    sent = {"recording_file": base64.b64encode(other_payload).decode("ascii")}

    kept = service.import_recording(sent)
    again = service.import_recording(sent)
    whole = service.recording_file("rec-twice", hashlib.sha256(other_payload).hexdigest())
    first_whole = service.recording_file("rec-twice", hashlib.sha256(payload).hexdigest())
    listed = [item for item in service.recordings()["recordings"] if item["id"] == "rec-twice"]
    with pytest.raises(APIError) as unknown:
        service.recording_file("rec-twice", "0" * 64)
    with pytest.raises(APIError) as malformed:
        service.recording_file("rec-twice", "not-a-digest")

    assert kept["created"] is True and kept["another_evaluation"] is True
    assert kept["sha256"] == hashlib.sha256(other_payload).hexdigest()
    assert again["created"] is False and again["another_evaluation"] is True
    assert whole["recording"] == other and whole["sha256"] == kept["sha256"]
    assert first_whole["recording"] == first
    # The list and the id's own address show the first file; the other is reached by its file.
    assert len(listed) == 1 and service.recording("rec-twice")["recording"] == first
    # The id's own address names its first file by the SHA-256 a comparison would name it by.
    assert service.recording("rec-twice")["sha256"] == hashlib.sha256(payload).hexdigest()
    assert unknown.value.status == 404 and unknown.value.code == "recording_file_not_found"
    assert malformed.value.status == 400 and malformed.value.code == "invalid_recording_file"
    assert sorted(service.recording_library.kept_files("rec-twice")) == sorted(
        [hashlib.sha256(payload).hexdigest(), kept["sha256"]]
    )


def test_no_imported_file_is_kept_under_the_id_of_a_shipped_recording(
    service: BlueFireService,
) -> None:
    shipped = next(
        item for item in service.recordings()["recordings"] if item["origin"]["kind"] == "shipped"
    )
    whole = service.recording(shipped["id"])["recording"]
    files_before = sorted(service.recording_library.kept_files(shipped["id"]))
    # The same run by its source, with other bytes: what would be another evaluation of it.
    other = copy.deepcopy(whole)
    other["notes"] = [*other.get("notes", []), "Evaluated again by someone else."]

    with pytest.raises(APIError) as refused:
        service.import_recording({"recording": other})
    # The shipped file itself, sent again, is still answered as already kept.
    again = service.import_recording({"recording": whole})

    assert refused.value.status == 409 and refused.value.code == "recording_id_taken"
    assert "shipped with BlueFire" in refused.value.message
    assert again["created"] is False
    assert sorted(service.recording_library.kept_files(shipped["id"])) == files_before
    assert service.recording(shipped["id"])["recording"] == whole


def _as_file(recording: dict[str, Any]) -> dict[str, str]:
    """The recording as the lab writes its file: indented, not canonical."""

    payload = (json.dumps(recording, indent=1) + "\n").encode("utf-8")
    return {"recording_file": base64.b64encode(payload).decode("ascii")}


def _as_object(recording: dict[str, Any]) -> dict[str, Any]:
    return {"recording": copy.deepcopy(recording)}


def _sent_digest(request: dict[str, Any]) -> str:
    """The SHA-256 of the file the store keeps for an import: the bytes sent, or the canonical
    JSON of an object."""

    if "recording_file" in request:
        return hashlib.sha256(base64.b64decode(request["recording_file"])).hexdigest()
    return hashlib.sha256(canonical_json_bytes(request["recording"]) + b"\n").hexdigest()


def _sent_recording(request: dict[str, Any]) -> Any:
    if "recording_file" in request:
        return json.loads(base64.b64decode(request["recording_file"]))
    return request["recording"]


@pytest.mark.parametrize("first_as", [_as_file, _as_object], ids=["file first", "object first"])
@pytest.mark.parametrize("second_as", [_as_file, _as_object], ids=["file second", "object second"])
def test_every_import_that_names_a_file_ends_with_that_file_served(
    service: BlueFireService,
    first_as: Any,
    second_as: Any,
) -> None:
    """Each path through an import, as in the table of paths: an answer that names a SHA-256
    names a file served under it, holding what was sent; under an imported id it is the very
    file sent, and under a shipped id a shipped file."""

    def served(request: dict[str, Any], *, shipped: bool = False) -> dict[str, Any]:
        answer = service.import_recording(request)
        recording_id = _sent_recording(request)["id"]
        whole = service.recording_file(recording_id, answer["sha256"])
        assert whole["recording"] == _sent_recording(request)
        if not shipped:
            assert answer["sha256"] == _sent_digest(request)
        assert answer["sha256"] in service.recording_library.kept_files(recording_id)
        return dict(answer)

    def refused(request: dict[str, Any]) -> str:
        recording_id = _sent_recording(request)["id"]
        before = sorted(service.recording_library.kept_files(recording_id))
        with pytest.raises(APIError) as refusal:
            service.import_recording(request)
        assert refusal.value.status == 409
        assert sorted(service.recording_library.kept_files(recording_id)) == before
        return refusal.value.code

    # A finished imported id.
    finished = small_recording("rec-finished")
    first = served(first_as(finished))
    first_digest = first["sha256"]
    assert first["created"] is True and first["another_evaluation"] is False
    same_bytes = served(first_as(finished))
    assert same_bytes["created"] is False and same_bytes["another_evaluation"] is False
    other_bytes = served(second_as(finished))
    if first_as is second_as:
        assert other_bytes["created"] is False
    else:
        # The same recording in other bytes is kept beside the first, which stays served.
        assert other_bytes["created"] is True and other_bytes["another_evaluation"] is True
        assert service.recording_file("rec-finished", first_digest)["recording"] == finished
    evaluation = copy.deepcopy(finished)
    evaluation["notes"] = ["Evaluated with other rules."]
    kept = served(second_as(evaluation))
    assert kept["created"] is True and kept["another_evaluation"] is True
    assert served(second_as(evaluation))["created"] is False
    other_run = copy.deepcopy(finished)
    other_run["source"]["started"] = "2026-11-17T17:07:19Z"
    assert refused(second_as(other_run)) == "recording_id_taken"
    still_running = copy.deepcopy(evaluation)
    del still_running["source"]["finished"]
    assert refused(second_as(still_running)) == "recording_id_taken"
    # The name a new file would take is held by a file that is not those bytes.
    third = copy.deepcopy(finished)
    third["notes"] = ["A third evaluation."]
    held = service.recording_library.root / f"rec-finished.{_sent_digest(second_as(third))}.json"
    held.write_bytes(b"{}")
    assert refused(second_as(third)) == "recording_unreadable"
    held.unlink()
    assert len(service.recording_library.kept_files("rec-finished")) < recordings.MAX_FILES_PER_ID
    assert service.recording("rec-finished")["recording"] == finished
    # The id's own answer names its first file, whatever is kept beside it, and that file is
    # served under the SHA-256 it names.
    own = service.recording("rec-finished")
    assert own["sha256"] == first_digest
    assert service.recording_file("rec-finished", own["sha256"])["recording"] == own["recording"]

    # A running imported id: the latest bytes sent are its one file.
    running = small_recording("rec-running")
    del running["source"]["finished"]
    served(first_as(running))
    assert served(first_as(running))["created"] is False
    other_bytes = served(second_as(running))
    assert other_bytes["replaced"] is (first_as is not second_as)
    # While it runs, its file is replaced as it grows, so its own answer names none.
    assert "sha256" not in service.recording("rec-running")
    grown = copy.deepcopy(running)
    grown["notes"] = ["One step has run."]
    assert served(second_as(grown))["replaced"] is True
    other_start = copy.deepcopy(grown)
    other_start["source"]["started"] = "2026-11-17T17:07:19Z"
    assert refused(second_as(other_start)) == "recording_id_taken"
    finished_run = small_recording("rec-running")
    assert served(first_as(finished_run))["replaced"] is True
    assert list(service.recording_library.kept_files("rec-running")) == [
        _sent_digest(first_as(finished_run))
    ]
    assert service.recording("rec-running")["sha256"] == _sent_digest(first_as(finished_run))

    # A shipped id: the shipped file answers, by its own digest, or the import is refused.
    whole = json.loads(SHIPPED.read_bytes())
    shipped_files = sorted(service.recording_library.kept_files(whole["id"]))
    exact = served({"recording_file": base64.b64encode(SHIPPED.read_bytes()).decode("ascii")})
    assert exact["created"] is False and exact["sha256"] == hashlib.sha256(SHIPPED.read_bytes()).hexdigest()
    in_other_bytes = served(second_as(whole), shipped=True)
    assert in_other_bytes["created"] is False and in_other_bytes["sha256"] == exact["sha256"]
    shipped_evaluation = copy.deepcopy(whole)
    shipped_evaluation["notes"] = [*whole.get("notes", []), "Evaluated again."]
    assert refused(second_as(shipped_evaluation)) == "recording_id_taken"
    assert sorted(service.recording_library.kept_files(whole["id"])) == shipped_files


def test_another_evaluation_is_refused_when_either_run_is_running_or_the_source_differs(
    service: BlueFireService, monkeypatch: pytest.MonkeyPatch
) -> None:
    running = small_recording("rec-running")
    del running["source"]["finished"]
    service.import_recording({"recording": running})
    finished = small_recording("rec-done")
    service.import_recording({"recording": finished})

    def refused(recording: dict[str, Any]) -> str:
        with pytest.raises(APIError) as refusal:
            service.import_recording({"recording": recording})
        assert refusal.value.status == 409
        return refusal.value.code

    of_a_running_run = small_recording("rec-running")
    still_running = copy.deepcopy(finished)
    del still_running["source"]["finished"]
    still_running["notes"] = ["Another evaluation."]
    other_source = copy.deepcopy(finished)
    other_source["source"]["started"] = "2026-11-17T17:07:19Z"
    other_source["notes"] = ["Another run."]
    monkeypatch.setattr(recordings, "MAX_FILES_PER_ID", 2)
    second = copy.deepcopy(finished)
    second["notes"] = ["A second evaluation."]
    service.import_recording({"recording": second})
    third = copy.deepcopy(finished)
    third["notes"] = ["A third evaluation."]

    # A running recording that finished is the grown version of it, not another evaluation.
    assert service.import_recording({"recording": of_a_running_run})["replaced"] is True
    assert refused(still_running) == "recording_id_taken"
    assert refused(other_source) == "recording_id_taken"
    assert refused(third) == "recording_files_full"


def test_a_malformed_recording_is_refused_with_a_plain_message(service: BlueFireService) -> None:
    recording = small_recording()
    recording["network"]["detectors"][0]["rules"] = 10**1000
    recording["steps"][0]["title"] = "Clear\x07history"
    recording["steps"][0]["extra"] = float("inf")
    recording["steps"][1]["outcome"] = "maybe"
    recording["steps"][1]["test"] = {
        "project": "Atomic Red Team",
        "guid": "a\x00b",
        "executor": "sh",
        "elevated": False,
    }
    recording["events"][0]["step"] = "9"
    recording["events"][1]["host"] = ["target"]
    recording["events"][2]["time"] = "2026-99-99T99:99:99Z"
    deep = small_recording()
    nested: dict[str, Any] = {}
    deep["steps"][0]["extra"] = nested
    for _ in range(1000):
        nested["a"] = {}
        nested = nested["a"]
    huge = attack_path()
    huge["score"].update(first_alert_seconds=0.1, goal_seconds=10**1000)

    message, problems = refusal(service, recording)
    _, deep_problems = refusal(service, deep)
    _, huge_problems = refusal(service, huge)
    halved = small_recording("rec-halved")
    halved["notes"] = ["half of a pair: \ud83d"]
    _, halved_problems = refusal(service, halved)

    assert message == (
        "The recording is not valid: steps[0].title must not hold control characters."
    )
    assert problems == [
        "steps[0].title must not hold control characters.",
        "steps[0].extra is not a finite number.",
        "steps[1].test.guid must not hold a NUL character.",
        "network.detectors[0].rules must be a whole number from 0 to 1000000000.",
        "steps[1].outcome must be one of: stopped, no effect, alerted, seen, unseen, inconclusive.",
        "events[0].step names step '9' that the recording does not have.",
        "events[1].host names host a value that the recording does not have.",
        "events[2].time must be a UTC time such as 2026-11-17T17:07:23.834Z.",
    ]
    assert deep_problems == ["A recording nests objects and lists at most 8 deep."]
    assert huge_problems == ["score.goal_seconds must be a number of seconds, zero or more."]
    assert halved_problems == [
        "notes[0] must not hold half of a character pair (a lone surrogate)."
    ]


def test_a_recording_whose_parts_disagree_is_refused(service: BlueFireService) -> None:
    claims = small_recording()
    claims["score"].update(steps=50, alerted=50)
    claims["steps"][1]["outcome"] = "unseen"
    claims["steps"][1]["visibility"]["events"] = 999
    claims["steps"][0]["visibility"]["kept"] = 3
    claims["steps"][1]["first_alert"] = "2026-11-17T17:07:22.100Z"
    claims["events"][0]["time"] = "1999-01-01T00:00:00Z"
    claims["score"]["first_alert_seconds"] = 0.5
    race = attack_path()
    race["score"].update(first_alert_seconds=0.001, goal_seconds=999999)

    message, problems = refusal(service, claims)
    _, race_problems = refusal(service, race)
    race["score"].update(first_alert_seconds=0.1, goal_seconds=1.5)
    accepted = service.import_recording({"recording": race})

    assert message == (
        "The recording is not valid: events[0].time falls outside the run's start and end."
    )
    assert problems == [
        "events[0].time falls outside the run's start and end.",
        "steps[0].first_event is 2026-11-17T17:07:21.100Z, but the step's first sensor event is at "
        "1999-01-01T00:00:00Z.",
        "steps[0].visibility.kept is more than visibility.events (2).",
        "steps[0].visibility counts events the recording does not hold (2).",
        "steps[1].first_alert is set, but the step has no counting alert of a pinned rule in the defense.",
        "steps[1].outcome is unseen, but happened 'took effect' and visibility 'telemetry only' "
        "give seen.",
        "steps[1].visibility counts events the recording does not hold (1).",
        "score.steps is 50, but the steps give 2.",
        "score.alerted is 50, but the steps give 1.",
        "score.seen is 1, but the steps give 0.",
        "score.unseen is 0, but the steps give 1.",
        "score.first_alert_seconds is written only for an attack path.",
    ]
    assert race_problems == [
        "score.first_alert_seconds is 0.001, but the steps give 0.100.",
        "score.goal_seconds is 999999, but no step ends that long after the first step started.",
    ]
    assert accepted["created"] is True


def test_the_race_counts_a_live_alert_from_when_it_was_raised(service: BlueFireService) -> None:
    def path(recording_id: str, when: str, first_alert_seconds: float) -> dict[str, Any]:
        race = attack_path(recording_id)
        race["network"]["detectors"][0]["when"] = when
        if when == "live":
            # The first test starts at 21.000 s and its event is at 21.100 s; the alert is
            # raised at 36.000 s, which is also the step's first alert.
            race["alerts"][0]["raised"] = "2026-11-17T17:07:36.000Z"
            race["steps"][0]["first_alert"] = "2026-11-17T17:07:36.000Z"
        race["score"]["first_alert_seconds"] = first_alert_seconds
        return race

    _, from_the_event = refusal(service, path("rec-event", "live", 0.1))
    live = service.import_recording({"recording": path("rec-raised", "live", 15.0)})
    after = service.import_recording({"recording": path("rec-after", "after the run", 0.1)})

    assert from_the_event == ["score.first_alert_seconds is 0.1, but the steps give 15.000."]
    assert live["created"] is True
    assert after["created"] is True


def test_a_steps_first_alert_counts_a_live_alert_from_when_it_was_raised(
    service: BlueFireService,
) -> None:
    def listing(recording_id: str, when: str, first: str, first_with_lab: str) -> dict[str, Any]:
        value = small_recording(recording_id)
        value["network"]["detectors"] = [
            {"id": "pinned", "name": "Published Sigma rules", "rules": 2, "when": when},
            {"id": "lab", "name": "Lab rules", "rules": 1, "when": when},
        ]
        # Test 1 has two counting alerts of published rules, raised out of the order of
        # their events: rule 1 matches at 21.100 s and is raised at 36.000 s, rule 2
        # matches at 21.102 s and is raised at 22.000 s. Test 2, seen, has a counting
        # alert of a lab rule at 22.100 s, raised at 23.000 s.
        value["alerts"] = [
            {**value["alerts"][0], "raised": "2026-11-17T17:07:36.000Z"},
            {"id": "alert-2", "time": "2026-11-17T17:07:21.102Z", "raised": "2026-11-17T17:07:22.000Z",
             "host": "target", "detector": "pinned",
             "rule": {"id": "rule-2", "title": "History File Removed", "level": "high", "origin": "pinned"},
             "counts": True, "step": "1", "events": ["1-2"]},
            {"id": "alert-3", "time": "2026-11-17T17:07:22.100Z", "raised": "2026-11-17T17:07:23.000Z",
             "host": "target", "detector": "lab",
             "rule": {"id": "rule-3", "title": "Process Listing", "level": "high", "origin": "lab"},
             "counts": True, "step": "2", "events": ["2-1"]},
        ]  # fmt: skip
        if when == "after the run":
            for alert in value["alerts"]:
                del alert["raised"]
        one, two = value["steps"]
        one.update(
            first_alert=first, outcome_with_lab_rules="alerted", first_alert_with_lab_rules=first
        )
        two.update(outcome_with_lab_rules="alerted", first_alert_with_lab_rules=first_with_lab)
        return value

    raised = listing("rec-raised", "live", "2026-11-17T17:07:22.000Z", "2026-11-17T17:07:23.000Z")
    _, from_the_events = refusal(
        service,
        listing("rec-events", "live", "2026-11-17T17:07:21.100Z", "2026-11-17T17:07:22.100Z"),
    )
    _, from_the_latest = refusal(
        service,
        listing("rec-latest", "live", "2026-11-17T17:07:36.000Z", "2026-11-17T17:07:23.000Z"),
    )
    after = listing(
        "rec-after", "after the run", "2026-11-17T17:07:21.100Z", "2026-11-17T17:07:22.100Z"
    )

    assert service.import_recording({"recording": raised})["created"] is True
    assert service.import_recording({"recording": after})["created"] is True
    assert from_the_events == [
        "steps[0].first_alert is 2026-11-17T17:07:21.100Z, the time of the alert's activity, but a "
        "step's first alert counts from when a live detector raised it: 2026-11-17T17:07:22.000Z.",
        "steps[0].first_alert_with_lab_rules is 2026-11-17T17:07:21.100Z, the time of the alert's "
        "activity, but a step's first alert counts from when a live detector raised it: "
        "2026-11-17T17:07:22.000Z.",
        "steps[1].first_alert_with_lab_rules is 2026-11-17T17:07:22.100Z, the time of the alert's "
        "activity, but a step's first alert counts from when a live detector raised it: "
        "2026-11-17T17:07:23.000Z.",
    ]
    # The alert whose event came first is not the step's first alert: the one raised first is.
    assert from_the_latest == [
        "steps[0].first_alert is 2026-11-17T17:07:36.000Z, but the step's first counting alert of a "
        "pinned rule in the defense is at 2026-11-17T17:07:22.000Z.",
        "steps[0].first_alert_with_lab_rules is 2026-11-17T17:07:36.000Z, but the step's first "
        "counting alert is at 2026-11-17T17:07:22.000Z.",
    ]


def test_a_null_in_place_of_a_left_out_value_is_refused(service: BlueFireService) -> None:
    race = attack_path()
    race["score"].update(first_alert_seconds=None, goal_seconds=1.5)
    live = small_recording("rec-live")
    live["network"]["detectors"][0]["when"] = "live"
    live["alerts"][0]["raised"] = None
    live["steps"][0]["started"] = None
    live["source"]["finished"] = None

    _, race_problems = refusal(service, race)
    _, live_problems = refusal(service, live)

    assert race_problems == [
        "score.first_alert_seconds is null; a value that is not known is left out."
    ]
    assert live_problems == [
        "source.finished is null; a value that is not known is left out.",
        "steps[0].started is null; a value that is not known is left out.",
        "alerts[0].raised is null; a value that is not known is left out.",
    ]


def test_a_step_keeps_published_tool_provenance_without_claiming_an_atomic_test(
    service: BlueFireService,
) -> None:
    legacy = small_recording("rec-legacy-step")
    with_tool = small_recording("rec-tool-step")
    with_tool["steps"][0]["tool"] = {
        "name": "n" * 200,
        "version": "v" * 200,
    }
    with_tool["steps"][0].pop("technique")
    both = small_recording("rec-dual-step")
    both["steps"][0]["test"] = {
        "project": "Atomic Red Team",
        "guid": "test-guid",
        "executor": "sh",
        "elevated": False,
    }
    both["steps"][0]["tool"] = {"name": "sqlmap", "version": "1.8.4-1"}

    assert recordings.validate_recording(legacy) is legacy
    assert recordings.validate_recording(with_tool) is with_tool
    _, problems = refusal(service, both)

    assert problems == [
        "steps[0] has both test and tool provenance; a step names either a published test "
        "or a published tool."
    ]


def test_a_recording_keeps_only_a_blocked_turn_to_the_next_executed_step() -> None:
    value = attack_path("rec-blocked-turn")
    first = value["steps"][0]
    first["happened"] = {"answer": "blocked", "basis": "a fresh response denied the request"}
    first["outcome"] = "stopped"
    first["turn"] = {"outcome": "blocked", "to_step": "2"}
    value["score"].update(took_effect=1, alerted=0, stopped=1)

    assert recordings.validate_recording(value) is value

    extra = copy.deepcopy(value)
    extra["steps"][0]["turn"]["mode"] = "blocking"
    with pytest.raises(recordings.RecordingError, match="must contain exactly outcome and to_step"):
        recordings.validate_recording(extra)

    no_block = copy.deepcopy(value)
    no_block["steps"][0]["happened"]["answer"] = "attempted without effect"
    with pytest.raises(recordings.RecordingError, match="source step did not happen blocked"):
        recordings.validate_recording(no_block)

    wrong_target = copy.deepcopy(value)
    wrong_target["steps"][0]["turn"]["to_step"] = "1"
    with pytest.raises(recordings.RecordingError, match="must name the next executed step"):
        recordings.validate_recording(wrong_target)


@pytest.mark.parametrize(
    ("provenance", "problems"),
    [
        ({}, [
            "steps[0].technique must be an object.",
            "steps[0].technique.id is missing.",
        ]),
        ({"test": {
            "project": "Atomic Red Team", "guid": "test-guid", "executor": "sh",
            "elevated": False,
        }}, [
            "steps[0].technique must be an object.",
            "steps[0].technique.id is missing.",
        ]),
        ({"tool": {"name": "sqlmap"}}, [
            "steps[0].tool.version is missing.",
            "steps[0].technique must be an object.",
            "steps[0].technique.id is missing.",
        ]),
        ({
            "test": {
                "project": "Atomic Red Team", "guid": "test-guid", "executor": "sh",
                "elevated": False,
            },
            "tool": {"name": "sqlmap", "version": "1.8.4-1"},
        }, [
            "steps[0].technique must be an object.",
            "steps[0].technique.id is missing.",
            "steps[0] has both test and tool provenance; a step names either a published test "
            "or a published tool.",
        ]),
    ],
)  # fmt: skip
def test_only_a_complete_unmixed_tool_makes_technique_optional(
    service: BlueFireService,
    provenance: dict[str, Any],
    problems: list[str],
) -> None:
    recording = small_recording()
    recording["steps"][0].pop("technique")
    recording["steps"][0].update(copy.deepcopy(provenance))

    _, found = refusal(service, recording)

    assert found == problems


@pytest.mark.parametrize(
    ("technique", "problem"),
    [
        (None, "steps[0].technique is null; a value that is not known is left out."),
        ("T1190", "steps[0].technique must be an object."),
        ({}, "steps[0].technique.id is missing."),
    ],
)
def test_a_tool_step_still_refuses_an_invalid_technique_when_one_is_given(
    service: BlueFireService, technique: Any, problem: str
) -> None:
    recording = small_recording()
    recording["steps"][0]["tool"] = {"name": "sqlmap", "version": "1.8.4-1"}
    recording["steps"][0]["technique"] = technique

    _, problems = refusal(service, recording)

    assert problems == [problem]


@pytest.mark.parametrize(
    ("tool", "problem"),
    [
        (None, "steps[0].tool is null; a value that is not known is left out."),
        ("sqlmap", "steps[0].tool must be an object."),
        ({"version": "1.8.4-1"}, "steps[0].tool.name is missing."),
        ({"name": "sqlmap"}, "steps[0].tool.version is missing."),
        ({"name": "   ", "version": "1.8.4-1"},
         "steps[0].tool.name must be non-empty text."),
        ({"name": "\ufeff", "version": "1.8.4-1"},
         "steps[0].tool.name must be non-empty text."),
        ({"name": "sqlmap", "version": "v" * 201},
         "steps[0].tool.version is longer than 200 characters."),
    ],
)  # fmt: skip
def test_published_tool_provenance_is_a_complete_pair_of_bounded_nonempty_text(
    service: BlueFireService, tool: Any, problem: str
) -> None:
    recording = small_recording()
    recording["steps"][0]["tool"] = tool

    _, problems = refusal(service, recording)

    assert problems == [problem]


_LEFT_OUT = object()


@pytest.mark.parametrize(
    ("path", "value", "problem"),
    [
        (("source", "tools"), _LEFT_OUT, "source.tools is missing."),
        (("source", "tools", 0, "role"), "camera",
         "source.tools[0].role must be one of: tests, executor, sensor, rules, rule engine."),
        (("network", "hosts", 0, "addresses"), "10.0.0.1",
         "network.hosts[0].addresses must be a list of at most 100 texts of at most 200 "
         "characters."),
        (("network", "links"), [{"from": "target", "to": "target"}],
         "network.links[0].label is missing."),
        (("network", "sensors", 0, "records"), _LEFT_OUT,
         "network.sensors[0].records is missing."),
        (("attacker", "goal"), _LEFT_OUT,
         "attacker.goal is missing; it is null when the run has no goal."),
        (("steps", 0, "technique", "name"), 5,
         "steps[0].technique.name must be non-empty text."),
        (("steps", 0, "test"), {"project": "Atomic Red Team", "guid": "g", "executor": "sh",
                                "elevated": "yes"},
         "steps[0].test.elevated must be true or false."),
        (("steps", 0, "test"), "Atomic Red Team", "steps[0].test must be an object."),
        (("steps", 0, "happened", "basis"), _LEFT_OUT, "steps[0].happened.basis is missing."),
        (("steps", 0, "visibility", "basis"), 3,
         "steps[0].visibility.basis must be non-empty text."),
        (("steps", 0, "defense"), {"title": "Mount /tmp noexec"},
         "steps[0].defense.why is missing."),
        (("events", 0, "tied_by"), _LEFT_OUT, "events[0].tied_by is missing."),
        (("events", 0, "tied_by"), "guess",
         "events[0].tied_by must be one of: session, launcher, account, systemd, address, content, "
         "window."),
        (("events", 0, "fields"), {"inode": 10**400},
         "events[0].fields must hold at most 64 plain values: text of at most 300 characters, "
         "a number no further than 9007199254740992 from zero, true, false or null."),
        (("alerts", 0, "rule", "id"), _LEFT_OUT, "alerts[0].rule.id is missing."),
        (("ordinary",), {"events": 3}, "ordinary.matches is missing."),
    ],
)  # fmt: skip
def test_a_value_the_replay_page_cannot_show_is_refused_on_import(
    service: BlueFireService, path: tuple[Any, ...], value: Any, problem: str
) -> None:
    """Each of these was once kept by the import and then refused by the replay page."""

    recording = small_recording()
    holder: Any = recording
    for key in path[:-1]:
        holder = holder[key]
    if value is _LEFT_OUT:
        del holder[path[-1]]
    else:
        holder[path[-1]] = value

    _, problems = refusal(service, recording)

    assert problems == [problem]


def test_a_step_role_the_format_does_not_name_is_refused(service: BlueFireService) -> None:
    recording = small_recording()
    recording["steps"][1]["role"] = "baseline"
    recording["score"].update(steps=1, took_effect=1, seen=0)

    _, problems = refusal(service, recording)

    assert problems == ["steps[1].role must be one of: test, canary, control, hardened, variant."]


def _host(host_id: str, kind: str = "host") -> dict[str, Any]:
    return {"id": host_id, "name": host_id, "role": f"{host_id} server", "kind": kind}


def _sensor(sensor_id: str, host: str) -> dict[str, Any]:
    return {"id": sensor_id, "name": "Wazuh agent", "host": host, "records": "log lines"}


def _engine(detector_id: str) -> dict[str, Any]:
    return {"id": detector_id, "name": f"{detector_id} rules", "rules": 1, "when": "after the run"}


def _too_many_hosts(net: dict[str, Any]) -> None:
    net["hosts"] += [_host(f"x{i}") for i in range(recordings.MAX_HOSTS)]


def _too_many_defense_hosts(net: dict[str, Any]) -> None:
    net["hosts"] += [_host(f"m{i}", "defense") for i in range(recordings.MAX_DEFENSE_HOSTS + 1)]


def _too_many_links(net: dict[str, Any]) -> None:
    net["hosts"].append(_host("x"))
    net["links"] = [
        {"from": "target", "to": "x", "label": f"port {i}"} for i in range(recordings.MAX_LINKS + 1)
    ]


def _too_many_sensors(net: dict[str, Any]) -> None:
    net["hosts"] += [_host(f"x{i}") for i in range(8)]
    net["sensors"] += [_sensor(f"s{i}", f"x{i % 8}") for i in range(recordings.MAX_SENSORS)]


def _too_many_sensors_on_a_host(net: dict[str, Any]) -> None:
    net["sensors"] += [_sensor(f"s{i}", "target") for i in range(recordings.MAX_SENSORS_ON_A_HOST)]


def _too_many_engines(net: dict[str, Any]) -> None:
    net["detectors"] += [_engine(f"d{i}") for i in range(recordings.MAX_DETECTORS)]


def _a_link_to_itself(net: dict[str, Any]) -> None:
    net["links"] = [{"from": "target", "to": "target", "label": "loopback"}]


def _a_link_twice(net: dict[str, Any]) -> None:
    net["hosts"].append(_host("x"))
    net["links"] = [{"from": "target", "to": "x", "label": "SSH"} for _ in range(2)]


_DRAWS = "are allowed, the most the live view's map draws."


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (_too_many_hosts,
         f"network.hosts has {recordings.MAX_HOSTS + 1} entries; at most {recordings.MAX_HOSTS} {_DRAWS}"),
        (_too_many_defense_hosts,
         f"network.hosts has {recordings.MAX_DEFENSE_HOSTS + 1} hosts of kind defense; the map "
         f"draws at most {recordings.MAX_DEFENSE_HOSTS}."),
        (_too_many_links,
         f"network.links has {recordings.MAX_LINKS + 1} entries; at most {recordings.MAX_LINKS} {_DRAWS}"),
        (_too_many_sensors,
         f"network.sensors has {recordings.MAX_SENSORS + 1} entries; at most "
         f"{recordings.MAX_SENSORS} {_DRAWS}"),
        (_too_many_sensors_on_a_host,
         f"network.sensors has {recordings.MAX_SENSORS_ON_A_HOST + 1} sensors on the host "
         f"'target'; the map draws at most {recordings.MAX_SENSORS_ON_A_HOST} on one host."),
        (_too_many_engines,
         f"network.detectors has {recordings.MAX_DETECTORS + 1} entries; at most "
         f"{recordings.MAX_DETECTORS} {_DRAWS}"),
        (_a_link_to_itself,
         "network.links[0] joins a host to itself; a link runs between two hosts."),
        (_a_link_twice,
         "network.links[1] repeats a link with the same hosts and label."),
    ],
)  # fmt: skip
def test_a_network_the_map_cannot_draw_is_refused_with_its_limit(
    service: BlueFireService, change: Any, problem: str
) -> None:
    """The live view's map draws at most so many of each; the page's own reader refuses the same."""

    recording = small_recording()
    change(recording["network"])

    _, problems = refusal(service, recording)

    assert problem in problems


def test_a_network_at_every_limit_of_the_map_is_kept() -> None:
    recording = small_recording()
    field = [_host(f"x{i}") for i in range(recordings.MAX_HOSTS - recordings.MAX_DEFENSE_HOSTS - 1)]
    defense = [_host(f"m{i}", "defense") for i in range(recordings.MAX_DEFENSE_HOSTS)]
    recording["network"]["hosts"] += field + defense
    recording["network"]["links"] = [
        {"from": "target", "to": f"x{i % len(field)}", "label": f"port {i}"}
        for i in range(recordings.MAX_LINKS)
    ]
    recording["network"]["sensors"] += [
        _sensor(f"s{i}", "target" if i < recordings.MAX_SENSORS_ON_A_HOST - 1 else f"x{i % len(field)}")
        for i in range(recordings.MAX_SENSORS - 1)
    ]
    recording["network"]["detectors"] += [
        _engine(f"d{i}") for i in range(recordings.MAX_DETECTORS - 1)
    ]

    assert recordings.validate_recording(recording) is recording


def _set(value: dict[str, Any], path: tuple[Any, ...], item: Any) -> None:
    holder: Any = value
    for key in path[:-1]:
        holder = holder[key]
    if item is _LEFT_OUT:
        del holder[path[-1]]
    else:
        holder[path[-1]] = item


_T = "2026-11-17T17:07:"
_SUDO = {"rule": "Sudo Use", "level": "high", "count": 1}


@pytest.mark.parametrize(
    ("kind", "changes", "problem"),
    [
        ("test list", [(("steps", 0, "ended"), f"{_T}20.900Z")],
         f"steps[0].ended is {_T}20.900Z, earlier than the step's started, {_T}21.000Z."),
        ("test list", [(("steps", 1, "started"), f"{_T}20.500Z")],
         f"steps[1].started is {_T}20.500Z, earlier than the start of steps[0], the step before "
         "it: steps run forward in their order."),
        ("test list", [(("steps", 1, "started"), f"{_T}21.400Z")],
         f"steps[1].started is {_T}21.400Z, earlier than the end of steps[0], the step before "
         "it: steps do not overlap."),
        ("test list", [(("events", 1, "time"), f"{_T}22.050Z")],
         f"steps[1] begins at {_T}22.000Z, before steps[0] ends at {_T}22.050Z: a step's events "
         "and alerts come after those of the step before it."),
        ("test list", [(("alerts", 0, "time"), f"{_T}21.050Z"), (("steps", 0, "first_alert"), f"{_T}21.050Z")],
         f"alerts[0].time is {_T}21.050Z, earlier than the earliest event the alert matched, at "
         f"{_T}21.100Z: an alert comes after the first event it names."),
        ("test list", [(("score", "false_alerts"), 7)],
         "score.false_alerts is set, but the recording has no ordinary activity to count it from."),
        ("test list", [(("ordinary",), {"events": 100, "matches": [_SUDO, _SUDO]}), (("score", "false_alerts"), 1)],
         "ordinary.matches[1].rule names 'Sudo Use' again; each rule is listed once."),
        ("test list", [(("ordinary",), {"events": 0, "matches": [{**_SUDO, "count": 1000000}]}), (("score", "false_alerts"), 1)],
         "ordinary.matches[0].count is 1000000, more than the 0 events of ordinary activity."),
        ("test list", [(("attacker", "goal"), "Read the history file.")],
         "attacker.goal is set, but a test list has no goal: it is null."),
        ("test list", [(("steps", 1, "role"), "hardened"), (("steps", 1, "compared_with"), "2"),
                       (("score", "steps"), 1), (("score", "took_effect"), 1), (("score", "seen"), 0)],
         "steps[1].compared_with names the step itself; a rerun is compared with the step it repeats."),
        ("test list", [(("steps", 0, "role"), "variant"), (("steps", 0, "compared_with"), "2"),
                       (("score", "steps"), 1), (("score", "took_effect"), 1), (("score", "alerted"), 0)],
         "steps[0].compared_with names '2', a later step; a rerun repeats a step run before it."),
        ("test list", [(("steps", 1, "compared_with"), "1")],
         "steps[1].compared_with is set on a step of role test; only a hardened or variant step "
         "repeats another."),
        ("test list", [(("source", "repository"), "example")],
         "source.repository must be a GitHub repository as owner/name, such as example/lab."),
        ("test list", [(("steps", 0, "title"), "Clear\x85history")],
         "steps[0].title must not hold control characters."),
        ("test list", [(("network", "hosts", 0, "name"), "runner\u202e")],
         "network.hosts[0].name must not hold control characters."),
        ("test list", [(("events", 0, "text"), "rm\u2028history")],
         "events[0].text must not hold control characters."),
        ("attack path", [(("steps", 0, "role"), "canary"),
                         (("score", "steps"), 1), (("score", "took_effect"), 1), (("score", "alerted"), 0)],
         "steps[0].role is canary, but an attack path begins with a step of role test: its race "
         "counts from that step's start."),
        ("attack path", [(("steps", 0, "started"), _LEFT_OUT)],
         "steps[0].started is missing, but an attack path's race counts from its first step's "
         "start."),
        ("attack path", [(("attacker", "goal"), None), (("score", "goal_seconds"), 1.5)],
         "score.goal_seconds is set, but the attacker has no goal."),
        ("attack path", [(("steps",), []), (("events",), []), (("alerts",), []),
                         (("score",), {"steps": 0, "took_effect": 0, "alerted": 0, "seen": 0,
                                       "unseen": 0, "stopped": 0, "goal_seconds": 5})],
         "score.goal_seconds is 5, but no step ends that long after the first step started."),
        ("test list", [(("steps", 0, "command"), "rm\x00x")],
         "steps[0].command must not hold a NUL character."),
    ],
)  # fmt: skip
@pytest.mark.parametrize("running", [False, True], ids=["finished", "still running"])
def test_what_the_replay_page_could_not_show_truthfully_is_refused_with_the_field_named(
    service: BlueFireService,
    kind: str,
    changes: list[tuple[tuple[Any, ...], Any]],
    problem: str,
    running: bool,
) -> None:
    """The page's reader refuses each of these too (frontend/tests/live-recording.test.ts).

    A recording that is still running is checked as a finished one is: the app follows it
    as it grows, and its reader refuses the same.
    """

    recording = attack_path() if kind == "attack path" else small_recording()
    for path, item in changes:
        _set(recording, path, item)
    if running:
        del recording["source"]["finished"]

    _, problems = refusal(service, recording)

    assert problems == [problem]


def test_what_every_real_recording_holds_is_kept(service: BlueFireService) -> None:
    """Sensors stamp their own records, and a match can name events after its moment."""

    recording = attack_path()
    # An event stamped a moment before its step's start, another after its end, and a
    # live alert raised after its first event but before the second one it names.
    recording["network"]["detectors"][0]["when"] = "live"
    recording["events"][0]["time"] = f"{_T}20.995Z"
    recording["events"][1]["time"] = f"{_T}21.700Z"
    recording["steps"][0].update(first_event=f"{_T}20.995Z", first_alert=f"{_T}21.200Z")
    recording["alerts"][0].update(time=f"{_T}20.995Z", raised=f"{_T}21.200Z", events=["1-1", "1-2"])
    recording["steps"][0]["command"] = "sh -c 'rm history'\n\x1b[0m\u2028"
    recording["source"].update(
        repository="example/lab", run_url="https://github.com/example/lab/actions/runs/1"
    )
    recording["ordinary"] = {"events": 40, "matches": [{**_SUDO, "count": 3}]}
    recording["score"].update(false_alerts=1, first_alert_seconds=0.2, goal_seconds=1.5)

    assert service.import_recording({"recording": recording})["created"] is True


def test_an_after_run_correlation_keeps_earlier_step_evidence_and_ends_on_its_terminal_event(
    service: BlueFireService,
) -> None:
    recording = correlated_recording()

    result = service.import_recording({"recording": recording})

    assert result["created"] is True
    assert service.recording(recording["id"])["recording"]["alerts"][0] == recording["alerts"][0]


def _put_later_step_evidence_at_the_terminal_time(value: dict[str, Any]) -> None:
    first, second = value["steps"]
    first.update(ended="2026-11-17T17:07:21.100Z", outcome="alerted")
    first["visibility"]["answer"] = "alert"
    first["first_alert"] = "2026-11-17T17:07:21.100Z"
    second.update(first_event="2026-11-17T17:07:21.100Z", outcome="seen")
    second["visibility"]["answer"] = "telemetry only"
    second.pop("first_alert")
    for event in value["events"]:
        event["time"] = "2026-11-17T17:07:21.100Z"
    value["alerts"][0].update(
        time="2026-11-17T17:07:21.100Z",
        step="1",
        events=["2-1", "1-1"],
    )


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (
            lambda value: value["alerts"][0].update(step="1"),
            "alerts[0].events ends with a terminal event that does not belong to the alert's step.",
        ),
        (
            lambda value: value["alerts"][0].update(time="2026-11-17T17:07:22.050Z"),
            "alerts[0].time is 2026-11-17T17:07:22.050Z, not the time of its terminal event, "
            "2026-11-17T17:07:22.100Z.",
        ),
        (
            lambda value: value["alerts"][0].update(
                step="1", time="2026-11-17T17:07:21.100Z", events=["2-1", "1-1"]
            ),
            "alerts[0].events names an event at 2026-11-17T17:07:22.100Z after its terminal event "
            "at 2026-11-17T17:07:21.100Z.",
        ),
        (
            lambda value: value["alerts"][0].update(events=["1-2", "1-1", "2-1"]),
            "alerts[0].events does not name its evidence in nondecreasing time order.",
        ),
        (
            _put_later_step_evidence_at_the_terminal_time,
            "alerts[0].events names evidence from a later step: 2.",
        ),
        (
            lambda value: value["events"][2].update(user="another-user"),
            "alerts[0].events names events of different observed users: another-user, lab.",
        ),
        (
            lambda value: value["alerts"][0].update(events=["outside-run", "2-1"]),
            "alerts[0].events names event 'outside-run' that the recording does not have.",
        ),
        (
            lambda value: (
                value["network"]["detectors"][0].update(when="live"),
                value["alerts"][0].update(raised="2026-11-17T17:07:22.100Z"),
            ),
            "alerts[0].events names an event of another step.",
        ),
    ],
)
def test_correlation_evidence_is_refused_without_one_real_terminal_actor(
    service: BlueFireService, change: Any, problem: str
) -> None:
    recording = correlated_recording()
    change(recording)

    _, problems = refusal(service, recording)

    assert problem in problems


def test_a_finished_recording_is_not_overwritten_by_an_older_import_from_another_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two libraries on one store, as the server and the command line are, import in turn."""

    root = tmp_path / "recordings"
    server, command_line = recordings.RecordingLibrary(root), recordings.RecordingLibrary(root)
    running = small_recording("rec-live")
    del running["source"]["finished"]
    server.import_recording({"recording": running})
    older = copy.deepcopy(running)
    older["notes"] = ["One step has run."]
    finished = small_recording("rec-live")

    write = recordings._write_atomically
    checked, go_on = threading.Event(), threading.Event()

    def slow_write(*args: Any, **kwargs: Any) -> None:
        if threading.current_thread().name == "older":
            checked.set()
            go_on.wait(5)
        write(*args, **kwargs)

    monkeypatch.setattr(recordings, "_write_atomically", slow_write)
    results: dict[str, Any] = {}

    def send(name: str, library: recordings.RecordingLibrary, recording: dict[str, Any]) -> None:
        try:
            results[name] = library.import_recording({"recording": recording})
        except APIError as exc:
            results[name] = exc.code

    first = threading.Thread(target=send, args=("older", server, older), name="older")
    first.start()
    assert checked.wait(5)
    second = threading.Thread(target=send, args=("finished", command_line, finished))
    second.start()
    second.join(0.5)
    go_on.set()
    # The second import is the command line library's first, which reads every shipped
    # recording, so these guards stretch on a slow runner like the suite's others.
    first.join(10 * wait_scale())
    second.join(10 * wait_scale())

    assert results["older"]["replaced"] is True
    assert results["finished"]["replaced"] is True
    assert server.get("rec-live")[0] == finished
    assert [path.name for path in root.glob("*.json")] == ["rec-live.json"]


def test_a_recording_id_cannot_reach_outside_the_store(
    service: BlueFireService, tmp_path: Path
) -> None:
    escaping = small_recording("../../outside")
    _, problems = refusal(service, escaping)
    with pytest.raises(APIError) as read_refused:
        service.recording("../product")

    assert problems == ["id must be 1 to 64 letters, digits, '-' or '_'."]
    assert read_refused.value.status == 400 and read_refused.value.code == "invalid_recording_id"
    assert not (tmp_path / "runs" / "recordings").exists()
    assert [path for path in tmp_path.rglob("outside*")] == []


def test_recordings_are_imported_and_read_through_the_http_server(
    service: BlueFireService,
) -> None:
    recording = small_recording()
    shipped = json.loads(SHIPPED.read_bytes())
    capability = generate_browser_bootstrap_capability()
    with running_server(
        service,  # type: ignore[arg-type]
        max_request_body=1024,
        bootstrap_capability=capability,
    ) as (server, _):
        created = request(server, "POST", "/api/v1/recordings", body={"recording": recording})
        listed = request(server, "GET", "/api/v1/recordings")
        detail = request(server, "GET", "/api/v1/recordings/rec-small")
        whole = request(server, "GET", f"/api/v1/recordings/{shipped['id']}")
        large = request(server, "POST", "/api/v1/recordings", body={"recording": shipped})
        missing = request(server, "GET", "/api/v1/recordings/rec-none")
        outside = request(server, "GET", "/api/v1/recordings/..%2F..%2Fproduct")
        invalid = request(
            server, "POST", "/api/v1/recordings", body={"recording": {"schema": "other"}}
        )
        other_route = request(server, "POST", "/api/v1/runs/preflight", body={"x": "y" * 2048})
        unauthenticated = request(server, "GET", "/api/v1/recordings", authenticated=False)
        server.max_recording_body = 2048
        too_large = request(
            server, "POST", "/api/v1/recordings", body={"recording": small_recording("rec-big")}
        )

    assert created[0] == 201, created[2]
    assert json_body(created[2])["summary"]["id"] == "rec-small"
    listed_ids = [item["id"] for item in json_body(listed[2])["recordings"]]
    assert shipped["id"] in listed_ids and listed_ids[-1] == "rec-small"
    assert [item["id"] for item in imported_of(json_body(listed[2]))] == ["rec-small"]
    assert json_body(detail[2])["recording"] == recording
    assert json_body(whole[2])["recording"] == shipped
    # Only the import route reads a body as large as a recording.
    assert large[0] == 201 and json_body(large[2])["created"] is False
    assert other_route[0] == 413
    assert too_large[0] == 413
    assert missing[0] == 404
    assert json_body(missing[2])["error"]["code"] == "recording_not_found"
    assert outside[0] == 400
    assert invalid[0] == 422
    assert json_body(invalid[2])["error"]["message"] == (
        "The recording is not valid: schema must be 'bluefire.recording/1'."
    )
    assert unauthenticated[0] in {401, 403}


REFUSED = ROOT / "tests_platform" / "fixtures" / "refused-recordings"
REFUSED_REASONS: dict[str, str] = json.loads((REFUSED / "reasons.json").read_bytes())["files"]


def file_body(payload: bytes) -> bytes:
    """The import route's body for a file, as the Runs screen sends it: its bytes in base64."""

    return json.dumps({"recording_file": base64.b64encode(payload).decode("ascii")}).encode()


@pytest.mark.parametrize("name", sorted(REFUSED_REASONS))
def test_a_refused_file_gets_the_same_reason_from_the_command_line_and_the_import_route(
    service: BlueFireService,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    # The Runs screen sends the file's own bytes in this body; frontend/tests/service
    # sends the same files through the screen.
    payload = (REFUSED / name).read_bytes()
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    capability = generate_browser_bootstrap_capability()

    status = cli.main(["recordings", "import", str(REFUSED / name)])
    printed = json.loads(capsys.readouterr().out)["error"]
    with running_server(
        service,  # type: ignore[arg-type]
        max_request_body=1024,
        bootstrap_capability=capability,
    ) as (server, _):
        answer = request(server, "POST", "/api/v1/recordings", body=file_body(payload))
    routed = json_body(answer[2])["error"]

    reason = REFUSED_REASONS[name]
    assert status == 2
    assert printed["code"] == "recording_invalid"
    assert printed["details"]["problems"] == [reason]
    assert answer[0] == 422
    assert routed == printed
    assert imported(service) == []


@pytest.mark.parametrize("over", [600, 4096])
def test_a_file_over_the_size_limit_gets_the_same_reason_from_every_door(
    service: BlueFireService,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    over: int,
) -> None:
    # A valid recording padded with spaces: just over the file limit, with its body in
    # base64 inside the route's own limit (600), and with its body beyond that too (4096).
    valid = (REFUSED / "title-null.json").read_bytes().replace(b'"title": null', b'"title": "Run"')
    padded = valid + b" " * (recordings.MAX_RECORDING_BYTES + over - len(valid))
    path = tmp_path / "padded.json"
    path.write_bytes(padded)
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    capability = generate_browser_bootstrap_capability()

    status = cli.main(["recordings", "import", str(path)])
    printed = json.loads(capsys.readouterr().out)["error"]
    with running_server(
        service,  # type: ignore[arg-type]
        max_request_body=1024,
        bootstrap_capability=capability,
    ) as (server, _):
        body = file_body(padded)
        if len(body) <= MAX_RECORDING_REQUEST_BODY:
            answer = request(server, "POST", "/api/v1/recordings", body=body)
        else:
            # Refused from its Content-Length alone, before a byte of it is read.
            answer = request(
                server,
                "POST",
                "/api/v1/recordings",
                extra_headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
            )

    assert status == 2
    assert printed["details"]["problems"] == [
        f"A recording file is limited to {recordings.MAX_RECORDING_BYTES} bytes."
    ]
    assert answer[0] == 422
    assert json_body(answer[2])["error"] == printed
    assert imported(service) == []


def test_an_import_body_that_is_not_json_is_refused_as_json(
    service: BlueFireService,
) -> None:
    capability = generate_browser_bootstrap_capability()
    with running_server(
        service,  # type: ignore[arg-type]
        max_request_body=1024,
        bootstrap_capability=capability,
    ) as (server, _):
        other = request(server, "POST", "/api/v1/recordings", body=b'{"record": NaN}')
        after = request(server, "POST", "/api/v1/recordings", body=file_body(b"{}") + b" x")

    assert other[0] == 400
    assert json_body(other[2])["error"]["code"] == "invalid_json"
    assert after[0] == 400
    assert json_body(after[2])["error"]["code"] == "invalid_json"


PAGE_ELEMENT = '<script id="bluefire-recording" type="application/json">'
ORIGIN_ELEMENT = '<script id="bluefire-origin" type="application/json">'


def page_recording(page: str, element: str = PAGE_ELEMENT) -> Any:
    """Read a replay page's recording back the way a browser does: up to the first end tag."""

    assert page.count(element) == 1
    start = page.index(element) + len(element)
    return json.loads(page[start : page.index("</script>", start)])


def test_the_command_line_writes_the_replay_page_of_the_shipped_recording(
    service: BlueFireService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    shipped = json.loads(SHIPPED.read_bytes())
    out = tmp_path / "replay.html"
    template = (ROOT / "bluefire" / "ui" / "replay.html").read_text(encoding="utf-8")

    written = cli.main(["recordings", "page", shipped["id"], "--out", str(out)])
    written_output = json.loads(capsys.readouterr().out)
    page = out.read_text(encoding="utf-8")
    again = cli.main(["recordings", "page", shipped["id"], "--out", str(out)])
    again_output = json.loads(capsys.readouterr().out)
    missing = cli.main(["recordings", "page", "rec-none", "--out", str(tmp_path / "none.html")])
    missing_output = json.loads(capsys.readouterr().out)

    assert written == 0
    assert written_output["recording_id"] == shipped["id"]
    assert written_output["bytes"] == len(page.encode("utf-8"))
    assert page_recording(template) is None
    assert page_recording(template, ORIGIN_ELEMENT) is None
    assert page_recording(page) == shipped
    # The page says where its recording comes from: the service's origin, with the CI run.
    assert (
        page_recording(page, ORIGIN_ELEMENT)
        == service.recording(shipped["id"])["summary"]["origin"]
    )
    assert page_recording(page, ORIGIN_ELEMENT)["run_url"] == SHIPPED_RUN
    # Only the elements' content changed: the page is the packaged one.
    start = page.index(PAGE_ELEMENT)
    assert page[:start] == template[: template.index(PAGE_ELEMENT)]
    assert page.endswith(template[template.index(ORIGIN_ELEMENT) + len(ORIGIN_ELEMENT) + 4 :])
    # An existing file is never replaced.
    assert again == 2
    assert "already exists" in again_output["error"]["message"]
    assert out.read_text(encoding="utf-8") == page
    assert missing == 2 and missing_output["error"]["code"] == "recording_not_found"
    assert not (tmp_path / "none.html").exists()


def test_the_page_into_a_folder_that_does_not_exist_says_so(
    service: BlueFireService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    shipped = json.loads(SHIPPED.read_bytes())
    out = tmp_path / "no-such-folder" / "replay.html"

    status = cli.main(["recordings", "page", shipped["id"], "--out", str(out)])
    message = json.loads(capsys.readouterr().out)["error"]["message"]

    assert status == 2
    assert "the folder --out names does not exist" in message
    assert not out.parent.exists()


def test_the_page_of_an_imported_recording_says_what_was_not_confirmed_and_a_running_one_has_none(
    service: BlueFireService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    service.import_recording({"recording": small_recording()})
    running = small_recording("rec-live")
    del running["source"]["finished"]
    service.import_recording({"recording": running})
    out = tmp_path / "imported.html"
    running_out = tmp_path / "running.html"

    written = cli.main(["recordings", "page", "rec-small", "--out", str(out)])
    capsys.readouterr()
    refused = cli.main(["recordings", "page", "rec-live", "--out", str(running_out)])
    refused_output = json.loads(capsys.readouterr().out)

    assert written == 0
    assert page_recording(out.read_text(encoding="utf-8"), ORIGIN_ELEMENT) == {
        "kind": "imported",
        "note": recordings.IMPORTED_NOTE,
    }
    assert refused == 2
    assert refused_output["error"]["code"] == "recording_running"
    assert "still running" in refused_output["error"]["message"]
    assert not running_out.exists()


def test_a_recording_whose_texts_hold_markup_comes_back_whole_from_its_page() -> None:
    recording = small_recording()
    recording["title"] = "</script><script>alert(1)</script>"
    recording["steps"][0]["title"] = "<!-- </SCRIPT > <script"
    recording["steps"][0]["plain"] = "Ends </script\n><!--<script>"
    recording["events"][0]["text"] = "<img src=http://example.invalid/x.png>"
    recording["notes"] = ["</ScRiPt>", "<!--", "-->", "<script>"]
    origin = {"kind": "imported", "note": "</script><!--<script>"}
    template = recordings.replay_template()

    page = recordings.replay_page(recording, origin)

    assert page_recording(page) == recording
    assert page_recording(page, ORIGIN_ELEMENT) == origin
    # The recording and its origin add no markup: no "<" of their own, so each element
    # is ended once.
    for element in (PAGE_ELEMENT, ORIGIN_ELEMENT):
        start = page.index(element) + len(element)
        assert "<" not in page[start : page.index("</script>", start)]
    assert page.lower().count("<script") == template.lower().count("<script")
    for broken in (
        template.replace(PAGE_ELEMENT, "<script>"),
        template.replace("</body>", f"{PAGE_ELEMENT}null</script></body>"),
        template.replace("</body>", '<script id="bluefire-recording">null</script></body>'),
        template.replace(ORIGIN_ELEMENT, "<script>"),
        template.replace("</body>", '<script id="bluefire-origin">null</script></body>'),
    ):
        with pytest.raises(ValueError, match="exactly one"):
            recordings.replay_page(recording, origin, broken)


def test_the_command_line_imports_and_lists_a_recording_file(
    service: BlueFireService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    path = tmp_path / "recording.json"
    path.write_text(json.dumps(small_recording()), encoding="utf-8")
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({**small_recording(), "kind": "story"}), encoding="utf-8")
    not_a_number = tmp_path / "nan.json"
    with_nan = small_recording("rec-nan")
    with_nan["score"]["first_alert_seconds"] = float("nan")
    not_a_number.write_text(json.dumps(with_nan), encoding="utf-8")

    imported_status = cli.main(["recordings", "import", str(path)])
    imported_output = json.loads(capsys.readouterr().out)
    refused = cli.main(["recordings", "import", str(broken)])
    refused_output = json.loads(capsys.readouterr().out)
    nan_refused = cli.main(["recordings", "import", str(not_a_number)])
    nan_output = json.loads(capsys.readouterr().out)
    listed = cli.main(["recordings", "list"])
    listed_output = json.loads(capsys.readouterr().out)

    assert imported_status == 0 and imported_output["created"] is True
    assert refused == 2
    assert refused_output["error"]["message"] == (
        "The recording is not valid: recording.kind must be one of: test list, attack path."
    )
    assert nan_refused == 2
    assert nan_output["error"]["message"] == (
        "The recording is not valid: The file is not UTF-8 JSON: NaN is not a JSON number"
    )
    assert listed == 0
    # The shipped recordings, then the one imported.
    *shipped, last = listed_output["recordings"]
    assert shipped and {item["origin"]["kind"] for item in shipped} == {"shipped"}
    assert (last["origin"]["kind"], last["id"]) == ("imported", "rec-small")


# Each kind of character the format refuses outside free text, then NUL and half of a pair.
ODD = (
    "\t\n\r\x1b\x7f\x85\x9b\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    "\u2028\u2029\x00\ud800"
)


def test_a_recording_the_lab_writes_from_telemetry_with_control_characters_is_imported(
    service: BlueFireService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The lab's writer from this checkout, as the browser tests run the lab's command line with the
    # app's own Python (frontend/tests/service/replay-page.spec.ts).
    monkeypatch.syspath_prepend(str(ROOT / "lab"))
    from bluefire_lab import recording as lab_recording

    renamed = "/tmp/lab/\u202ehs.gpj"  # a file name as ATT&CK T1036.002 makes one
    rule = {"id": "rule-1", "title": "Deletion\t" + ODD, "level": "high", "origin": "pinned"}
    event = {
        "record": 7,
        "time": "2026-11-16 04:04:03.100",
        "kind": "file created",
        "user": "lab",
        "image": "/usr/bin/touch",
        "detail": renamed,
        "why": "session",
        "fields": {"ProcessId": "41", "ParentCommandLine": "sh -c 'touch a\tb'\n" + ODD},
    }
    launcher = {**event, "record": 6, "time": "2026-11-16 04:04:03.000", "kind": "process start"}
    test = {
        "order": 4,
        "role": "test",
        "technique": "T1036.002",
        "technique_name": "Right-to-Left Override\u2028",
        "guid": "guid-4",
        "name": "Test\u202e 4",
        "executor": "sh",
        "elevated": False,
        "execution": {"answer": "took effect", "basis": "the effect check exited with 0"},
        "visibility": {
            "answer": "alert",
            "basis": "a rule matched",
            "window": ["2026-11-16 04:04:01.000", "2026-11-16 04:04:06.000"],
            "events": 1,
            "rules": [{**rule, "records": [7], "alert": True}],
            "launcher": {**launcher, "detail": "sh -c 'touch a\tb'\n" + ODD, "why": "launcher"},
            "launcher_only_rules": [],
        },
        "events": [{**event, "detail": "touch a\tb\n" + ODD}, {**event, "record": 8}],
    }
    test["visibility"]["events"] = 2
    shared = {"title": "Same Title" + ODD, "level": "high"}
    results = {
        "run": {
            "id": "r1",
            "started": "2026-11-16T04:00:00Z",
            "finished": "2026-11-16T04:30:00Z",
            "target": {"os": "Ubuntu\u2069 24.04", "kernel": "7.0\t"},
            "tools": {
                "atomic-red-team": "a" * 40,
                "invoke-atomicredteam": "b" * 40,
                "lab": "example/lab@" + "c" * 40,
            },
        },
        "sensor": {"name": "Sysmon\u200f for Linux", "version": "1.6.0\x1b[0m"},
        "rules": {
            "source": "SigmaHQ/sigma@" + "d" * 40,
            "evaluated": {"file_event": 1},
            "alert_levels": ["high"],
        },
        "ordinary_activity": {
            "baseline_events": 4,
            "system_events": 9,
            "pinned_rules": [
                {**shared, "id": "rule-a", "events": 1},
                {**shared, "id": "rule-b", "events": 2},
            ],
        },
        "engine": {"name": "Zircolite", "version": "4.7.1"},
        "tests": [test],
    }
    run = {
        "tests": [
            {
                "order": 4,
                "role": "test",
                "steps": [{"label": "attack", "output": "a\tb\n" + ODD, "error": ""}],
            }
        ]
    }
    (tmp_path / "run.json").write_text(json.dumps(run), encoding="utf-8")
    (tmp_path / "results.json").write_text(json.dumps(results), encoding="utf-8")
    assert lab_recording.main(tmp_path) == 0

    written = recordings.parse_recording_bytes((tmp_path / "recording.json").read_bytes())
    stored = service.import_recording({"recording": written})

    assert stored["created"] is True
    kept = service.recording("r1")["recording"]
    # What the sensor recorded can be read back from the shown form: \u{<hex>} for each character.
    assert kept["events"][0]["text"] == "touch a\\u{9}b\\u{A}" + "".join(
        f"\\u{{{ord(odd):X}}}" for odd in ODD
    )
    assert kept["events"][1]["text"] == "/tmp/lab/\\u{202E}hs.gpj"
    assert kept["steps"][0]["title"] == "Test\\u{202E} 4"
    assert kept["steps"][0]["command"] == "sh -c 'touch a\tb'\n" + ODD[:-2] + "\\u{0}\\u{D800}"
    assert [match["id"] for match in kept["ordinary"]["matches"]] == ["rule-a", "rule-b"]
    assert len({match["rule"] for match in kept["ordinary"]["matches"]}) == 2


def test_a_recording_the_lab_writes_from_a_range_run_is_imported(
    service: BlueFireService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The lab's writer from this checkout, on the small run folder of range one that the lab's own
    # tests build by hand (lab/tests/test_range_score.py): two steps, a few archive lines and alerts.
    monkeypatch.syspath_prepend(str(ROOT / "lab"))
    monkeypatch.syspath_prepend(str(ROOT / "lab" / "tests"))
    import test_range_score as small_range
    from bluefire_lab.range import engine as range_engine

    folder = small_range.small_run(tmp_path)
    assert range_engine.rescore(folder) == 0

    written = recordings.parse_recording_bytes((folder / "recording.json").read_bytes())
    source = copy.deepcopy(written["source"])
    stored = service.import_recording({"recording": written})

    assert stored["created"] is True

    # Judge the same immutable telemetry by another spec. Its first defense deliberately runs no
    # live rule, so source.tools must still name the Wazuh components that were present in the run.
    # Without an engine the public rules are not judged, but this is already another evaluation.
    small_range.with_rules(folder)
    lock = json.loads((folder / "manifest.json").read_text())["rule_sets"]["sigma"]["lock"]
    commit = "c" * 40
    alternate = tmp_path / "alternate.yaml"
    alternate.write_text(
        small_range.spec_text(
            f"""\
rule_sets:
  sigma:
    kind: sigma
    repo: SigmaHQ/sigma
    commit: {commit}
    folders: [rules/linux/process_creation]
    licence: LICENSE
    lock: alternate.rules.lock
defenses:
  - {{id: agents-only, name: The agents with no live rules, sensors: [wazuh-agent], rules: []}}
  - {{id: alternate-sigma, name: Another Sigma evaluation, sensors: [wazuh-agent], rules: [sigma]}}
"""
        ),
        encoding="utf-8",
    )
    (tmp_path / "alternate.rules.lock").write_text(
        f"# sigma: SigmaHQ/sigma {commit}\n"
        + "".join(f"{digest}  {path}\n" for path, digest in sorted(lock.items())),
        encoding="utf-8",
    )

    assert range_engine.rescore(folder, defenses=alternate) == 0
    without_engine = recordings.parse_recording_bytes((folder / "recording.json").read_bytes())
    assert without_engine["source"] == source
    stored_without = service.import_recording({"recording": without_engine})
    assert stored_without["created"] is True and stored_without["another_evaluation"] is True

    # Adding the post-run evaluator changes detector metadata and notes, never source-run identity.
    rules = [
        {
            **small_range.HIGH,
            "id": f"made-up-{number:02d}",
            "title": f"Made Up - Matched Rule {number:02d} With A Descriptive Title",
            "author": f"The platform test author {number:02d} with a full attribution",
        }
        for number in range(25)
    ]
    program = small_range.matching(
        monkeypatch, [("a program the test started", rule) for rule in rules]
    )
    assert range_engine.rescore(folder, program, alternate) == 0
    with_engine = recordings.parse_recording_bytes((folder / "recording.json").read_bytes())
    assert with_engine["source"] == source
    sigma = next(
        detector for detector in with_engine["network"]["detectors"] if detector["id"] == "sigma"
    )
    assert f"SigmaHQ/sigma at {commit[:12]}" in sigma["name"]
    assert "Zircolite 4.7.1" in sigma["name"] and len(sigma["digest"]) == 64
    stored_with = service.import_recording({"recording": with_engine})
    assert stored_with["created"] is True and stored_with["another_evaluation"] is True

    kept = service.recording(written["id"])["recording"]
    assert kept["kind"] == "attack path"
    assert [step["outcome"] for step in kept["steps"]] == ["alerted", "seen"]
    assert {event["tied_by"] for event in kept["events"]} == {"address", "account", "session", "content"}
    assert all("raised" in alert for alert in kept["alerts"])
    assert kept["score"]["first_alert_seconds"] < kept["score"]["goal_seconds"]
