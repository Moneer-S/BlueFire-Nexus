"""The scoreboard of a workflow run's cases, made from run folders and from the scoreboards of single runs.

The runs here are the small hand-built case of test_range_score.py, scored by the lab's own scorer and
written by its recording writer: fail2ban on web stops the SSH door at its first step, the path turns to
the shop's door, and both of its steps there take effect.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_range_score import rewrite, scored, turned_run

from bluefire_lab.__main__ import main
from bluefire_lab.range import recording, scoreboard, wazuh

FIRST = "20261101T000000Z-abcdef"
SECOND = "20261101T010000Z-123456"
THIRD = "20261101T020000Z-fedcba"
GUARD = {
    "id": "fail2ban-sshd",
    "name": "fail2ban on web's SSH server",
    "kind": "ban",
    "host": "web",
    "plain": "Bans an address for 10 minutes after 5 failed logins within 10 minutes. Stock settings.",
    "stock": True,
}
COST = {
    "plain": "5 of 23 ordinary SSH logins were refused.",
    "ordinary": [{"what": "SSH logins from the staff machine", "tried": 23, "refused": 5}],
}
STOPPED = {
    "step": "s01",
    "stage": "ssh",
    "guard": "fail2ban-sshd",
    "at": "web",
    "plain": "fail2ban had banned the attacker's address, and web refused the connection.",
}
TWELVE = {"scale": "wazuh-level", "level": "12"}
# What a run's manifest holds when its manager ran the lab's file that raises two stock rules, as the
# case shop-raised-rules runs it.
RAISED = {
    **wazuh.raised_rules(
        (Path(__file__).parents[1] / "rules" / "wazuh-raised" / "raised_rules.xml").read_bytes()
    ),
    "in_place": True,
}
# Two parts of a scoreboard that case jobs of a hosted run wrote and uploaded, and that run.
HOSTED = Path(__file__).parent / "fixtures" / "range" / "scoreboard"
HOSTED_RUN = "https://github.com/Moneer-S/BlueFire-Nexus/actions/runs/46785045876"


def run_of(folder: Path, run_id: str = FIRST, change=None) -> Path:
    """The small case, run under `run_id` and scored. `change` rewrites its manifest before it is scored."""

    turned_run(folder)
    rewrite(folder, lambda manifest: manifest.update(run_id=run_id))
    if change is not None:
        rewrite(folder, change)
    scored(folder)
    return folder


def refusal(capsys, *arguments: object) -> str:
    """What `range scoreboard` prints when it refuses its arguments."""

    capsys.readouterr()
    assert main(["range", "scoreboard", *map(str, arguments)]) == 2
    return capsys.readouterr().out


def test_a_run_folder_is_one_run_of_its_case_and_says_what_its_recording_says(tmp_path: Path) -> None:
    folder = run_of(
        tmp_path / "run", change=lambda manifest: manifest.update(guards=[{**GUARD, "cost": COST}])
    )

    made = scoreboard.build([folder])
    data = (folder / recording.FILE).read_bytes()

    assert made["schema"] == "bluefire.scoreboard/1"
    assert made["title"] == "Range one: one case"
    assert made["range"] == "range-one"
    assert made["source"]["repeats"] == 1
    assert [stage["id"] for stage in made["stages"]] == ["ssh", "shop"]
    assert made["defenses"] == [{"id": "wazuh-stock", "name": "Wazuh with its stock rules", "judged": "live"}]
    # What the runs share stands once, at the top: the goal in its own words and every planned step.
    assert made["goal"] == {"plain": "the system's name is written down"}
    assert made["plan"] == [
        {"id": "s01", "stage": "ssh", "title": "SSH Credential Stuffing From Linux"},
        {"id": "s03", "stage": "ssh", "title": "List OS Information"},
        {"id": "t01", "stage": "shop", "title": "SSH Credential Stuffing From Linux"},
        {"id": "t02", "stage": "shop", "title": "List OS Information"},
    ]
    [case] = made["cases"]
    assert case["id"] == "ssh-fail2ban"
    assert "change" not in case
    assert case["title"] == "The SSH door first, with fail2ban on web's SSH server"
    assert case["first_stage"] == "ssh"
    # The case's guards are without what they cost: that is a run's, and is in the run.
    assert case["guards"] == [GUARD]
    [run] = case["runs"]
    # A run folder given alone, with no place among the runs of its case, is run 1 of its case.
    assert run["repeat"] == 1
    assert run["run_id"] == FIRST
    assert run["recording_sha256"] == hashlib.sha256(data).hexdigest()
    assert (run["goal_reached"], run["goal_seconds"]) == (True, 17.7)
    assert run["stops"] == [STOPPED]
    assert run["steps"] == [
        {"id": "s01", "stage": "ssh", "happened": "blocked", "verdicts": {"wazuh-stock": "stopped"}},
        {"id": "t01", "stage": "shop", "happened": "took effect", "verdicts": {"wazuh-stock": "unseen"}},
        {"id": "t02", "stage": "shop", "happened": "took effect", "verdicts": {"wazuh-stock": "seen"}},
    ]
    # The SSH door had a second step planned, which the run never reached.
    assert run["not_reached"] == ["s03"]
    assert run["guard_costs"] == [{"guard": "fail2ban-sshd", **COST}]
    [view] = run["defenses"]
    assert view == {
        "id": "wazuh-stock",
        "alerted": 0,
        "seen": 1,
        "unseen": 1,
        "false_alerts": 0,
        "first_alert_seconds": None,
        "first_alert_step": None,
        "alert_cost": json.loads(data)["defenses"][0]["alert_cost"],
    }
    # One run has nothing to agree with.
    assert case["agreement"] == {"runs": 1, "differences": []}
    assert made["left_out"] == []


def test_the_parts_the_cases_jobs_write_join_into_the_scoreboard_of_their_run_folders(
    tmp_path: Path, capsys
) -> None:
    # The job named run 1 of the case started a minute after the job named run 2.
    folders = [run_of(tmp_path / "later", SECOND), run_of(tmp_path / "earlier")]
    for name, folder, repeat in zip(
        ("range-one-ssh-fail2ban-score", "range-one-ssh-fail2ban-score-2"), folders, ("1", "2"), strict=True
    ):
        assert (
            main(
                [
                    "range",
                    "scoreboard",
                    str(folder),
                    "--out",
                    str(tmp_path / "parts" / name / "scoreboard.json"),
                    "--repeat",
                    repeat,
                ]
            )
            == 0
        )
    capsys.readouterr()
    out, summary = tmp_path / "made" / "scoreboard.json", tmp_path / "summary.md"
    summary.write_text("What the job had written before.\n", encoding="utf-8")

    code = main(
        ["range", "scoreboard", str(tmp_path / "parts"), "--out", str(out), "--repeats", "2"]
        + ["--cases", "ssh-fail2ban", "--repository", "example/bluefire", "--commit", "c" * 40]
        + ["--summary", str(summary)]
    )

    assert code == 0
    made = json.loads(out.read_text(encoding="utf-8"))
    assert made["source"]["repository"] == "example/bluefire"
    assert made["source"]["commit"] == "c" * 40
    assert made["source"]["repeats"] == 2
    [case] = made["cases"]
    # A case's runs are in the order of the places their jobs were given, not the order they started,
    # and each says its place: run 1 here is the job named run 1, as the compare job takes it.
    assert [(run["repeat"], run["run_id"]) for run in case["runs"]] == [(1, SECOND), (2, FIRST)]
    # Two run folders of one case given together have no places of their own: both would be run 1.
    with pytest.raises(scoreboard.ScoreboardError, match=f"{FIRST} and {SECOND} .* are both run 1"):
        scoreboard.build(folders, repeats=2)
    assert case["agreement"] == {
        "runs": 2,
        "same_stops": True,
        "same_goal": True,
        "same_verdicts": True,
        "differences": [],
    }
    row = (
        "| `ssh-fail2ban`: The SSH door first, with fail2ban on web's SSH server | 2 | yes, yes | "
        "step 1 at the SSH door (by fail2ban on web's SSH server, at web); "
        "step 1 at the SSH door (by fail2ban on web's SSH server, at web) | nowhere |"
    )
    said = summary.read_text(encoding="utf-8")
    assert said.startswith("What the job had written before.\n### Range one: one case, 2 runs of each\n")
    assert row in said.splitlines()
    assert row in capsys.readouterr().out.splitlines()


def test_where_the_runs_of_a_case_differed_is_said_in_plain_sentences(tmp_path: Path) -> None:
    first = scoreboard.from_run(run_of(tmp_path / "run"))
    # The second run was not stopped: the first step took effect, and the SSH door's next step ran.
    second = copy.deepcopy(first)
    run = second["cases"][0]["runs"][0]
    run.update(
        repeat=2,
        run_id=SECOND,
        stops=[],
        steps=[
            {"id": "s01", "stage": "ssh", "happened": "took effect", "verdicts": {"wazuh-stock": "alerted"}},
            {"id": "s03", "stage": "ssh", "happened": "took effect", "verdicts": {"wazuh-stock": "seen"}},
        ],
        not_reached=[],
    )
    run["defenses"][0]["alert_cost"]["steps"] = {"s01": TWELVE, "s03": None}
    # The third went as the first, but a rule fired on its last step, two fired on ordinary work, and the
    # goal's check failed.
    third = copy.deepcopy(first)
    run = third["cases"][0]["runs"][0]
    run.update(repeat=3, run_id=THIRD, goal_reached=False, goal_seconds=None)
    run["steps"][2]["verdicts"]["wazuh-stock"] = "alerted"
    run["defenses"][0].update(false_alerts=2)
    run["defenses"][0]["alert_cost"]["steps"]["t02"] = TWELVE

    made = scoreboard.join([third, first, second], repeats=3)
    scoreboard.check(made)

    # The sentences call a defense and a guard by their names and a step by its number within its
    # stage, as the plan gives it: the ids stay in the keys.
    assert made["cases"][0]["agreement"] == {
        "runs": 3,
        "same_stops": False,
        "same_goal": False,
        "same_verdicts": False,
        "differences": [
            "Where the attacker was stopped differed: step 1 at the SSH door (by fail2ban on web's SSH "
            "server, at web) in runs 1 and 3; nowhere in run 2.",
            "Whether the attacker reached its goal differed: it did in runs 1 and 2; it did not in run 3.",
            "What happened at step 1 at the SSH door differed: blocked in runs 1 and 3; took effect in run 2.",
            "Step 1 at the shop's door ran in runs 1 and 3 and not in run 2.",
            "Step 2 at the shop's door ran in runs 1 and 3 and not in run 2.",
            "What Wazuh with its stock rules made of step 2 at the shop's door differed: seen in run 1; "
            "alerted in run 3.",
            "Step 2 at the SSH door ran in run 2 and not in runs 1 and 3.",
            "The most severe level at which Wazuh with its stock rules matched step 1 at the SSH door "
            "differed: none in runs 1 and 3; level 12 in run 2.",
            "The most severe level at which Wazuh with its stock rules matched step 2 at the shop's door "
            "differed: none in run 1; level 12 in run 3.",
            "How many false alerts Wazuh with its stock rules raised differed: 0 in runs 1 and 2; 2 in run 3.",
        ],
    }
    ids = ("s01", "s03", "t01", "t02", "wazuh-stock", "fail2ban-sshd", "wazuh-level")
    assert not [said for said in made["cases"][0]["agreement"]["differences"] if any(i in said for i in ids)]


def test_a_level_or_a_count_of_false_alerts_that_differs_is_said_and_is_no_verdict(tmp_path: Path) -> None:
    first = scoreboard.from_run(run_of(tmp_path / "run"))
    second = copy.deepcopy(first)
    run = second["cases"][0]["runs"][0]
    run.update(repeat=2, run_id=SECOND, goal_seconds=19.2)
    run["defenses"][0].update(false_alerts=1)
    run["defenses"][0]["alert_cost"]["steps"]["t02"] = {"scale": "wazuh-level", "level": "5"}

    said = scoreboard.join([first, second])["cases"][0]["agreement"]

    # The time to the goal differs between any two runs, and is not compared.
    assert said == {
        "runs": 2,
        "same_stops": True,
        "same_goal": True,
        "same_verdicts": True,
        "differences": [
            "The most severe level at which Wazuh with its stock rules matched step 2 at the shop's door "
            "differed: none in run 1; level 5 in run 2.",
            "How many false alerts Wazuh with its stock rules raised differed: 0 in run 1; 1 in run 2.",
        ],
    }


def test_a_run_keeps_its_place_when_a_run_before_it_is_missing(tmp_path: Path) -> None:
    # Of three runs that were to be made, the job of run 2 failed and wrote no part.
    first = scoreboard.from_run(run_of(tmp_path / "first"))
    third = scoreboard.from_run(run_of(tmp_path / "third", THIRD), repeat=3)
    third["cases"][0]["runs"][0]["defenses"][0].update(false_alerts=1)

    made = scoreboard.join([third, first], repeats=3)
    scoreboard.check(made)

    [case] = made["cases"]
    assert [(run["repeat"], run["run_id"]) for run in case["runs"]] == [(1, FIRST), (3, THIRD)]
    assert case["agreement"]["differences"] == [
        "2 runs of the 3 that were to be made are in the scoreboard.",
        "How many false alerts Wazuh with its stock rules raised differed: 0 in run 1; 1 in run 3.",
    ]
    # The same part given twice is one run, listed once.
    again = scoreboard.join([first, copy.deepcopy(first), third], repeats=3)
    assert [run["repeat"] for run in again["cases"][0]["runs"]] == [1, 3]


def test_a_level_is_said_as_its_scale_says_it_and_an_id_stands_in_only_where_no_name_is_known() -> None:
    def run(run_id: str, sigma: str | None, priority: str, guard: str | None) -> dict:
        scales = {
            "sigma-public": {"id": "sigma-level", "title": "Sigma rule level"},
            "packets-et-open": {"id": "suricata-priority", "title": "Suricata rule priority"},
        }
        levels = {"sigma-public": sigma, "packets-et-open": priority}
        return {
            "run_id": run_id,
            "goal_reached": False,
            "stops": [{"step": "t01", "guard": guard}] if guard else [],
            "steps": [{"id": "t01", "happened": "blocked" if guard else "took effect", "verdicts": {}}],
            "defenses": [
                {
                    "id": name,
                    "false_alerts": 0,
                    "alert_cost": {
                        "scales": [scale],
                        "steps": {
                            "t01": {"scale": scale["id"], "level": levels[name]} if levels[name] else None
                        },
                    },
                }
                for name, scale in scales.items()
            ],
        }

    runs = [run(FIRST, "medium", "1", "web-firewall"), run(SECOND, None, "2", None)]
    names = scoreboard.Names(
        plan=[{"id": "t00", "stage": "shop"}, {"id": "t01", "stage": "shop"}],
        stages=[{"id": "shop", "title": "The shop's door"}],
        defenses=[{"id": "sigma-public", "name": "Public Sigma rules on host logs"}],
        guards=[{"id": "web-firewall", "name": "ModSecurity's web firewall on web"}],
    )

    said = scoreboard.agreement(runs, names=names)["differences"]

    assert said == [
        # A stop with no host: this run does not say where the step was refused.
        "Where the attacker was stopped differed: step 2 at the shop's door (by ModSecurity's web firewall "
        "on web) in run 1; nowhere in run 2.",
        "What happened at step 2 at the shop's door differed: blocked in run 1; took effect in run 2.",
        # Sigma's level is a word, and Suricata calls its numbers priorities.
        "The most severe level at which Public Sigma rules on host logs matched step 2 at the shop's door "
        "differed: medium in run 1; none in run 2.",
        # The scoreboard has no name for this defense, so its id stands in.
        "The most severe level at which packets-et-open matched step 2 at the shop's door differed: "
        "priority 1 in run 1; priority 2 in run 2.",
    ]
    # Without a plan a step has no number, and without the guards no name: then their ids stand in.
    assert scoreboard.agreement(runs)["differences"][0] == (
        "Where the attacker was stopped differed: step t01 (by web-firewall) in run 1; nowhere in run 2."
    )


def test_a_run_that_did_not_end_sealed_is_left_out_and_a_case_with_no_run_is_still_listed(
    tmp_path: Path,
) -> None:
    kept = run_of(tmp_path / "kept")
    lost = run_of(tmp_path / "lost", SECOND)
    reason = "the event watch failed during the teardown: see seal.json"
    rewrite(lost, lambda manifest: manifest.update(result="invalid", exit_code=4, reason=reason))

    made = scoreboard.build([kept, lost], cases=["ssh-open", "ssh-fail2ban"], repeats=2)

    assert made["title"] == "Range one: two cases"
    assert [(case["id"], [run["run_id"] for run in case["runs"]]) for case in made["cases"]] == [
        ("ssh-open", []),
        ("ssh-fail2ban", [FIRST]),
    ]
    assert made["left_out"] == [
        {
            "case": "ssh-fail2ban",
            "repeat": 1,
            "run_id": SECOND,
            "plain": f"The run ended invalid (exit code 4): {reason}. It is not a result, and nothing of it "
            "is counted.",
        }
    ]
    assert made["cases"][0]["agreement"] == {
        "runs": 0,
        "differences": ["No run of this case is in the scoreboard."],
    }
    assert made["cases"][1]["agreement"] == {
        "runs": 1,
        "differences": ["1 run of the 2 that were to be made is in the scoreboard."],
    }
    # A case whose only run is left out is still a case of the scoreboard, also when no list names it.
    [alone] = scoreboard.build([lost])["cases"]
    assert (alone["id"], alone["runs"]) == ("ssh-fail2ban", [])
    assert alone["agreement"]["differences"] == [
        "No run of this case is in the scoreboard: 1 run did not end sealed."
    ]


def test_a_sealed_run_that_wrote_no_recording_has_what_its_manifest_says_and_no_verdict(
    tmp_path: Path,
) -> None:
    folder = run_of(tmp_path / "run")
    told = scoreboard.build([folder])["cases"][0]
    (folder / recording.FILE).unlink()
    error = "ValueError: the manager's log does not say how many rules it loaded"
    rewrite(folder, lambda manifest: manifest.update(recording={"file": None, "error": error}))

    case = scoreboard.build([folder])["cases"][0]

    [run], [with_recording] = case["runs"], told["runs"]
    assert run["recording_sha256"] is None
    assert run["plain"] == (
        f"The run wrote no recording ({error}), so this is what its manifest says, with no verdicts."
    )
    assert {key: case[key] for key in ("title", "plain", "first_stage", "guards")} == {
        key: told[key] for key in ("title", "plain", "first_stage", "guards")
    }
    assert {key: run[key] for key in ("goal_reached", "stops", "not_reached")} == {
        "goal_reached": True,
        "stops": [STOPPED],
        "not_reached": ["s03"],
    }
    assert run["steps"] == [{**step, "verdicts": {}} for step in with_recording["steps"]]
    assert run["goal_seconds"] is None
    assert run["defenses"] == []


def test_runs_that_do_not_make_one_scoreboard_are_refused_with_the_reason(tmp_path: Path, capsys) -> None:
    out = tmp_path / "scoreboard.json"
    one = run_of(tmp_path / "one")
    two = run_of(tmp_path / "two", SECOND)

    assert "a run is of a case that was not to be made: ssh-fail2ban" in refusal(
        capsys, one, "--out", out, "--cases", "ssh-open"
    )
    # A run's place among the runs of its case is given with its own folder, and counts from 1.
    assert "is given with that run's folder alone" in refusal(capsys, one, two, "--out", out, "--repeat", "2")
    assert "is counted from 1, not 0" in refusal(capsys, one, "--out", out, "--repeat", "0")
    rewrite(
        one, lambda manifest: manifest.update(run_url="https://github.com/example/bluefire/actions/runs/1")
    )
    rewrite(
        two, lambda manifest: manifest.update(run_url="https://github.com/example/bluefire/actions/runs/2")
    )
    assert "the runs are of more than one workflow run" in refusal(capsys, one, two, "--out", out)
    rewrite(two, lambda manifest: manifest.pop("case"))
    assert "the run was given no case" in refusal(capsys, two, "--out", out)
    assert "no run folder and no scoreboard was found" in refusal(
        capsys, tmp_path / "one" / "raw", "--out", out
    )
    assert not out.exists()


def test_a_scoreboard_that_does_not_follow_its_schema_is_refused_and_the_place_is_named(
    tmp_path: Path, capsys
) -> None:
    made = scoreboard.build([run_of(tmp_path / "run")])
    scoreboard.check(made)
    made["cases"][0]["runs"][0]["steps"][2]["verdicts"]["wazuh-stock"] = "missed"
    made["cases"][0]["agreement"]["same_stops"] = "yes"
    part = tmp_path / "part.json"
    part.write_text(json.dumps(made), encoding="utf-8")

    with pytest.raises(scoreboard.ScoreboardError) as refused:
        scoreboard.check(made)

    assert "cases/0/agreement/same_stops: 'yes' is not of type 'boolean'" in str(refused.value)
    assert "cases/0/runs/0/steps/2/verdicts/wazuh-stock: 'missed' is not one of" in str(refused.value)
    # A part that does not follow the schema is not joined.
    assert "does not follow its schema" in refusal(capsys, part, "--out", tmp_path / "scoreboard.json")
    assert not (tmp_path / "scoreboard.json").exists()


def test_two_parts_that_a_hosted_run_uploaded_join_into_one_scoreboard(tmp_path: Path, capsys) -> None:
    # The two files are the artifacts range-one-ssh-account-score and range-one-shop-waf-pl1-score of the
    # hosted run below, as its two case jobs wrote them, in the folders that a download gives them, with
    # one key added at the end of each run: "repeat": 1, the place that the jobs of that time did not yet
    # write. That run made each case once, so each job was run 1 of its case.
    out = tmp_path / "scoreboard.json"
    commit = "2a1054e151721a073fe036fc9473b440bdeaa307"  # pragma: allowlist secret

    code = main(
        ["range", "scoreboard", str(HOSTED), "--out", str(out), "--cases", "ssh-account,shop-waf-pl1"]
        + ["--repeats", "1", "--repository", "Moneer-S/BlueFire-Nexus", "--commit", commit]
    )

    assert code == 0, capsys.readouterr().out
    made = json.loads(out.read_text(encoding="utf-8"))
    scoreboard.check(made)
    assert made["title"] == "Range one: two cases"
    assert made["source"] == {
        "repository": "Moneer-S/BlueFire-Nexus",
        "run_url": HOSTED_RUN,
        "commit": commit,
        "started": "2026-12-02T01:28:17.173718Z",
        "finished": "2026-12-02T01:35:52.311454Z",
        "repeats": 1,
    }
    # The stages of both cases, and the five defenses that judged each run, each once. They follow the
    # order of the cases, not the order the parts' folders sort in, which has the shop's case first.
    assert [stage["id"] for stage in made["stages"]] == ["ssh", "shop"]
    assert [(defense["id"], defense["judged"]) for defense in made["defenses"]] == [
        ("wazuh-stock", "live"),
        ("sigma-public", "after"),
        ("packets-et-open", "after"),
        ("ai-tool-packs", "after"),
        ("ordered-credential", "after"),
    ]
    account, firewall = made["cases"]
    # A case in the joined scoreboard is the case of its part, word for word.
    for case, name in ((account, "range-one-ssh-account-score"), (firewall, "range-one-shop-waf-pl1-score")):
        part = json.loads((HOSTED / name / "scoreboard.json").read_text(encoding="utf-8"))
        assert case == part["cases"][0]
        assert case["agreement"] == {"runs": 1, "differences": []}

    # The account lock stopped the SSH door at its second step and, after the turn, the shop's door at
    # its third.
    [run] = account["runs"]
    assert account["title"] == "The SSH door first, with Wazuh's account lock on web"
    assert run["stops"] == [
        {"step": "s02", "stage": "ssh", "guard": "ssh-account"},
        {"step": "t03", "stage": "shop", "guard": "ssh-account"},
    ]
    assert [(step["id"], step["happened"]) for step in run["steps"]] == [
        ("s01", "took effect"),
        ("s02", "blocked"),
        ("t01", "took effect"),
        ("t02", "took effect"),
        ("t03", "blocked"),
    ]
    assert run["goal_reached"] is False and run["goal_seconds"] is None
    assert run["steps"][0]["verdicts"]["wazuh-stock"] == "alerted"
    assert [(view["id"], view["alerted"], view["first_alert_seconds"]) for view in run["defenses"]] == [
        ("wazuh-stock", 2, 62.017),
        ("sigma-public", 1, 71.927),
        ("packets-et-open", 0, None),
        ("ai-tool-packs", 1, 72.843),
        ("ordered-credential", 0, None),
    ]

    # The web firewall refused the published tool's first request, so nothing of the shop's door ran on.
    [run] = firewall["runs"]
    assert firewall["guards"][0]["name"] == "ModSecurity's web firewall on web at paranoia level 1"
    assert run["stops"] == [{"step": "t01", "stage": "shop", "guard": "web-firewall"}]
    assert set(run["steps"][0]["verdicts"].values()) == {"stopped"}
    assert run["not_reached"] == ["t02", "t03", "t04", "t05a", "t05b", "t06", "t07", "t08", "t09", "t10"]
    assert run["time_comparison"] == "unverified"
    # Every alert the manager wrote in that run is in one of the three groups of its level.
    levels = run["defenses"][0]["alert_cost"]["scales"][0]["levels"]
    assert [level["level"] for level in levels] == ["10", "7", "6", "5", "4", "3"]
    assert (levels[1]["on_steps"], levels[1]["on_ordinary"], levels[1]["on_neither"]) == (94, 12, 18)


def test_a_defenses_first_alert_names_its_step_also_when_a_guard_stopped_that_step() -> None:
    # Two steps as a recording tells them: a guard stopped the first, and a rule alerted on it all the same.
    stopped = {"guard": "web-firewall", "plain": "The web firewall answered the request with HTTP 403."}
    told = {
        "id": FIRST,
        # The run did not reach the end of its ordinary day, so its record of the guard says it measured nothing.
        "guards": [
            {
                "id": "web-firewall",
                "cost": {
                    "plain": "Not measured: the run did not reach the end of its ordinary day.",
                    "ordinary": [],
                },
            }
        ],
        "steps": [
            {"id": "t01", "stage": "shop", "happened": {"answer": "blocked"}, "stopped_by": stopped},
            {"id": "t02", "stage": "shop", "happened": {"answer": "took effect"}},
        ],
        "score": {"goal_reached": False},
        "defenses": [
            {
                "id": "sigma-public",
                "name": "Public Sigma rules on host logs",
                "judged": "after",
                "steps": {
                    # Half a second apart, and the earlier time is written without its fraction.
                    "t01": {"outcome": "stopped", "first_alert": "2026-12-02T01:23:57Z"},
                    "t02": {"outcome": "alerted", "first_alert": "2026-12-02T01:23:57.5Z"},
                },
                "score": {"alerted": 1, "seen": 0, "unseen": 0, "first_alert_seconds": 72.187},
            },
            {
                "id": "packets-et-open",
                "steps": {"t01": {"outcome": "stopped"}, "t02": {"outcome": "seen"}},
                "score": {"alerted": 0, "seen": 1, "unseen": 0},
            },
        ],
    }

    run = scoreboard.run_entry(told, "0" * 64)

    # The stop carries the run's own sentence, and no host: this recording does not say where.
    assert run["stops"] == [{"step": "t01", "stage": "shop", **stopped}]
    # The run measured no guard's cost, so none is written: a cost not measured is not a cost of zero.
    assert run["guard_costs"] == []
    first, second = run["defenses"]
    assert (first["first_alert_seconds"], first["first_alert_step"]) == (72.187, "t01")
    # A defense that alerted on nothing has no first alert, and says so with null.
    assert (second["first_alert_seconds"], second["first_alert_step"]) == (None, None)
    # The defenses of an ordinary case are named once, at the top of the scoreboard.
    assert "name" not in first and "judged" not in first

    # With the stopped step alone, the defense has a first alert beside no step counted as alerted.
    del told["steps"][1], told["defenses"][0]["steps"]["t02"]
    told["defenses"][0]["score"]["alerted"] = 0
    alone = scoreboard.run_entry(told, "0" * 64)["defenses"][0]
    assert (alone["alerted"], alone["first_alert_step"]) == (0, "t01")


def test_a_case_with_a_change_names_it_the_case_it_is_compared_with_and_its_own_defenses(
    tmp_path: Path, capsys
) -> None:
    def raised(manifest: dict) -> None:
        manifest["case"] = "ssh-raised-rules"
        manifest["defense"]["raised_rules"] = dict(RAISED)

    changed = run_of(tmp_path / "changed", SECOND, raised)
    plain = run_of(tmp_path / "plain")
    for name, folder, more in (
        ("ssh-raised-rules", changed, ["--against", "ssh-fail2ban"]),
        ("ssh-fail2ban", plain, []),
    ):
        out = tmp_path / "parts" / f"range-one-{name}-score" / "scoreboard.json"
        assert main(["range", "scoreboard", str(folder), "--out", str(out), *more]) == 0
    capsys.readouterr()

    made = scoreboard.build([tmp_path / "parts"], cases=["ssh-fail2ban", "ssh-raised-rules"])

    unchanged, case = made["cases"]
    assert case["change"] == {
        "plain": "Two stock Wazuh rules (31106 and 31171) raised to level 12.",
        "against": "ssh-fail2ban",
    }
    # Its runs name their own defenses, which are not those of the other cases: the manager's rules are
    # not stock in it.
    [view] = case["runs"][0]["defenses"]
    assert (view["id"], view["name"], view["judged"]) == (
        "wazuh-raised",
        "Wazuh with 2 of its rules raised to level 12",
        "live",
    )
    assert [defense["id"] for defense in made["defenses"]] == ["wazuh-stock", "wazuh-raised"]
    assert "change" not in unchanged
    assert "name" not in unchanged["runs"][0]["defenses"][0]
    # The two cases have one title, so the summary tells them apart by the change.
    assert (
        "| `ssh-raised-rules`: The SSH door first, with fail2ban on web's SSH server. Two stock Wazuh rules "
        "(31106 and 31171) raised to level 12. Compared with `ssh-fail2ban`. |"
    ) in scoreboard.markdown(made)

    # The case to compare with is given with the one run folder of a run that changed a defense.
    out = tmp_path / "refused.json"
    assert "this run's manifest records no change" in refusal(
        capsys, plain, "--out", out, "--against", "ssh-open"
    )
    assert "is given with that run's folder alone" in refusal(
        capsys, changed, plain, "--out", out, "--against", "ssh-fail2ban"
    )
    assert "is not a case's name" in refusal(capsys, changed, "--out", out, "--against", "SSH open")
    assert not out.exists()
    # Without it, the change is still said, with no case to compare with.
    assert scoreboard.build([changed])["cases"][0]["change"] == {
        "plain": "Two stock Wazuh rules (31106 and 31171) raised to level 12."
    }
    one = {**RAISED, "rules": ["5710"], "level": 10}
    rewrite(changed, lambda manifest: manifest["defense"].update(raised_rules=one))
    assert scoreboard.build([changed])["cases"][0]["change"] == {
        "plain": "One stock Wazuh rule (5710) raised to level 10."
    }


def test_the_plan_and_the_goal_at_the_top_are_those_of_all_the_runs(tmp_path: Path) -> None:
    both = scoreboard.from_run(run_of(tmp_path / "run"))
    # A second case that entered the shop's door alone, listed first.
    shop = copy.deepcopy(both)
    shop["cases"][0].update(id="shop-open", first_stage="shop")
    shop["cases"][0]["runs"][0]["run_id"] = SECOND
    shop["stages"] = [stage for stage in shop["stages"] if stage["id"] == "shop"]
    shop["plan"] = [step for step in shop["plan"] if step.get("stage") == "shop"]

    made = scoreboard.join([both, shop], cases=["shop-open", "ssh-fail2ban"])
    scoreboard.check(made)

    # A stage's steps stand together, the stages in the order the cases enter them, each step once.
    assert [stage["id"] for stage in made["stages"]] == ["shop", "ssh"]
    assert [(step["id"], step["stage"]) for step in made["plan"]] == [
        ("t01", "shop"),
        ("t02", "shop"),
        ("s01", "ssh"),
        ("s03", "ssh"),
    ]
    assert made["goal"] == {"plain": "the system's name is written down"}

    # Runs of two goals have no one sentence: the scoreboard then gives none.
    shop["goal"] = {"plain": "the shop's customers are read"}
    assert "goal" not in scoreboard.join([both, shop])
    # A part written before these keys has neither, and takes none from the others away.
    del shop["goal"], shop["plan"]
    older = scoreboard.join([both, shop], cases=["ssh-fail2ban", "shop-open"])
    assert older["goal"] == both["goal"] and older["plan"] == both["plan"]


def test_the_labs_other_commands_start_where_jsonschema_is_not_installed(tmp_path: Path) -> None:
    # The app's browser tests start `python -m bluefire_lab` from a checkout, with a Python that has
    # the app's packages and not this one. A module that cannot be found is None in sys.modules.
    without = "import sys\nsys.modules['jsonschema'] = None\nfrom bluefire_lab.__main__ import main\n"
    folder = run_of(tmp_path / "run")

    def started(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", without + f"sys.exit(main({list(arguments)!r}))"],
            cwd=Path(__file__).parents[1],
            capture_output=True,
            text=True,
            check=False,
        )

    other = started("replay", "--help")
    board = started("range", "scoreboard", str(folder), "--out", str(tmp_path / "scoreboard.json"))

    assert other.returncode == 0, other.stderr
    assert "usage: bluefire-lab replay" in other.stdout
    # The scoreboard itself is refused in a sentence, not with a traceback.
    assert board.returncode == 2, board.stderr
    assert "needs the package jsonschema" in board.stdout
    assert not (tmp_path / "scoreboard.json").exists()
