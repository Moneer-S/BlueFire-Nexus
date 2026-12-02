"""What the defense made of each step of a range's path: the ties, the outcomes, the race and the recording.

Every input here is built by hand in the test: a run folder of range one with
two steps, a few archive lines and alerts in the shape Wazuh writes them, at
made-up times and addresses. Nothing in it was recorded on a machine.
"""

import copy
import gzip
import hashlib
import importlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from bluefire_lab.range import engine, recording, rulesets, score, sigma, wazuh
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
RANGE_ONE_JOBS = (
    "browse",
    "admin",
    "cache",
    "build",
    "backup",
    "mistyped-admin",
    "monitor",
    "offsite-backup",
    "staff1-login",
    "staff2-login",
    "staff3-login",
)
# A made-up start of the first step, in seconds since the epoch.
T0 = 1_795_000_000.0
ADDRESSES = {
    "attacker": {"edge": "10.9.0.2"},
    "inet": {"edge": "10.9.0.3"},
    "client": {"edge": "10.9.0.4"},
    "web": {"edge": "10.9.0.5", "inside": "10.9.1.2", "mgmt": "10.9.2.2"},
    "db": {"inside": "10.9.1.3", "mgmt": "10.9.2.3"},
    "build": {"inside": "10.9.1.4", "mgmt": "10.9.2.4"},
    "manager": {"mgmt": "10.9.2.5"},
}


def iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, tz=timezone.utc).isoformat()


def manager_time(moment: float) -> str:
    return datetime.fromtimestamp(moment, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def line(host: str, moment: float, location: str, text: str, received: float = 0.4, **parts) -> dict:
    """An archive line as Wazuh writes one, from a log rsyslog stamped at `moment`."""

    found = {
        "timestamp": manager_time(moment + received),
        "agent": {"id": "001", "name": host, "ip": ADDRESSES[host]["mgmt"]},
        "manager": {"name": "manager"},
        "location": location,
        "full_log": f"{iso(moment)} {host} {text}",
        "predecoder": {"timestamp": iso(moment), "hostname": host, "program_name": text.split("[")[0]},
        "decoder": {"name": "sshd"},
        "id": str(int(moment * 1000)),
    }
    found.update(parts)
    return found


def snoopy(host: str, moment: float, tag: str, command: str, login: str = "webadmin") -> dict:
    return line(
        host,
        moment,
        "/var/log/snoopy.log",
        f"snoopy[7]: [login:{login} ssh:((undefined)) sid:7 uid:1001 euid:1001 cwd:/tmp tag:{tag}]: {command}",
        decoder={"name": "bluefire-snoopy"},
        data={"login": login, "tag": tag, "command": command, "cwd": "/tmp"},
    )


def file_event(host: str, moment: float, path: str, event: str, owner: str) -> dict:
    return {
        "timestamp": manager_time(moment),
        "agent": {"id": "001", "name": host, "ip": ADDRESSES[host]["mgmt"]},
        "manager": {"name": "manager"},
        "location": "syscheck",
        "full_log": f"File '{path}' {event}\nMode: realtime\n",
        "syscheck": {"path": path, "event": event, "uname_after": owner, "mtime_after": iso(moment)},
        "decoder": {"name": "syscheck_new_entry"},
        "id": str(int(moment * 1000)),
    }


def alert_on(event: dict, rule: str, level: int, description: str) -> dict:
    """An alert as Wazuh writes one: its event's line, at the manager's same time, with the rule."""

    return {**event, "rule": {"id": rule, "level": level, "description": description}}


# Each archive line of the small run, by what it is, with what the ties must make of it:
# (origin, step, tied_by).
LINES = {
    "a failed login from attacker's address": (
        lambda: line(
            "web",
            T0 + 2,
            "/var/log/auth.log",
            "sshd[11]: Invalid user admin from 10.9.0.2 port 4001",
            data={"srcip": "10.9.0.2", "srcuser": "admin"},
        ),
        ("step", "s01", "address"),
    ),
    "webadmin's login": (
        lambda: line(
            "web",
            T0 + 9,
            "/var/log/auth.log",
            "sshd[12]: Accepted password for webadmin from 10.9.0.2 port 4002 ssh2",
            data={"srcip": "10.9.0.2", "dstuser": "webadmin"},
        ),
        ("step", "s01", "account"),
    ),
    "a program the test started": (
        lambda: snoopy("web", T0 + 20.05, "step:s03", "uname -a"),
        ("step", "s03", "session"),
    ),
    "the test's output file, owned by root": (
        lambda: file_event("web", T0 + 20.4, "/tmp/T1082.txt", "added", "root"),
        ("step", "s03", "content"),
    ),
    "the engine's effect check": (
        lambda: snoopy("web", T0 + 26, "engine:check:s03", "grep -q Linux /tmp/T1082.txt", login="root"),
        ("engine", None, None),
    ),
    "the cleanup's program": (
        lambda: snoopy("web", T0 + 27.02, "cleanup:s03", "rm /tmp/T1082.txt"),
        ("cleanup", None, None),
    ),
    "the file the cleanup removed": (
        lambda: file_event("web", T0 + 27.3, "/tmp/T1082.txt", "deleted", "root"),
        ("cleanup", None, None),
    ),
    "a program of the cache job": (
        lambda: snoopy("web", T0 + 22, "job:cache", "php /var/www/app/cron.php", login="www-data"),
        ("ordinary", None, None),
    ),
    "cron's session on web during s03": (
        lambda: line(
            "web",
            T0 + 23,
            "/var/log/auth.log",
            "CRON[30]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)",
        ),
        ("unattributed", "s03", "window"),
    ),
    "a line on db long after the path": (
        lambda: line("db", T0 + 300, "/var/log/auth.log", "CRON[40]: something else happened"),
        ("unattributed", None, None),
    ),
}


def step_record(step_id: str, host: str, start: float, end: float, **more) -> dict:
    return {
        "id": step_id,
        "host": host,
        "to": [],
        "account": "webadmin",
        "workdir": "/tmp",
        "technique": "T1082",
        "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c",
        "name": "List OS Information",
        "plain": "Writes what the system is into a file.",
        "args": {},
        "expect": [],
        "argv": ["sh", "-c", "uname -a >> /tmp/T1082.txt"],
        # The engine's own time of the step, as the executor writes it.
        "handled": iso(start - 1).replace("+00:00", "Z"),
        "happened": "took effect",
        "why": "the effect check passed",
        "exit_code": 0,
        "started_ns": int(start * 1e9),
        "ended_ns": int(end * 1e9),
        "started": iso(start).replace("+00:00", "Z"),
        "ended": iso(end).replace("+00:00", "Z"),
        "time_source": "daemon",
        "check": {"result": "pass", "parts": []},
        **more,
    }


def small_spec_text(step_ids: tuple[str, ...] = ("s01", "s03")) -> str:
    """Range one's settings with a fixture-local named route for the two made-up steps."""

    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    ssh = next(route for route in document["path"]["routes"] if route["name"] == "ssh")
    by_id = {step["id"]: step for step in ssh["steps"]}
    selected = [by_id[step_id] for step_id in step_ids]
    document["path"] = {
        "default_route": "small",
        "routes": [{"name": "small", "steps": selected}],
    }
    document.pop("tools", None)
    return yaml.safe_dump(document, sort_keys=False)


def turned_spec_text() -> str:
    """Range one's SSH route turning into two fixture-local shop steps."""

    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    ssh = next(route for route in document["path"]["routes"] if route["name"] == "ssh")
    by_id = {step["id"]: step for step in ssh["steps"]}
    t01 = copy.deepcopy(by_id["s01"])
    t01["id"] = "t01"
    t01.pop("blocked_by", None)
    t02 = copy.deepcopy(by_id["s03"])
    t02.update(id="t02", account="release-manager")
    t02.pop("transport", None)
    t02.pop("blocked_by", None)
    document["path"] = {
        "start": {"host": "attacker", "note": "the attacker has only an address on the internet"},
        "default_route": "ssh",
        "edges": [{"from_step": "s01", "outcome": "blocked", "to_step": "t01"}],
        "routes": [
            {"name": "ssh", "steps": [by_id["s01"]]},
            {"name": "shop", "steps": [t01, t02]},
        ],
    }
    document.pop("tools", None)
    return yaml.safe_dump(document, sort_keys=False)


def small_run(folder: Path, lines: list[dict] | None = None, alerts: list[dict] | None = None) -> Path:
    """A run folder of range one with two steps, as `bluefire-lab range run` leaves one, built by hand."""

    archive = [make() for make, _ in LINES.values()] if lines is None else lines
    if alerts is None:
        named = dict(zip(LINES, archive, strict=True))
        alerts = [
            alert_on(
                named["webadmin's login"],
                "40112",
                12,
                "Multiple authentication failures followed by a success.",
            ),
            alert_on(
                named["a failed login from attacker's address"],
                "5710",
                5,
                "sshd: Attempt to login using a non-existent user",
            ),
            alert_on(named["the test's output file, owned by root"], "554", 5, "File added to the system."),
            alert_on(named["a program of the cache job"], "100", 3, "A stand-in rule on the cache job."),
        ]
    logs = folder / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs"
    for kind, name, found in (
        ("archives", "ossec-archive-01.json.gz", archive),
        ("alerts", "ossec-alerts-01.json.gz", alerts),
    ):
        where = logs / kind / "2026" / "Nov"
        where.mkdir(parents=True)
        with gzip.open(where / name, "wt", encoding="utf-8") as target:
            for item in found:
                target.write(json.dumps(item) + "\n")
    (logs / "ossec.log").write_text("2026/11/01 00:00:00 wazuh-analysisd: INFO: Total rules enabled: '100'\n")
    cleanup = folder / "raw" / "steps" / "s03"
    cleanup.mkdir(parents=True)
    (cleanup / "cleanup.txt").write_text(
        "command: docker exec --user webadmin --workdir /tmp ccc sh -c 'rm /tmp/T1082.txt'\nexit code: 0\n"
    )
    (cleanup / "stdout").write_text("Linux web 6.1\n")
    s01 = step_record(
        "s01",
        "attacker",
        T0,
        T0 + 10,
        to=["web"],
        account="root",
        technique="T1110.004",
        guid="4f08197a-2a8a-472d-9589-cd2895ef22ad",
        name="SSH Credential Stuffing From Linux",
        args={"target_host": "web"},
        expect=[40112, 5715],
    )
    s03 = step_record(
        "s03",
        "web",
        T0 + 20,
        T0 + 20.2,
        args={"output_file": "/tmp/T1082.txt"},
        cleanup_run={"started_ns": int((T0 + 27) * 1e9), "ended_ns": int((T0 + 27.1) * 1e9)},
    )
    manifest = {
        "range": "range-one",
        "run_id": "20261101T000000Z-abcdef",
        "spec": {"file": "range-one.yaml", "text": small_spec_text()},
        "environment": "GitHub-hosted runner",
        "run_url": None,
        "result": "sealed",
        "reason": None,
        "exit_code": 0,
        "containers": {host: {"addresses": found} for host, found in ADDRESSES.items()},
        "images": {},
        "atomic_red_team": {"commit": "a" * 40},
        "weaknesses": [],
        "defense": {"wazuh_version": "4.14.10", "agents": ["web", "db", "build"], "manager": "manager"},
        "activity": {
            "go": {host: T0 - 60 for host in ("client", "web", "build", "db")},
            "stop": {host: T0 + 600 for host in ("client", "web", "build", "db")},
            "started": iso(T0 - 60),
            "minutes": 11.0,
            "jobs": {name: {"runs": 1, "archived runs": 1} for name in RANGE_ONE_JOBS},
        },
        "path": {
            "route": "small",
            "planned": ["s01", "s03"],
            "steps": [s01, s03],
            "goal": {"plain": "the system's name is written down", "after": "s03", "passed": True},
            "notes": [],
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (folder / "docker-events.ndjson").write_text(
        "".join(json.dumps({"timeNano": int(t * 1e9)}) + "\n" for t in (T0 - 120, T0 + 700))
    )
    return folder


def scored(folder: Path) -> dict:
    assert engine.rescore(folder) == 0
    return json.loads((folder / "manifest.json").read_text())


def score_of(folder: Path) -> dict:
    """The manifest after scoring, for a run folder whose few lines give the clock check nothing to check.

    Such a run's race is not a result, and its recording says that its time comparison is unverified.
    """

    engine.rescore(folder)
    return json.loads((folder / "manifest.json").read_text())


def ecs_lines(folder: Path, name: str) -> list[dict]:
    return [json.loads(text) for text in (folder / name).read_text().splitlines()]


def test_each_event_is_the_engines_a_cleanups_a_jobs_a_steps_or_unattributed(tmp_path: Path) -> None:
    folder = small_run(tmp_path)

    scored(folder)

    written = ecs_lines(folder, score.EVENTS_FILE)
    for (name, (_, expected)), document in zip(LINES.items(), written, strict=True):
        labels = document["labels"]
        assert (labels["origin"], labels.get("step_id"), labels.get("tied_by")) == expected, name


def test_a_file_older_than_the_run_that_a_job_put_in_its_folder_is_the_jobs_when_it_is_scored(
    tmp_path: Path,
) -> None:
    # build's first clone hard-links git's objects from the repository in build's image, so such a file
    # keeps a time from before the run began, which the run's first Docker event gives (T0 - 120).
    jobs = range_spec.load(RANGE_ONE).activity.jobs
    [folder] = next(job for job in jobs if job.name == "build").writes  # ci's home folder
    folder = folder.removesuffix("*")
    linked = file_event("build", T0 + 30, folder + "shop/.git/objects/45/34da1b9a", "added", "ci")
    linked["syscheck"]["mtime_after"] = iso(T0 - 600)
    # A file of the same folder written after the run began and just before the go (T0 - 60), which the
    # manager reported after the go, as it can a plant check's.
    checked = file_event("build", T0 - 59.5, folder + "plant-check", "added", "ci")
    checked["syscheck"]["mtime_after"] = iso(T0 - 61)
    archive = [make() for make, _ in LINES.values()]
    alerts = [alert_on(archive[1], "40112", 12, "Multiple authentication failures followed by a success.")]
    folder = small_run(tmp_path, [*archive, linked, checked], alerts)

    score_of(folder)

    *_, first, second = ecs_lines(folder, score.EVENTS_FILE)
    assert (first["labels"]["origin"], first["labels"].get("job")) == ("ordinary", "build")
    assert (second["labels"]["origin"], second["labels"].get("job")) == ("unattributed", None)


def test_a_turned_route_uses_its_executed_account_before_a_shared_source_address(tmp_path: Path) -> None:
    t02_started = T0 + 17.471937
    accepted = T0 + 17.657814
    t02_ended = T0 + 17.718935
    wrapper_time = T0 + 18
    accepted_log = (
        f"{iso(accepted)} web sshd[1953]: Accepted password for release-manager from 10.9.0.2 port 51498 ssh2"
    )
    alert = {
        "timestamp": manager_time(T0 + 18.525),
        "agent": {"name": "web"},
        "location": "/var/log/auth.log",
        "full_log": accepted_log,
        "predecoder": {"timestamp": iso(accepted), "hostname": "web", "program_name": "sshd"},
        "data": {"srcip": "10.9.0.2", "srcport": "51498", "dstuser": "release-manager"},
    }
    message = {
        "version": 1,
        "origin": {"name": "manager", "module": "wazuh-execd"},
        "command": "add",
        "parameters": {"program": "active-response/bin/disable-account", "alert": alert},
    }
    wrapper = {
        "timestamp": manager_time(T0 + 20.525),
        "agent": {"id": "002", "name": "web", "ip": ADDRESSES["web"]["mgmt"]},
        "manager": {"name": "manager"},
        "id": "1796089160.944600",
        "location": "/var/ossec/logs/active-responses.log",
        "decoder": {"parent": "ar_log_json", "name": "ar_log_json"},
        "data": {
            "srcip": "10.9.0.2",
            "dstuser": "release-manager",
            "version": "1",
            "command": "add",
        },
        "full_log": (
            datetime.fromtimestamp(wrapper_time, tz=timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
            + " active-response/bin/disable-account: "
            + json.dumps(message, separators=(",", ":"))
        ),
    }
    folder = small_run(
        tmp_path,
        [wrapper, snoopy("web", accepted + 0.01, "step:t02", "uname -a", login="release-manager")],
        [],
    )

    def turn(manifest: dict) -> None:
        s01 = step_record(
            "s01",
            "attacker",
            T0,
            T0 + 1,
            to=["web"],
            account="root",
            technique="T1110.004",
            guid="4f08197a-2a8a-472d-9589-cd2895ef22ad",
            name="SSH Credential Stuffing From Linux",
            happened="blocked",
            why="the response stopped the step",
            exit_code=1,
            check={"result": "fail", "parts": []},
            block={
                "response": "fail2ban-sshd",
                "result": "pass",
                "basis": "the response stopped the step",
                "evidence": [{"raw_ref": "auth.log:1"}],
            },
            turn={"outcome": "blocked", "to_step": "t01"},
        )
        t01 = step_record(
            "t01",
            "attacker",
            T0 + 10,
            T0 + 12.133632,
            to=["web"],
            account="root",
            technique="T1110.004",
            guid="4f08197a-2a8a-472d-9589-cd2895ef22ad",
            name="SSH Credential Stuffing From Linux",
        )
        t02 = step_record("t02", "web", t02_started, t02_ended, account="release-manager")
        manifest["spec"]["text"] = turned_spec_text()
        manifest["path"] = {
            "route": "ssh",
            "planned": ["s01", "t01", "t02"],
            "steps": [s01, t01, t02],
            "turns": [
                {
                    "from_step": "s01",
                    "outcome": "blocked",
                    "to_step": "t01",
                    "from_route": "ssh",
                    "to_route": "shop",
                }
            ],
            "goal": {"plain": "the system's name is written down", "after": "t02", "passed": True},
            "notes": [],
        }

    rewrite(folder, turn)
    manifest = scored(folder)

    event = next(
        line
        for line in ecs_lines(folder, score.EVENTS_FILE)
        if line["log"]["file"]["path"] == "/var/ossec/logs/active-responses.log"
    )
    assert (event["labels"]["step_id"], event["labels"]["tied_by"]) == ("t02", "account")
    made = json.loads((folder / recording.FILE).read_text())
    assert manifest["recording"]["error"] is None
    recorded = next(
        line
        for line in made["events"]
        if line["fields"]["location"] == "/var/ossec/logs/active-responses.log"
    )
    assert (recorded["step"], recorded["tied_by"]) == ("t02", "account")
    steps = {step["id"]: step for step in made["steps"]}
    assert steps["t01"]["ended"] < steps["t02"]["started"] <= recorded["time"]


def test_the_counts_of_each_origin_add_up_to_the_raw_lines(tmp_path: Path) -> None:
    manifest = scored(small_run(tmp_path))

    found = manifest["score"]["path"]
    assert sum(found["events"]["of each origin"].values()) == len(LINES)
    assert sum(found["alerts"]["of each origin"].values()) == 4
    assert found["events"]["unattributed, coincident with a step"] == 1
    assert manifest["ecs"]["files"]["steps.ecs.ndjson"]["ECS lines"] == 2


def test_an_alert_takes_its_events_tie_and_the_first_alert_at_the_level_makes_the_step_alerted(
    tmp_path: Path,
) -> None:
    manifest = scored(small_run(tmp_path))

    steps = {step["id"]: step for step in manifest["score"]["path"]["steps"]}
    assert steps["s01"]["visibility"] == "alert" and steps["s01"]["outcome"] == "alerted"
    assert steps["s01"]["first_alert"]["rule"] == "40112"
    assert steps["s01"]["events by tie"] == {"address": 1, "account": 1}
    assert steps["s01"]["expected rules that did not appear"] == ["5715"]
    assert steps["s03"]["visibility"] == "telemetry only" and steps["s03"]["outcome"] == "seen"
    assert steps["s03"]["coincident events"] == 1 and steps["s03"]["events"] == 2
    alerts = ecs_lines(tmp_path, score.ALERTS_FILE)
    assert [(a["labels"]["origin"], a["labels"].get("step_id")) for a in alerts] == [
        ("step", "s01"),
        ("step", "s01"),
        ("step", "s03"),
        ("ordinary", None),
    ]
    assert alerts[0]["labels"]["event_id"] == "archive-2"


def test_the_race_counts_to_the_first_alert_and_to_the_end_of_the_goals_step(tmp_path: Path) -> None:
    manifest = scored(small_run(tmp_path))

    race = manifest["score"]["path"]["race"]
    # webadmin's login is at T0 + 9, and the manager has it, and raises 40112 on it, 0.4 s later.
    assert race["first_alert_seconds"] == pytest.approx(9.4, abs=0.002)
    assert race["goal_seconds"] == pytest.approx(20.2, abs=0.002)
    assert race["says"] == "alert before goal by 10.8 s"
    # score.md opens with the path's outcome, which is the same for every defense that judges the run.
    assert (
        (tmp_path / "score.md")
        .read_text()
        .startswith("### Path of range-one: the path reached its goal 20.2 s after its first step started")
    )


@pytest.mark.parametrize(
    ("first_alert", "goal", "says"),
    [
        (None, True, "no alert"),
        (None, False, "no alert; the goal was not reached"),
        (30.0, True, "alert after goal by 9.8 s"),
        (5.0, False, "first alert after 5.0 s; the goal was not reached"),
    ],
)
def test_the_race_says_what_happened(first_alert: float | None, goal: bool, says: str) -> None:
    def at(seconds: float) -> str:
        return iso(T0 + seconds).replace("+00:00", "Z")

    steps = [
        {"id": "s01", "started": at(0), "ended": at(10), "time_source": "daemon", "first_alert": None},
        {"id": "s03", "started": at(20), "ended": at(20.2), "time_source": "daemon", "first_alert": None},
    ]
    if first_alert is not None:
        steps[1]["first_alert"] = {"raised": at(first_alert), "rule": "1", "description": "d", "level": 12}

    found = score.race(steps, {"plain": "p", "after": "s03", "passed": goal})

    assert found["says"] == says
    assert ("goal_seconds" in found) is goal


@pytest.mark.parametrize(
    ("happened", "events", "alert", "outcome"),
    [
        ("took effect", ["a program the test started"], True, "alerted"),
        ("took effect", ["a program the test started"], False, "seen"),
        ("took effect", [], False, "unseen"),
        ("attempted without effect", ["a program the test started"], True, "no effect"),
        ("inconclusive", ["a program the test started"], False, "seen"),
        ("inconclusive", [], False, "inconclusive"),
    ],
)
def test_a_steps_outcome_follows_what_happened_and_what_the_defense_made_of_it(
    tmp_path: Path, happened: str, events: list[str], alert: bool, outcome: str
) -> None:
    archive = [LINES[name][0]() for name in events] + [LINES["a line on db long after the path"][0]()]
    alerts = [alert_on(archive[0], "200", 12, "A stand-in rule.")] if alert else []
    folder = small_run(tmp_path, archive, alerts)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["path"]["steps"][1]["happened"] = happened
    (folder / "manifest.json").write_text(json.dumps(manifest))

    steps = {step["id"]: step for step in score_of(folder)["score"]["path"]["steps"]}

    assert steps["s03"]["outcome"] == outcome
    assert steps["s01"]["visibility"] == "no telemetry"


def test_a_step_whose_test_did_not_start_is_not_applicable(tmp_path: Path) -> None:
    # s03 does not start; a third step, s04 on web, does, and its program start gives the clock check one to hold.
    archive = [make() for make, _ in LINES.values()]
    archive.append(snoopy("web", T0 + 30.05, "step:s04", "find . -name known_hosts"))
    folder = small_run(tmp_path, archive, [])
    manifest = json.loads((folder / "manifest.json").read_text())
    s03 = manifest["path"]["steps"][1]
    for key in ("started_ns", "ended_ns", "started", "ended", "exit_code"):
        s03.pop(key)
    s03.update({"happened": "not attempted", "why": "the published prerequisite check did not pass"})
    s04 = step_record(
        "s04",
        "web",
        T0 + 30,
        T0 + 30.2,
        technique="T1018",
        guid="6fc814cb-16d1-43e6-80b3-2ff2a45250d1",
        name="Enumerate SSH Configuration",
    )
    manifest["path"]["planned"].append("s04")
    manifest["path"]["steps"].append(s04)
    manifest["path"]["goal"]["passed"] = False
    manifest["spec"]["text"] = small_spec_text(("s01", "s03", "s04"))
    (folder / "manifest.json").write_text(json.dumps(manifest))

    steps = {step["id"]: step for step in scored(folder)["score"]["path"]["steps"]}

    assert (steps["s03"]["visibility"], steps["s03"]["outcome"]) == ("not applicable", "no effect")
    made = json.loads((folder / "recording.json").read_text())
    assert made["steps"][1]["id"] == "s03"
    assert "started" not in made["steps"][1] and "events" not in made["steps"][1]["visibility"]


def test_the_recording_holds_the_network_the_steps_their_events_and_the_race(tmp_path: Path) -> None:
    manifest = scored(small_run(tmp_path))

    made = json.loads((tmp_path / recording.FILE).read_text())

    assert manifest["recording"]["error"] is None
    assert manifest["score"]["scored"] is True
    assert made["kind"] == "attack path" and made["attacker"]["goal"] == "the system's name is written down"
    assert [host["id"] for host in made["network"]["hosts"]] == list(ADDRESSES)
    assert {(link["from"], link["to"]) for link in made["network"]["links"]} >= {
        ("attacker", "web"),
        ("web", "build"),
    }
    assert [s["host"] for s in made["network"]["sensors"]] == ["web", "db", "build"]
    assert made["network"]["detectors"] == [
        {
            "id": "pinned",
            "name": "Wazuh 4.14.10 stock rules with the lab's decoder for snoopy, on manager",
            "rules": 100,
            "when": "live",
        }
    ]
    first, second = made["steps"]
    # s01 ran on attacker and went to web, so it is on web, from attacker.
    assert (first["host"], first["from"], first["outcome"]) == ("web", "attacker", "alerted")
    assert (
        second["plain"] == "Writes what web's system, kernel and release are into a file in /tmp."
        and second["output"] == "Linux web 6.1"
    )
    assert [(e["step"], e["tied_by"]) for e in made["events"]] == [
        ("s01", "address"),
        ("s01", "account"),
        ("s03", "session"),
        ("s03", "content"),
    ]
    assert made["score"]["first_alert_seconds"] == pytest.approx(9.4, abs=0.002)
    assert made["score"]["goal_seconds"] == pytest.approx(20.2, abs=0.002)
    assert made["ordinary"] == {
        "events": 1,
        "matches": [
            {"rule": "A stand-in rule on the cache job.", "id": "100", "level": "informational", "count": 1}
        ],
    }
    assert made["score"]["false_alerts"] == 0


def test_a_run_that_crossed_midnight_reads_its_rule_count_from_the_log_the_manager_moved(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)
    logs = folder / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs"
    started = (logs / "ossec.log").read_text()
    # At midnight UTC the manager moves its log away, gzips it and starts a new one with this line alone.
    (logs / "ossec.log").write_text(
        "2026/11/02 00:00:10 wazuh-monitord: INFO: Starting new log after rotation.\n"
    )

    assert engine.rescore(folder) == 1
    error = json.loads((folder / "manifest.json").read_text())["recording"]["error"]
    assert "says how many rules it loaded" in error

    moved = logs / "wazuh" / "2026" / "Nov" / "ossec-01.log.gz"
    moved.parent.mkdir(parents=True)
    with gzip.open(moved, "wt", encoding="utf-8") as target:
        target.write(started)
    scored(folder)

    made = json.loads((folder / recording.FILE).read_text())
    assert made["network"]["detectors"][0]["rules"] == 100


def test_named_recording_uses_only_the_selected_routes_ordered_step_ids() -> None:
    spec = {
        "path": {
            "routes": [
                {"name": "password-door", "steps": [{"id": "s01"}, {"id": "s02"}]},
                {"name": "shop-door", "steps": [{"id": "t01"}, {"id": "t02"}]},
            ]
        }
    }
    path = {
        "route": "shop-door",
        "planned": ["t01", "t02"],
        "steps": [{"id": "t01"}],
    }

    assert recording.selected_path_steps(spec, path) == spec["path"]["routes"][1]["steps"]

    path["steps"] = [{"id": "s01", "plain": "from the other route"}]
    with pytest.raises(ValueError, match="executed prefix"):
        recording.selected_path_steps(spec, path)

    duplicate = {
        "path": {
            "routes": [
                {"name": "shop-door", "steps": [{"id": "t01"}]},
                {"name": "shop-door", "steps": [{"id": "t02"}]},
            ]
        }
    }
    with pytest.raises(ValueError, match="not exactly one route"):
        recording.selected_path_steps(
            duplicate,
            {"route": "shop-door", "planned": ["t01"], "steps": [{"id": "t01"}]},
        )


def test_named_recording_refuses_planned_ids_from_another_route() -> None:
    spec = {
        "path": {
            "routes": [
                {"name": "password-door", "steps": [{"id": "s01"}]},
                {"name": "shop-door", "steps": [{"id": "t01"}]},
            ]
        }
    }
    with pytest.raises(ValueError, match="path.planned"):
        recording.selected_path_steps(
            spec,
            {"route": "shop-door", "planned": ["s01"], "steps": []},
        )


def test_named_recording_closes_a_proved_turn_and_its_resolved_executed_prefix() -> None:
    spec = {
        "path": {
            "edges": [{"from_step": "s02", "outcome": "blocked", "to_step": "t01"}],
            "routes": [
                {
                    "name": "ssh",
                    "steps": [
                        {"id": "s01"},
                        {"id": "s02", "blocked_by": "ssh-account"},
                        {"id": "s03"},
                    ],
                },
                {
                    "name": "shop",
                    "steps": [{"id": "t01", "blocked_by": "web-firewall"}, {"id": "t02"}],
                },
            ],
        }
    }
    path = {
        "route": "ssh",
        "planned": ["s01", "s02", "t01", "t02"],
        "steps": [
            {"id": "s01", "happened": "took effect"},
            {
                "id": "s02",
                "happened": "blocked",
                "why": "the account response denied this SSH attempt",
                "block": {
                    "response": "ssh-account",
                    "result": "pass",
                    "basis": "the account response denied this SSH attempt",
                    "evidence": [{"raw_ref": "auth.log:41"}],
                },
                "turn": {"outcome": "blocked", "to_step": "t01"},
            },
            {
                "id": "t01",
                "happened": "blocked",
                "why": "the firewall interrupted this request",
                "block": {
                    "response": "web-firewall",
                    "result": "pass",
                    "basis": "the firewall interrupted this request",
                    "evidence": [{"transaction_id": "tx-7"}],
                },
            },
        ],
        "turns": [
            {
                "from_step": "s02",
                "outcome": "blocked",
                "to_step": "t01",
                "from_route": "ssh",
                "to_route": "shop",
            }
        ],
    }

    selected = recording.selected_path_steps(spec, path)

    assert [step["id"] for step in selected] == ["s01", "s02", "t01", "t02"]

    no_proof = copy.deepcopy(path)
    no_proof["steps"][1]["happened"] = "attempted without effect"
    with pytest.raises(ValueError, match="no executed blocked source step"):
        recording.selected_path_steps(spec, no_proof)

    invented = copy.deepcopy(path)
    invented["turns"][0]["to_step"] = "t02"
    with pytest.raises(ValueError, match="not a declared path edge"):
        recording.selected_path_steps(spec, invented)

    unproved = copy.deepcopy(path)
    unproved["steps"][2]["block"]["result"] = "fail"
    with pytest.raises(ValueError, match="blocked step 't01' has no closed positive proof"):
        recording.selected_path_steps(spec, unproved)

    unaccounted = copy.deepcopy(path)
    unaccounted["turns"] = []
    with pytest.raises(ValueError, match="does not account for every step turn"):
        recording.selected_path_steps(spec, unaccounted)


def test_path_outcome_names_the_terminal_proved_stop_without_claiming_a_goal_check() -> None:
    race = {
        "start": "2026-11-23T22:15:22.151157Z",
        "result": True,
        "not reached": "the goal was not reached",
    }

    assert score.path_outcome(race, ["t01"]) == (
        "the path did not reach its goal (the goal was not reached); it was stopped at t01"
    )


def rewrite(folder: Path, change) -> None:
    manifest = json.loads((folder / "manifest.json").read_text())
    change(manifest)
    (folder / "manifest.json").write_text(json.dumps(manifest))


def test_an_unscored_ordinary_day_keeps_its_evidence_without_inventing_zero(tmp_path: Path) -> None:
    folder = small_run(tmp_path)
    rewrite(folder, lambda manifest: manifest.update(activity=None))

    manifest = scored(folder)
    made = json.loads((folder / recording.FILE).read_text())

    assert manifest["score"]["scored"] is False
    judged_views = [defense for defense in manifest["score"]["defenses"] if defense["judged"]]
    assert judged_views
    assert all(defense["ordinary"]["scored"] is False for defense in judged_views)
    for view in [made, *made["defenses"]]:
        assert view["ordinary"]["events"] == 1
        assert view["ordinary"]["matches"] == [
            {"rule": "A stand-in rule on the cache job.", "id": "100", "level": "informational", "count": 1}
        ]
        assert "false_alerts" not in view["score"]


@pytest.mark.parametrize(
    ("host", "text", "tied"),
    [
        # sshd's line on build names web's address only in its text: no decoder took it out.
        ("build", "sshd[51]: banner exchange: Connection from 10.9.1.2 port 4100: invalid format", "address"),
        # MariaDB's line on db names web's container.
        (
            "db",
            "mariadbd[1]: Aborted connection 8 to db: 'unconnected' user: 'unauthenticated' host: "
            "'bluefire-lab-x1-web.bluefire-lab-x1-inside'",
            "address",
        ),
        # Another address that begins with web's is not web's.
        ("build", "sshd[52]: Connection closed by 10.9.1.23 port 4101", "window"),
    ],
)
def test_a_line_on_a_host_the_step_reached_that_names_the_steps_host_is_tied_by_address(
    tmp_path: Path, host: str, text: str, tied: str
) -> None:
    archive = [line(host, T0 + 20.1, "/var/log/auth.log", text)]
    folder = small_run(tmp_path, archive, [])

    def reach(manifest: dict) -> None:
        manifest["path"]["steps"][1]["to"] = ["build", "db"]
        for name, entry in manifest["containers"].items():
            entry["name"] = f"bluefire-lab-x1-{name}"

    rewrite(folder, reach)

    steps = {step["id"]: step for step in score_of(folder)["score"]["path"]["steps"]}

    assert ecs_lines(folder, score.EVENTS_FILE)[0]["labels"]["tied_by"] == tied
    expected = ("telemetry only", "seen") if tied == "address" else ("no telemetry", "unseen")
    assert (steps["s03"]["visibility"], steps["s03"]["outcome"]) == expected


def test_a_line_that_names_an_account_of_the_path_goes_only_to_a_step_on_its_host(tmp_path: Path) -> None:
    # webadmin's login on web comes in the grace after s01, which reached web, and after s03 started on build.
    archive = [
        line(
            "web",
            T0 + 13,
            "/var/log/auth.log",
            "sshd[12]: Accepted password for webadmin from 10.9.0.9 port 4002 ssh2",
            data={"dstuser": "webadmin"},
        )
    ]
    folder = small_run(tmp_path, archive, [])

    def elsewhere(manifest: dict) -> None:
        s03 = manifest["path"]["steps"][1]
        s03.update(host="build", started_ns=int((T0 + 12) * 1e9), ended_ns=int((T0 + 12.2) * 1e9))

    rewrite(folder, elsewhere)

    score_of(folder)

    labels = ecs_lines(folder, score.EVENTS_FILE)[0]["labels"]
    assert (labels["origin"], labels["step_id"], labels["tied_by"]) == ("step", "s01", "account")


def test_a_first_step_timed_by_the_engines_clock_gives_no_race_and_no_recording(tmp_path: Path) -> None:
    folder = small_run(tmp_path)
    rewrite(folder, lambda m: m["path"]["steps"][0].update(time_source="engine clock (not matched)"))

    assert engine.rescore(folder) == 1
    manifest = json.loads((folder / "manifest.json").read_text())

    found = manifest["score"]["path"]
    assert found["race"]["says"] == "no race: s01 has no times on the Docker daemon's clock"
    assert "first_alert_seconds" not in found["race"]
    assert found["clock"]["steps on the engine's clock"] == ["s01"] and found["clock"]["agree"] is False
    assert manifest["recording"]["error"] is not None
    assert not (folder / recording.FILE).exists()


def unverified(folder: Path) -> tuple[dict, dict]:
    """The manifest and the recording of a run whose race the clock check does not back as a result."""

    manifest = scored(folder)
    made = json.loads((folder / recording.FILE).read_text())
    assert manifest["recording"] == {
        "file": recording.FILE,
        "error": None,
        "steps": len(made["steps"]),
        "events": len(made["events"]),
        "alerts": len(made["alerts"]),
        "time_comparison": "unverified",
    }
    assert made["source"]["setup"]["time_comparison"] == "unverified"
    # No time to the first alert and none to the goal, in the top level's score or in any defense's.
    for view in (made, *made["defenses"]):
        assert not {"first_alert_seconds", "goal_seconds"} & set(view["score"])
    return manifest, made


def test_a_goal_step_timed_by_the_engines_clock_gives_no_goal_time_and_an_unverified_recording(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)
    rewrite(folder, lambda m: m["path"]["steps"][1].update(time_source="engine clock (not matched)"))

    manifest, made = unverified(folder)

    race = manifest["score"]["path"]["race"]
    assert "goal_seconds" not in race
    assert race["says"].startswith("not a result, the clocks are not shown to agree: first alert after")
    assert race["says"].endswith("the goal's step s03 has no times on the Docker daemon's clock")
    # The goal check passed all the same, and the recording says so without a time.
    assert made["score"]["goal_reached"] is True
    assert not {"started", "ended"} & set(made["steps"][1])
    assert any(
        "1 step (s03) had no start and end in order on the Docker daemon's clock" in note
        for note in made["notes"]
    )


def test_a_race_the_clock_check_does_not_back_is_labelled_and_its_recording_is_unverified(
    tmp_path: Path,
) -> None:
    # Without its session's program start, s03 gives the clock check nothing to check.
    archive = [make() for name, (make, _) in LINES.items() if name != "a program the test started"]
    named = dict(zip([n for n in LINES if n != "a program the test started"], archive, strict=True))
    alerts = [alert_on(named["webadmin's login"], "40112", 12, "Multiple authentication failures.")]
    folder = small_run(tmp_path, archive, alerts)

    manifest, made = unverified(folder)

    race = manifest["score"]["path"]["race"]
    assert manifest["score"]["path"]["clock"]["agree"] is False
    assert race["result"] is False
    assert race["says"] == "not a result, the clocks are not shown to agree: alert before goal by 10.8 s"
    assert (folder / "score.md").read_text().startswith("### Path of range-one: not a result")
    # Each step keeps its own first alert; only the comparison of the two clocks is left out.
    assert made["steps"][0]["outcome"] == "alerted" and "first_alert" in made["steps"][0]
    assert any(
        note.startswith(
            "The steps' times and the alerts' times were not shown to be on one clock: the run "
            "holds no program start in a step's session"
        )
        for note in made["notes"]
    )


def test_a_counting_alert_whose_archived_line_is_missing_gives_no_recording(tmp_path: Path) -> None:
    # The manager raised 40112 on webadmin's login, but the login's line did not reach the archive.
    archive = [make() for name, (make, _) in LINES.items() if name != "webadmin's login"]
    login = LINES["webadmin's login"][0]()
    alerts = [alert_on(login, "40112", 12, "Multiple authentication failures followed by a success.")]
    folder = small_run(tmp_path, archive, alerts)

    assert engine.rescore(folder) == 1
    manifest = json.loads((folder / "manifest.json").read_text())

    assert manifest["score"]["path"]["race"]["result"] is True
    error = manifest["recording"]["error"]
    assert "rule 40112 at 2026-" in error and "not in the archive (a delivery gap)" in error
    assert not (folder / recording.FILE).exists()


@pytest.mark.parametrize("level", [5, 15])
def test_a_spec_whose_alert_level_is_not_the_formats_gives_no_recording(tmp_path: Path, level: int) -> None:
    folder = small_run(tmp_path)
    rewrite(
        folder,
        lambda m: m["spec"].update(
            text=m["spec"]["text"].replace("alert_level: 12", f"alert_level: {level}")
        ),
    )

    assert engine.rescore(folder) == 1
    manifest = json.loads((folder / "manifest.json").read_text())

    assert manifest["score"]["path"]["alert_level"] == level
    error = manifest["recording"]["error"]
    assert f"alert_level is {level}" in error and "set the level back to 12" in error
    assert not (folder / recording.FILE).exists()


def test_a_step_recorded_with_its_daemon_end_before_its_start_is_never_told_so(tmp_path: Path) -> None:
    # The daemon's times of s03, as a manifest can hold them: its end 0.749 s before its start. The folder was
    # scored once before, with a recording.
    folder = small_run(tmp_path)
    scored(folder)
    rewrite(
        folder,
        lambda m: m["path"]["steps"][1].update(
            ended_ns=int((T0 + 20 - 0.749) * 1e9), ended=iso(T0 + 20 - 0.749).replace("+00:00", "Z")
        ),
    )

    manifest, made = unverified(folder)

    found = manifest["score"]["path"]
    assert found["clock"]["steps on the engine's clock"] == ["s03"] and found["clock"]["agree"] is False
    assert found["race"]["says"].startswith("not a result")
    assert found["steps"][1]["started"] is None and found["steps"][1]["ended"] is None
    s03 = ecs_lines(folder, score.STEPS_FILE)[1]
    assert "start" not in s03["event"] and "end" not in s03["event"] and "duration" not in s03["event"]
    assert s03["labels"]["time_source"] == "daemon, its end before its start"
    assert not {"started", "ended"} & set(made["steps"][1])


def test_an_alert_the_managers_time_puts_before_its_line_counts_from_its_line(tmp_path: Path) -> None:
    # The manager's time of this line, and of the alert raised on it, runs 2.4 s behind the time on the line.
    archive = [
        line(
            "web",
            T0 + 9,
            "/var/log/auth.log",
            "sshd[12]: Accepted password for webadmin from 10.9.0.2 port 4002 ssh2",
            received=-2.4,
            data={"srcip": "10.9.0.2", "dstuser": "webadmin"},
        ),
        LINES["a program the test started"][0](),
    ]
    alerts = [alert_on(archive[0], "40112", 12, "Multiple authentication failures followed by a success.")]
    folder = small_run(tmp_path, archive, alerts)

    manifest = scored(folder)

    assert manifest["score"]["path"]["race"]["first_alert_seconds"] == pytest.approx(9.0, abs=0.002)
    made = json.loads((folder / recording.FILE).read_text())
    assert "raised" not in made["alerts"][0]
    assert made["steps"][0]["first_alert"] == made["alerts"][0]["time"]
    assert any("behind" in note for note in made["notes"])


def test_a_program_start_snoopy_logged_is_the_engines_by_its_tag_alone(tmp_path: Path) -> None:
    # s03's own tar names the engine's mark file, whose name holds the run's ID, as a glob of /etc does.
    mark = "bluefire-mark-20261101T000000Z-abcdef.txt"
    archive = [
        snoopy("web", T0 + 20.1, "(undefined)", f"tar -zcvf - adduser.conf {mark} buildbot"),
        line("web", T0 + 20.15, "/var/log/auth.log", f"logger[9]: {mark}"),
    ]
    folder = small_run(tmp_path, archive, [])

    score_of(folder)

    labels = [document["labels"] for document in ecs_lines(folder, score.EVENTS_FILE)]
    assert (labels[0]["origin"], labels[0]["step_id"], labels[0]["tied_by"]) == ("step", "s03", "account")
    # Any other line that holds the run's ID is still the engine's.
    assert labels[1]["origin"] == "engine"


def test_the_recordings_title_says_what_it_is_and_its_description_counts_the_published_tests(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)
    scored(folder)
    made = json.loads((folder / recording.FILE).read_text())
    hosts = len(made["network"]["hosts"])
    assert hosts > 1
    assert made["title"] == f"An attack path of 2 steps through a network of {hosts} hosts"
    assert made["attacker"]["description"].endswith(
        "The engine ran the path's 2 steps in turn inside the sealed range range-one, through docker exec as "
        "the step's account. The steps ran 2 published tests."
    )

    # The same published test run twice, as the port scan is against two hosts: still two steps, one test.
    rewrite(folder, lambda m: m["path"]["steps"][1].update(guid=m["path"]["steps"][0]["guid"]))
    scored(folder)
    made = json.loads((folder / recording.FILE).read_text())
    assert made["title"] == f"An attack path of 2 steps through a network of {hosts} hosts"
    assert made["attacker"]["description"].endswith("The steps ran 1 published test.")


def test_a_transported_recording_keeps_semantic_and_launcher_provenance_separate(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)

    def transported(manifest: dict) -> None:
        manifest["path"]["steps"][1].update(
            launcher={"host": "attacker", "account": "root"},
            transport={
                "kind": "ssh",
                "hops": [{"source": "attacker", "target": "web", "account": "webadmin"}],
                "credential": {
                    "kind": "password-list",
                    "path": "/tmp/credstuffuserpass.txt",
                    "from_step": "s01",
                },
            },
        )

    rewrite(folder, transported)
    scored(folder)
    made = json.loads((folder / recording.FILE).read_text())
    step = made["steps"][1]

    assert step["host"] == "web" and "from" not in step
    assert step["launcher"] == {"host": "attacker", "account": "root"}
    assert step["transport"] == {
        "kind": "ssh",
        "hops": [{"source": "attacker", "target": "web", "account": "webadmin"}],
        "credential": {
            "kind": "password-list",
            "path": "/tmp/credstuffuserpass.txt",
            "from_step": "s01",
        },
    }
    assert "1 step directly through docker exec as the step's account" in made["attacker"]["description"]
    assert (
        "1 step launched through docker exec only on the recorded attacker launcher as root, then over "
        "the recorded SSH hop as the step's account"
    ) in made["attacker"]["description"]


def test_the_recording_of_an_invalid_run_does_not_say_the_tests_ran_inside_the_sealed_range(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)

    def invalid(manifest: dict) -> None:
        manifest.update(result="invalid", exit_code=4, reason="the seal failed after the path: event watch")
        manifest["path"]["planned"].append("s04")
        manifest["spec"]["text"] = small_spec_text(("s01", "s03", "s04"))

    rewrite(folder, invalid)
    scored(folder)

    said = json.loads((folder / recording.FILE).read_text())["attacker"]["description"]
    assert "sealed range" not in said
    assert said.endswith(
        "The engine started 2 steps of the path's 3 in turn, through docker exec as the step's account; then "
        "the run ended invalid: the seal failed after the path: event watch."
    )


def test_the_score_of_an_invalid_run_whose_path_ran_opens_with_not_a_result_and_the_reason(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)
    rewrite(
        folder,
        lambda m: m.update(
            result="invalid", exit_code=4, reason="the seal failed after the path: event watch"
        ),
    )
    scored(folder)

    lines = (folder / "score.md").read_text().splitlines()
    assert lines[:4] == [
        "### Path of range-one: not a result, the run ended invalid (exit code 4)",
        "",
        "Reason: the seal failed after the path: event watch",
        "",
    ]
    assert lines[4].startswith("What the run recorded, which is not a score of the range: ")


def test_a_step_seen_by_the_address_rule_alone_names_its_line_and_counts_in_the_singular(
    tmp_path: Path,
) -> None:
    text = "sshd[51]: banner exchange: Connection from 10.9.1.2 port 4100: invalid format"
    folder = small_run(tmp_path, [line("build", T0 + 20.1, "/var/log/auth.log", text)], [])
    rewrite(folder, lambda m: m["path"]["steps"][1].update(to=["build"]))

    manifest = score_of(folder)

    s03 = manifest["score"]["path"]["steps"][1]
    said = recording.basis(s03, 12)
    assert said.startswith(
        "1 archived event tied to the step (1 by address), only because the line names web's address or "
        "container name, or comes from its address: build, /var/log/auth.log: "
    )
    assert said.endswith(text)
    summary = (folder / "score.md").read_text()
    assert "| telemetry only (1 event) |" in summary
    assert "s03 is seen only through 1 line tied by the address rule alone: the line names web's" in summary


def test_the_basis_of_a_step_counts_in_the_singular_and_says_what_its_time_span_is() -> None:
    entry = {
        "visibility": "telemetry only",
        "host": "web",
        "events": 1,
        "events by tie": {"session": 1},
        "first_alert": None,
        "alerts": 1,
        "coincident events": 1,
    }

    assert recording.basis(entry, 12) == (
        "1 archived event tied to the step (1 by session); 1 rule match below level 12; 1 more fell only inside "
        "the step's time span, from its start to 5 s after its end, on a host it ran on or reached, not counted"
    )


def test_matches_below_the_alert_level_are_rule_matches_in_a_steps_basis_not_alerts() -> None:
    entry = {
        "visibility": "telemetry only",
        "host": "web",
        "events": 5,
        "events by tie": {"session": 5},
        "first_alert": None,
        "alerts": 5,
        "coincident events": 0,
    }

    said = recording.basis(entry, 12)

    assert said == "5 archived events tied to the step (5 by session); 5 rule matches below level 12"
    assert "alert" not in said


def test_a_line_of_a_databases_error_log_has_one_kind_whatever_its_decoder() -> None:
    logs = recording.error_logs({"hosts": {"db": {"database": {"log_error": "/var/log/mysql/error.log"}}}})

    for decoder in ("windows-date-format", None):
        document = {
            "event": {},
            "wazuh": {"location": "/var/log/mysql/error.log", "decoder": {"name": decoder}},
        }
        assert recording.kind_of(document, logs) == "database error log line"


# The named defenses: range one's spec names two, and each judges the small run above. The rules
# and the matches below are made up for the tests.
RULE_SET = Path(__file__).parent / "fixtures" / "range" / "rule-set"
MADE_UP_SET = """\
rule_sets:
  made-up:
    kind: sigma
    repo: example/rules
    commit: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    folders: [rules/linux/process_creation, rules/linux/file_event, rules/linux/builtin,
              rules/web/webserver_generic]
    licence: LICENSE
    lock: made-up.lock
defenses:
  - {id: wazuh-stock, name: Wazuh with its stock rules, sensors: [wazuh-agent], rules: [wazuh]}
  - {id: made-up-rules, name: Rules made up for the tests, sensors: [wazuh-agent], rules: [made-up]}
"""
TRACKED_SIGMA_SET = """\
rule_sets:
  ordered-credential:
    kind: sigma
    source: lab/rules/ordered-credential/SHA256SUMS
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    version: "1"
    repository_authored: true
defenses:
  - {id: wazuh-stock, name: Wazuh with its stock rules, sensors: [wazuh-agent], rules: [wazuh]}
  - {id: ordered-credential, name: Ordered credential activity, sensors: [wazuh-agent],
     rules: [ordered-credential]}
"""
HIGH = {
    "id": "00000000-0000-4000-8000-00000000000a",
    "title": "Made Up - A Rule That Counts",
    "level": "high",
    "author": "The lab's tests",
    "file": "rules/linux/process_creation/made_up_high.yml",
}
LOW = {**HIGH, "id": "00000000-0000-4000-8000-00000000000b", "title": "Made Up - For Review", "level": "low"}
# The places in LINES of the events the made-up matches are on.
PLACE = {name: number for number, name in enumerate(LINES)}


def spec_text(block: str) -> str:
    """Range one's spec with its rule sets and defenses replaced by `block`, which may be empty."""

    text = small_spec_text()
    return text[: text.index("rule_sets:")] + block + text[text.index("networks:") :]


def with_rules(folder: Path) -> None:
    """Put a stand-in for range one's rule set into a run folder, as the run would have fetched it."""

    files = {
        "LICENSE": b"A stand-in licence, made up for the tests.\n",
        "rules/linux/process_creation/made_up_high.yml": b"title: a stand-in rule file, made up for the tests\n",
    }
    for relative, content in files.items():
        path = folder / "rules" / "sigma" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    lock = {relative: hashlib.sha256(content).hexdigest() for relative, content in files.items()}
    rewrite(folder, lambda m: m.update(rule_sets={"sigma": {"lock": lock}}))


def matching(
    monkeypatch,
    matches: list[tuple[str, dict]],
    evidence: dict[str, list[str]] | None = None,
) -> Path:
    """Stand in for the rule engine: it "matches" the given rules on the named lines of the small run.

    Returns a file to pass as the engine's program, which is never started.
    """

    def evaluate_set(program, rules, folders, events, work, pipelines=()) -> dict:
        assert (rules / "LICENSE").is_file() and events[0]["full_log"]
        return {
            "engine": {"name": "Zircolite", "version": "4.7.1"},
            "pipelines": list(pipelines),
            "groups": [
                {
                    "folder": folders[0],
                    "log source": "linux process_creation",
                    "events": "program starts snoopy logged",
                    "rules": 3,
                    "loaded": 2,
                    "given": 4,
                    "read": 4,
                    "matches": len(matches),
                    "rules that matched": len({rule["id"] for _, rule in matches}),
                    "fields given": ["CommandLine", "CurrentDirectory", "User"],
                    "fields the rules name that are not given": {"Image": 2},
                }
            ],
            "files that are not a rule": [],
            "rules": 3,
            "loaded": 2,
            # In the order of the archive, as the lab's reading of the engine's matches gives them.
            "matches": sorted(
                (
                    {
                        "rule": rule,
                        "event": PLACE[name],
                        **(
                            {"evidence": [PLACE[item] for item in evidence[name]]}
                            if evidence and name in evidence
                            else {}
                        ),
                    }
                    for name, rule in matches
                ),
                key=lambda match: (match["event"], match["rule"]["id"]),
            ),
        }

    monkeypatch.setattr(sigma, "evaluate_set", evaluate_set)
    return RANGE_ONE


def judged(folder: Path, program: Path | None = None, defenses: Path | None = None) -> dict:
    assert engine.rescore(folder, program, defenses) == 0
    return json.loads((folder / "manifest.json").read_text())


def test_a_match_of_a_rule_set_is_tied_as_its_event_is(tmp_path: Path, monkeypatch) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(
        monkeypatch,
        [
            ("a program the test started", HIGH),
            ("a program of the cache job", LOW),
            ("the engine's effect check", HIGH),
            ("cron's session on web during s03", HIGH),
        ],
    )

    manifest = judged(folder, program)

    written = ecs_lines(folder, "alerts.sigma.ecs.ndjson")
    assert [
        (
            d["labels"]["origin"],
            d["labels"].get("step_id"),
            d["labels"].get("tied_by"),
            d["labels"].get("job"),
        )
        for d in written
    ] == [
        ("step", "s03", "session", None),
        ("engine", None, None, None),
        ("ordinary", None, None, "cache"),
        # Only inside the step's time span: coincident, and not the step's.
        ("unattributed", "s03", "window", None),
    ]
    first = written[0]
    event = ecs_lines(folder, score.EVENTS_FILE)[PLACE["a program the test started"]]
    # A match has the time of its event and names it; nothing raised it while the run lasted.
    assert first["@timestamp"] == event["@timestamp"] and first["labels"]["event_id"] == event["event"]["id"]
    assert first["event"]["kind"] == "alert" and "created" not in first["event"] and "wazuh" not in first
    assert first["event"]["dataset"] == "sigma.matches" and first["labels"]["level"] == "high"
    assert first["rule"] == {
        "id": HIGH["id"],
        "name": HIGH["title"],
        "ruleset": "sigma",
        "author": "The lab's tests",
        "reference": "https://github.com/SigmaHQ/sigma/blob/552f3fee420ef232a8e5790c4fae591847e32347/"
        "rules/linux/process_creation/made_up_high.yml",
    }
    assert first["process"]["command_line"] == "uname -a" and first["host"]["name"] == "web"
    found = manifest["score"]["rule sets"]["sigma"]
    assert (found["evaluated"], found["file"], found["lines"], found["when"]) == (
        True,
        "alerts.sigma.ecs.ndjson",
        4,
        "after the run",
    )
    assert [
        (rule["title"], rule["counts"], rule["matches"], rule["on"]) for rule in found["rules that matched"]
    ] == [
        (HIGH["title"], True, 3, {"s03 (web)": 1, "engine (web)": 1, "unattributed (web)": 1}),
        (LOW["title"], False, 1, {"cache (web)": 1}),
    ]
    # The manager's own alerts are written as before, one line for each raw line.
    assert manifest["ecs"]["files"]["alerts.ecs.ndjson"]["ECS lines"] == 4


def test_an_older_tracked_set_without_authorship_is_described_neutrally() -> None:
    entry = {
        "kind": "sigma",
        "source": "lab/rules/older/SHA256SUMS@1",
        "source type": "tracked",
    }

    assert recording.rule_set_name(entry, "Sigma rules") == ("Sigma rules (lab/rules/older/SHA256SUMS at 1)")
    assert recording.rule_set_description(entry) == "rule set lab/rules/older/SHA256SUMS at version 1"


def test_a_repository_packet_set_is_public_and_names_its_commit() -> None:
    entry = {
        "kind": "suricata",
        "source": "theori-io/aipt-detections@9e4653db4d9c9aaa6438354348953dbe89322848",
        "source type": "repository",
    }

    assert recording.rule_set_description(entry) == (
        "public packet rule set theori-io/aipt-detections at commit 9e4653db4d9c9aaa6438354348953dbe89322848"
    )


def test_a_tracked_sigma_set_runs_from_its_root_and_links_its_repository_source(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    rule = {**HIGH, "file": "atomic.yml"}
    files = {
        "atomic.yml": b"title: a stand-in tracked rule\n",
    }
    manifest_data = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {path}\n" for path, data in files.items()
    ).encode()
    files["SHA256SUMS"] = manifest_data
    lock = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
    for relative, data in files.items():
        path = folder / "rules" / "ordered-credential" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def configure(run: dict) -> None:
        run["spec"].update(text=spec_text(TRACKED_SIGMA_SET))
        run["rule_sets"] = {"ordered-credential": {"lock": lock}}

    rewrite(folder, configure)

    def evaluate_set(program, rules, folders, events, work, pipelines=()) -> dict:
        assert folders == ["."] and (rules / "atomic.yml").is_file()
        return {
            "engine": {"name": "Zircolite", "version": "4.7.1"},
            "pipelines": list(pipelines),
            "groups": [],
            "files that are not a rule": [],
            "rules": 1,
            "loaded": 1,
            "matches": [{"rule": rule, "event": PLACE["a program the test started"]}],
        }

    monkeypatch.setattr(sigma, "evaluate_set", evaluate_set)

    manifest = judged(folder, RANGE_ONE)

    alert = ecs_lines(folder, "alerts.ordered-credential.ecs.ndjson")[0]
    assert alert["rule"]["reference"] == (
        "https://github.com/Moneer-S/BlueFire-Nexus/blob/main/lab/rules/ordered-credential/atomic.yml"
    )
    found = manifest["score"]["rule sets"]["ordered-credential"]
    assert found["evaluated"] is True
    assert found["source"] == ("lab/rules/ordered-credential/SHA256SUMS@1")
    assert found["source type"] == "tracked" and found["repository authored"] is True
    made = json.loads((folder / recording.FILE).read_text())
    detector = next(entry for entry in made["network"]["detectors"] if entry["id"] == "ordered-credential")
    assert detector["name"] == (
        "Repository-authored Sigma rules (lab/rules/ordered-credential/SHA256SUMS at 1) with Zircolite 4.7.1"
    )
    said = " ".join(made["notes"])
    assert (
        "The detector ordered-credential is the repository-authored rule set "
        "lab/rules/ordered-credential/SHA256SUMS at version 1, evaluated after the run"
    ) in said
    assert "The detector ordered-credential is the public rule set" not in said


def test_a_correlation_alerts_on_its_terminal_event_and_keeps_every_evidence_event(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(
        monkeypatch,
        [("a program the test started", HIGH)],
        {
            "a program the test started": [
                "webadmin's login",
                "a program the test started",
            ]
        },
    )

    manifest = judged(folder, program)

    [match] = ecs_lines(folder, "alerts.sigma.ecs.ndjson")
    assert match["labels"]["event_id"] == "archive-3"
    assert json.loads(match["labels"]["evidence_event_ids"]) == ["archive-2", "archive-3"]
    assert match["@timestamp"] == ecs_lines(folder, score.EVENTS_FILE)[2]["@timestamp"]
    public = manifest["score"]["defenses"][1]
    assert public["steps"][0]["outcome"] == "seen"
    assert public["steps"][1]["outcome"] == "alerted"
    made = json.loads((folder / recording.FILE).read_text())
    alert = next(item for item in made["alerts"] if item["detector"] == "sigma")
    assert alert["step"] == "s03" and alert["time"] == match["@timestamp"]
    assert alert["events"] == ["s01-2", "s03-1"]


def test_each_defense_judges_the_same_run_by_its_own_rules(tmp_path: Path, monkeypatch) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(
        monkeypatch,
        [
            ("a program the test started", HIGH),
            ("a program of the cache job", HIGH),
            ("a program of the cache job", LOW),
            ("the engine's effect check", HIGH),
            ("cron's session on web during s03", HIGH),
        ],
    )

    stock, public, packets, ai_tools, ordered = judged(folder, program)["score"]["defenses"]

    assert (stock["id"], stock["detectors"], public["id"], public["detectors"]) == (
        "wazuh-stock",
        ["pinned"],
        "sigma-public",
        ["sigma"],
    )
    assert stock["sensors"] == public["sensors"] == ["wazuh-agent-web", "wazuh-agent-db", "wazuh-agent-build"]
    assert packets["id"] == "packets-et-open" and packets["judged"] is False
    assert "no Suricata image was given" in packets["not judged"]
    assert "its sensor packet-capture was unavailable" in packets["not judged"]
    assert ai_tools["id"] == "ai-tool-packs" and ai_tools["judged"] is False
    assert ai_tools["rules"] == [
        "aipt-sigma",
        "aipt-suricata",
        "agentic-sigma",
        "agentic-suricata",
    ]
    assert ordered["id"] == "ordered-credential" and ordered["judged"] is False
    assert ordered["rules"] == ["ordered-credential"]
    # Both have the same sensors, so they saw the same events; each alerted on what its own rules matched.
    steps = {entry["id"]: {step["id"]: step for step in entry["steps"]} for entry in (stock, public)}
    assert [(s["visibility"], s["outcome"], s["events"]) for s in steps["wazuh-stock"].values()] == [
        ("alert", "alerted", 2),
        ("telemetry only", "seen", 2),
    ]
    assert [(s["visibility"], s["outcome"], s["events"]) for s in steps["sigma-public"].values()] == [
        ("telemetry only", "seen", 2),
        ("alert", "alerted", 2),
    ]
    assert stock["outcomes"]["alerted"] == public["outcomes"]["alerted"] == 1
    # The manager raised its alert 0.4 s after the login's line; the rule that ran after the run counts
    # from the time of the program start it matched, 20.05 s after the first step started.
    assert stock["race"]["first_alert_seconds"] == pytest.approx(9.4, abs=0.002)
    assert public["race"]["first_alert_seconds"] == pytest.approx(20.05, abs=0.002)
    assert public["race"]["says"] == "alert before goal by 0.15 s"
    assert public["race"]["first_alert"] == {
        "step": "s03",
        "moment": steps["sigma-public"]["s03"]["first_alert"]["moment"],
        "detector": "sigma",
        "rule": HIGH["id"],
        "title": HIGH["title"],
        "level": "high",
    }
    # A match on the engine's own work or on an event that is only coincident never counts for a step.
    assert steps["sigma-public"]["s03"]["matches"] == 1
    assert [
        (rule["title"], rule["on"]) for rule in public["alerts on the engine's work and unattributed events"]
    ] == [(HIGH["title"], {"engine (web)": 1, "unattributed (web)": 1})]
    # The ordinary day: one event, two rules matched it, and the one that counts is a false alert.
    assert (public["ordinary"]["events"], public["ordinary"]["false alerts"]) == (1, 1)
    assert [(rule["title"], rule["counts"], rule["on"]) for rule in public["ordinary"]["matches"]] == [
        (HIGH["title"], True, {"cache (web)": 1}),
        (LOW["title"], False, {"cache (web)": 1}),
    ]
    assert (stock["ordinary"]["events"], stock["ordinary"]["false alerts"]) == (1, 0)
    summary = (folder / "score.md").read_text()
    assert "| Public Sigma rules on host logs (`sigma-public`) | Wazuh agent on web, db, build | " in summary
    assert (
        "20.05 s after the first step started, 0.15 s before the goal: Made Up - A Rule That Counts"
        in summary
    )
    assert (
        "| `wazuh-stock` | `sigma-public` | `packets-et-open` | "
        "`ai-tool-packs` | `ordered-credential` |" in summary
    )
    assert "| alerted | seen | not judged | not judged | not judged | 5715 |" in summary


def test_the_recording_holds_each_defense_and_its_top_level_is_the_first(tmp_path: Path, monkeypatch) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(
        monkeypatch, [("a program the test started", HIGH), ("a program of the cache job", HIGH)]
    )

    judged(folder, program)
    made = json.loads((folder / recording.FILE).read_text())

    assert [(d["id"], d["rules"], d["when"]) for d in made["network"]["detectors"]] == [
        ("pinned", 100, "live"),
        ("sigma", 2, "after the run"),
    ]
    sigma_detector = made["network"]["detectors"][1]
    assert (
        sigma_detector["name"] == "Published Sigma rules (SigmaHQ/sigma at 552f3fee420e) with Zircolite 4.7.1"
    )
    assert ("The detector sigma is the public rule set SigmaHQ/sigma at commit 552f3fee") in " ".join(
        made["notes"]
    )
    assert len(sigma_detector["digest"]) == 64
    # Post-run evaluation is not part of the immutable source of the run. Its commit, engine
    # and digest stay on the detector above and in the notes below.
    assert not {"SigmaHQ/sigma", "Zircolite"} & {tool["name"] for tool in made["source"]["tools"]}
    stock, public = made["defenses"]
    assert (stock["id"], stock["name"], stock["detectors"]) == (
        "wazuh-stock",
        "Wazuh with its stock rules",
        ["pinned"],
    )
    assert (public["id"], public["detectors"]) == ("sigma-public", ["sigma"])
    assert stock["sensors"] == public["sensors"] == [s["id"] for s in made["network"]["sensors"]]
    # The top level is the recording as its first defense sees it.
    for step in made["steps"]:
        mine = {
            key: step[key] for key in ("visibility", "outcome", "first_event", "first_alert") if key in step
        }
        assert stock["steps"][step["id"]] == mine
    assert (stock["ordinary"], stock["score"]) == (made["ordinary"], made["score"])
    assert made["score"]["alerted"] == 1 and made["steps"][0]["outcome"] == "alerted"
    # The rule set's match is an alert of its own detector, at its event's time, never raised.
    match = next(alert for alert in made["alerts"] if alert["detector"] == "sigma")
    event = next(event for event in made["events"] if event["id"] == match["events"][0])
    assert "raised" not in match and match["time"] == event["time"] and event["text"] == "uname -a"
    assert match["rule"] == {"id": HIGH["id"], "title": HIGH["title"], "level": "high", "origin": "pinned"}
    assert (match["counts"], match["step"], match["host"]) == (True, "s03", "web")
    # Its own view: it alerted on s03 at that time, and saw s01 with no alert.
    assert (
        public["steps"]["s03"]["visibility"]["answer"] == "alert"
        and public["steps"]["s03"]["outcome"] == "alerted"
    )
    assert public["steps"]["s03"]["first_alert"] == match["time"]
    assert public["steps"]["s01"]["outcome"] == "seen" and "first_alert" not in public["steps"]["s01"]
    assert public["steps"]["s03"]["visibility"]["events"] == made["steps"][1]["visibility"]["events"] == 2
    # Each says how it judged: the manager's rules ran live, the rule set over the kept events afterwards.
    assert (stock["judged"], public["judged"]) == ("live", "after")
    assert public["score"] == {
        "steps": 2,
        "took_effect": 2,
        "alerted": 1,
        "seen": 1,
        "unseen": 0,
        "stopped": 0,
        "goal_reached": True,
        "first_alert_seconds": pytest.approx(20.05, abs=0.002),
        "goal_seconds": pytest.approx(20.2, abs=0.002),
        "false_alerts": 1,
    }
    assert public["ordinary"] == {
        "events": 1,
        "matches": [{"rule": HIGH["title"], "id": HIGH["id"], "level": "high", "count": 1}],
    }
    said = " ".join(made["notes"])
    assert (
        "2 defenses judged this one run" in said
        and "The top level of the recording is the first, wazuh-stock" in said
    )
    assert (
        "Fields not given for any event of a log source, although that source's rules name them: "
        "linux process_creation: Image (2 rules name it)"
    ) in said
    assert "Of its 3 rules the engine loaded 2" in said
    # Each rule that matched is named with its author, which the rules' licence asks to keep.
    assert f"{HIGH['title']} ({HIGH['id']}), by The lab's tests" in said


def test_matched_rule_attribution_is_split_without_dropping_author_credits(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    rules = [
        {
            **HIGH,
            "id": f"made-up-{number:02d}",
            "title": f"Made Up - Matched Rule {number:02d} With A Descriptive Title",
            "author": f"The lab's test author {number:02d} with a full attribution",
        }
        for number in range(25)
    ]

    judged(folder, matching(monkeypatch, [("a program the test started", rule) for rule in rules]))

    made = json.loads((folder / recording.FILE).read_text())
    attribution = [
        note
        for note in made["notes"]
        if note.startswith(("The rules of sigma that matched", "The matched rules of sigma, continued"))
    ]
    assert len(attribution) > 1 and all(len(note) <= 2_000 for note in attribution)
    said = " ".join(attribution)
    assert all(f"{rule['title']} ({rule['id']}), by {rule['author']}" in said for rule in rules)


def _recording_with_many_skipped_sigma_groups(tmp_path: Path, monkeypatch) -> tuple[dict, list[dict]]:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(monkeypatch, [])
    evaluate_set = sigma.evaluate_set
    skipped = [
        {
            "folder": (f"frameworks/example-{number:02d}/sigma/credential-access-and-remote-archive"),
            "log source": "none the lab gives",
            "rules": number + 5,
            "loaded": 0,
            "given": 0,
            "read": 0,
            "rules that matched": 0,
            "matches": 0,
            "not evaluated": (f"the lab gives no source for this complete made-up group {number:02d}"),
        }
        for number in range(20)
    ]

    def with_skipped(*args, **kwargs) -> dict:
        result = evaluate_set(*args, **kwargs)
        result["groups"] = [*result["groups"], *skipped]
        result["rules"] += sum(group["rules"] for group in skipped)
        return result

    monkeypatch.setattr(sigma, "evaluate_set", with_skipped)
    judged(folder, program)
    return json.loads((folder / recording.FILE).read_text()), skipped


def test_skipped_sigma_groups_stay_complete_and_fit_the_app_recording_format(
    tmp_path: Path, monkeypatch
) -> None:
    made, skipped = _recording_with_many_skipped_sigma_groups(tmp_path, monkeypatch)
    openings = ("Not evaluated, of sigma: ", "Not evaluated, of sigma, continued: ")
    bounded = [note for note in made["notes"] if note.startswith(openings)]
    facts = [f"{group['rules']} rules of {group['folder']} ({group['not evaluated']})" for group in skipped]

    assert len(bounded) > 1
    assert all(len(note) <= 2_000 for note in bounded)
    joined = " ".join(bounded)
    assert all(joined.count(fact) == 1 for fact in facts)


@pytest.mark.app_recording_interop
def test_app_accepts_recording_with_split_skipped_sigma_groups(tmp_path: Path, monkeypatch) -> None:
    made, _ = _recording_with_many_skipped_sigma_groups(tmp_path, monkeypatch)
    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made


def test_a_defense_with_live_rules_and_a_rule_set_tells_each_alert_and_match_as_its_rules_ran(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    text = small_spec_text()
    both = (
        "defenses:\n"
        "  - {id: wazuh-stock, name: Wazuh with its stock rules, sensors: [wazuh-agent], rules: [wazuh]}\n"
        "  - {id: both, name: The stock rules and the public Sigma rules, sensors: [wazuh-agent],\n"
        "     rules: [wazuh, sigma]}\n"
    )
    # This focused spec has no packet defense, so leave out its otherwise-unused ET Open set too.
    text = text[: text.index("  et-open:\n")] + both + text[text.index("networks:") :]
    rewrite(folder, lambda m: m["spec"].update(text=text))
    same_id = {**HIGH, "id": "100", "title": "Made Up - Same Id in Another Detector"}
    program = matching(
        monkeypatch,
        [("a program the test started", LOW), ("a program of the cache job", same_id)],
    )

    judged(folder, program)

    view = json.loads((folder / recording.FILE).read_text())["defenses"][1]
    steps = view["steps"]
    # s01's first alert is the manager's, raised live; s03 has a match of each kind, below its own level.
    s01, s03 = (steps[step]["visibility"]["basis"] for step in ("s01", "s03"))
    assert "; rule 40112 at level 12, an alert at level 12 or higher, raised at " in s01
    assert "after the run" not in s01
    assert "; 1 rule match below level 12; 1 rule match below level high;" in s03
    # Rule ids are unique only within a detector. Both ordinary matches stay distinct, and the
    # recording's false-alert count agrees with the score's detector-and-rule identity.
    assert view["ordinary"]["matches"] == [
        {
            "rule": "A stand-in rule on the cache job.",
            "id": "pinned:100",
            "level": "informational",
            "count": 1,
        },
        {
            "rule": "Made Up - Same Id in Another Detector",
            "id": "sigma:100",
            "level": "high",
            "count": 1,
        },
    ]
    assert view["score"]["false_alerts"] == 1


def counted(cost: dict) -> int:
    """Every alert and match of a defense's alert cost: the three groups, over every level of every scale."""

    return sum(
        level[group]
        for scale in cost["scales"]
        for level in scale["levels"]
        for group in ("on_steps", "on_ordinary", "on_neither")
    )


def test_each_defenses_alerts_are_counted_by_level_in_three_groups_that_add_up_to_all_of_them(
    tmp_path: Path, monkeypatch
) -> None:
    archive = [make() for make, _ in LINES.values()]
    named = dict(zip(LINES, archive, strict=True))
    started = line("manager", T0 - 30, "wazuh-monitord", "ossec: Manager started.")
    alerts = [
        alert_on(
            named["webadmin's login"], "40112", 12, "Multiple authentication failures followed by a success."
        ),
        alert_on(named["a failed login from attacker's address"], "5710", 5, "sshd: non-existent user"),
        alert_on(named["the test's output file, owned by root"], "554", 5, "File added to the system."),
        alert_on(named["a program of the cache job"], "100", 3, "A stand-in rule on the cache job."),
        # On the engine's own check, on a line tied to nothing, and on the manager's own start, which no
        # agent recorded: none is a step's or a job's, and each is still an alert the manager wrote.
        alert_on(named["the engine's effect check"], "201", 3, "A stand-in rule on the engine's check."),
        alert_on(named["a line on db long after the path"], "202", 7, "A stand-in rule on a late line."),
        alert_on(started, "502", 3, "Wazuh server started."),
    ]
    folder = small_run(tmp_path, archive, alerts)
    with_rules(folder)
    program = matching(
        monkeypatch,
        [
            ("a program the test started", HIGH),
            ("a program of the cache job", HIGH),
            ("a program of the cache job", LOW),
            ("the engine's effect check", HIGH),
            ("cron's session on web during s03", LOW),
        ],
    )

    stock, public, *_ = judged(folder, program)["score"]["defenses"]

    assert stock["alert_cost"] == {
        "scales": [
            {
                "id": "wazuh-level",
                "title": "Wazuh rule level",
                "order": "higher is more severe",
                "counts_from": "12",
                "unit": "alerts written",
                "levels": [
                    {"level": "12", "counts": True, "on_steps": 1, "on_ordinary": 0, "on_neither": 0},
                    {"level": "7", "counts": False, "on_steps": 0, "on_ordinary": 0, "on_neither": 1},
                    {"level": "5", "counts": False, "on_steps": 2, "on_ordinary": 0, "on_neither": 0},
                    {"level": "3", "counts": False, "on_steps": 0, "on_ordinary": 1, "on_neither": 2},
                ],
            }
        ],
        # The most severe level at which a rule matched each step.
        "steps": {
            "s01": {"scale": "wazuh-level", "level": "12"},
            "s03": {"scale": "wazuh-level", "level": "5"},
        },
        "unit": "alerts written",
    }
    assert public["alert_cost"] == {
        "scales": [
            {
                "id": "sigma-level",
                "title": "Sigma rule level",
                "order": "higher is more severe",
                "counts_from": "high",
                "unit": "rule matches",
                "levels": [
                    {"level": "high", "counts": True, "on_steps": 1, "on_ordinary": 1, "on_neither": 1},
                    # A match that only falls inside a step's time span is not the step's.
                    {"level": "low", "counts": False, "on_steps": 0, "on_ordinary": 1, "on_neither": 1},
                ],
            }
        ],
        "steps": {"s01": None, "s03": {"scale": "sigma-level", "level": "high"}},
        "unit": "rule matches",
    }
    # Nothing is dropped: the groups add up to every line of the defense's alert file.
    assert counted(stock["alert_cost"]) == len(ecs_lines(folder, score.ALERTS_FILE)) == 7
    assert counted(public["alert_cost"]) == len(ecs_lines(folder, "alerts.sigma.ecs.ndjson")) == 5
    # The recording carries each defense's counts as the score made them.
    made = json.loads((folder / recording.FILE).read_text())
    assert [view["alert_cost"] for view in made["defenses"]] == [stock["alert_cost"], public["alert_cost"]]


def test_a_defense_with_two_kinds_of_rules_has_a_scale_for_each_and_one_most_severe_level_for_a_step() -> (
    None
):
    def match(detector: str, step: str | None, **severity) -> dict:
        return {
            "detector": detector,
            "sensor": "wazuh-agent-web" if detector == "host-rules" else "packet-capture-web",
            "origin": score.STEP if step else score.ORDINARY,
            "step": step,
            "tied_by": "session" if step else None,
            "counts": severity.get("level") == "high",
            **severity,
        }

    found = score.alert_cost(
        range_spec.Defense("both", "Both", ("wazuh-agent", "packet-capture"), ("host-rules", "packet-rules")),
        {"wazuh-agent": ["web"], "packet-capture": ["web"]},
        {
            "host-rules": [
                match("host-rules", "s01", level="medium"),
                match("host-rules", "s02", level="low"),
                match("host-rules", None, level="informational"),
            ],
            "packet-rules": [
                match("packet-rules", "s01", level="high", priority=1),
                match("packet-rules", "s02", level="low", priority=3),
                match("packet-rules", None, level="medium", priority=2),
            ],
        },
        {"host-rules": "sigma", "packet-rules": "suricata"},
        {"steps": [{"id": "s01"}, {"id": "s02"}, {"id": "s03"}]},
        12,
    )

    assert [(scale["id"], scale["order"], scale["counts_from"]) for scale in found["scales"]] == [
        ("sigma-level", "higher is more severe", "high"),
        ("suricata-priority", "lower is more severe", "1"),
    ]
    # Suricata's levels are its own priorities, the most severe first: 1, then 2, then 3.
    assert [(level["level"], level["counts"]) for level in found["scales"][1]["levels"]] == [
        ("1", True),
        ("2", False),
        ("3", False),
    ]
    assert found["steps"] == {
        # Priority 1 is the recording's "high", above Sigma's medium.
        "s01": {"scale": "suricata-priority", "level": "1"},
        # Sigma's low and priority 3 are the same word: the scale the defense names first has it.
        "s02": {"scale": "sigma-level", "level": "low"},
        "s03": None,
    }
    assert found["unit"] == "rule matches"


def test_a_defense_with_live_rules_and_a_rule_set_counts_each_on_its_own_scale_in_its_own_unit(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    text = small_spec_text()
    both = (
        "defenses:\n"
        "  - {id: both, name: The stock rules and the public Sigma rules, sensors: [wazuh-agent],\n"
        "     rules: [wazuh, sigma]}\n"
    )
    text = text[: text.index("  et-open:\n")] + both + text[text.index("networks:") :]
    rewrite(folder, lambda m: m["spec"].update(text=text))

    judged(folder, matching(monkeypatch, [("a program the test started", HIGH)]))

    view = json.loads((folder / recording.FILE).read_text())["defenses"][0]
    assert [(scale["id"], scale["unit"]) for scale in view["alert_cost"]["scales"]] == [
        ("wazuh-level", "alerts written"),
        ("sigma-level", "rule matches"),
    ]
    # Alerts the manager wrote and matches of rules that ran afterwards are not one kind of number, and
    # the defense ran neither only live nor only after the run: it says neither.
    assert "unit" not in view["alert_cost"] and "judged" not in view
    # s03 has a Wazuh alert at level 5, which is "low", and a Sigma match at high.
    assert view["alert_cost"]["steps"] == {
        "s01": {"scale": "wazuh-level", "level": "12"},
        "s03": {"scale": "sigma-level", "level": "high"},
    }


def turned_run(tmp_path: Path) -> Path:
    """The small run as a case: fail2ban on web stops the SSH door at its first step, the path turns to the
    shop's door, and both of its steps take effect."""

    document = range_spec.read(turned_spec_text())
    ssh, shop = document["path"]["routes"]
    full = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))["path"]["routes"]
    by_id = {step["id"]: step for step in full[0]["steps"]}
    ssh.update(title=full[0]["title"], plain=full[0]["plain"])
    # The SSH door had a second step planned, which the run never reached.
    ssh["steps"].append(by_id["s03"])
    shop.update(title=full[1]["title"], plain=full[1]["plain"])
    folder = small_run(
        tmp_path, [snoopy("web", T0 + 17.6, "step:t02", "uname -a", login="release-manager")], []
    )
    entry = {
        "account": "root",
        "technique": "T1110.004",
        "guid": "4f08197a-2a8a-472d-9589-cd2895ef22ad",
        "name": "SSH Credential Stuffing From Linux",
    }
    basis = "fail2ban had banned the attacker's address"

    def turn(manifest: dict) -> None:
        s01 = step_record(
            "s01",
            "attacker",
            T0,
            T0 + 1,
            to=["web"],
            **entry,
            happened="blocked",
            why=basis,
            exit_code=255,
            check={"result": "fail", "parts": []},
            block={
                "response": "fail2ban-sshd",
                "result": "pass",
                "basis": basis,
                "evidence": [{"target_host": "web"}],
                "at": "web",
            },
            turn={"outcome": "blocked", "to_step": "t01"},
        )
        t01 = step_record("t01", "attacker", T0 + 10, T0 + 12, to=["web"], **entry)
        t02 = step_record("t02", "web", T0 + 17.5, T0 + 17.7, account="release-manager")
        manifest["case"] = "ssh-fail2ban"
        manifest["spec"]["text"] = yaml.safe_dump(document, sort_keys=False)
        manifest["fail2ban"] = {
            "id": "fail2ban-sshd",
            "host": "web",
            "jail": {"maxretry": 5, "findtime_seconds": 600, "bantime_seconds": 600},
            "stock_configuration": True,
        }
        manifest["path"] = {
            "route": "ssh",
            "planned": ["s01", "t01", "t02"],
            "steps": [s01, t01, t02],
            "turns": [
                {
                    "from_step": "s01",
                    "outcome": "blocked",
                    "to_step": "t01",
                    "from_route": "ssh",
                    "to_route": "shop",
                }
            ],
            "goal": {"plain": "the system's name is written down", "after": "t02", "passed": True},
            "notes": [],
        }

    rewrite(folder, turn)
    return folder


def test_the_recording_says_its_case_its_stages_its_plan_its_guards_and_what_stopped_a_step(
    tmp_path: Path,
) -> None:
    folder = turned_run(tmp_path)

    scored(folder)
    made = json.loads((folder / recording.FILE).read_text())

    assert made["case"] == {
        "id": "ssh-fail2ban",
        "title": "The SSH door first, with fail2ban on web's SSH server",
        "plain": "The SSH door was tried first, with fail2ban on web's SSH server switched on.",
    }
    # The stages in the order they began: the route the run started on, then the one it turned to.
    assert made["stages"] == [
        {
            "id": "ssh",
            "title": "The SSH door",
            "plain": "Guess a password on web's SSH server, then work inward.",
        },
        {
            "id": "shop",
            "title": "The shop's door",
            "plain": "Open the shop's search page with a published tool, then work inward.",
        },
    ]
    assert made["guards"] == [
        {
            "id": "fail2ban-sshd",
            "name": "fail2ban on web's SSH server",
            "kind": "ban",
            "host": "web",
            "plain": "Bans an address for 10 minutes after 5 failed logins within 10 minutes. Stock settings.",
            "stock": True,
        }
    ]
    assert [(step["id"], step["stage"]) for step in made["steps"]] == [
        ("s01", "ssh"),
        ("t01", "shop"),
        ("t02", "shop"),
    ]
    # Every step the entered stages had planned, so the one with no entry in steps was never reached.
    assert made["plan"] == [
        {"id": "s01", "stage": "ssh", "title": "SSH Credential Stuffing From Linux"},
        {"id": "s03", "stage": "ssh", "title": "List OS Information"},
        {"id": "t01", "stage": "shop", "title": "SSH Credential Stuffing From Linux"},
        {"id": "t02", "stage": "shop", "title": "List OS Information"},
    ]
    assert [entry["id"] for entry in made["plan"] if entry["id"] not in {s["id"] for s in made["steps"]}] == [
        "s03"
    ]
    assert made["steps"][0]["stopped_by"] == {
        "guard": "fail2ban-sshd",
        "at": "web",
        "plain": "fail2ban had banned the attacker's address, and web refused the connection.",
    }
    assert all("stopped_by" not in step for step in made["steps"][1:])
    assert made["score"]["goal_reached"] is True and "goal_seconds" in made["score"]


def test_the_recording_takes_the_guards_and_their_costs_that_the_manifest_lists(tmp_path: Path) -> None:
    folder = turned_run(tmp_path)
    listed = {
        "id": "fail2ban-sshd",
        "name": "fail2ban on web's SSH server",
        "kind": "ban",
        "host": "web",
        "plain": "Bans an address for ten minutes after five failed logins within ten minutes.",
        "stock": True,
        "cost": {
            "plain": "5 of 23 ordinary SSH logins were refused.",
            "ordinary": [{"what": "SSH logins from the staff machine", "tried": 23, "refused": 5}],
        },
    }
    rewrite(folder, lambda m: m.update(guards=[{**listed, "engine detail": "not a recording's"}]))

    scored(folder)
    made = json.loads((folder / recording.FILE).read_text())

    assert made["guards"] == [listed]
    assert made["steps"][0]["stopped_by"]["guard"] == "fail2ban-sshd"


@pytest.mark.app_recording_interop
def test_app_accepts_a_recording_with_its_case_stages_plan_guards_stop_and_alert_counts(
    tmp_path: Path, monkeypatch
) -> None:
    folder = turned_run(tmp_path)
    with_rules(folder)
    # The one archive line of this run is t02's program start: the rule set matches it at a counting level.
    monkeypatch.setitem(PLACE, "t02's program start", 0)

    judged(folder, matching(monkeypatch, [("t02's program start", HIGH)]))
    made = json.loads((folder / recording.FILE).read_text())

    assert {"case", "stages", "guards", "plan"} <= set(made)
    assert [view["alert_cost"]["steps"]["t02"] for view in made["defenses"]] == [
        None,
        {"scale": "sigma-level", "level": "high"},
    ]
    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made


def test_range_score_names_the_case_of_a_folder_whose_run_was_given_none(tmp_path: Path) -> None:
    folder = small_run(tmp_path)

    assert engine.rescore(folder, case="Not a case") == 2
    assert engine.rescore(folder, case="ssh-open") == 0

    made = json.loads((folder / recording.FILE).read_text())
    assert made["case"]["id"] == "ssh-open"
    assert made["case"]["title"] == "small first, with no guard"
    assert made["guards"] == []


def test_without_the_rule_engine_a_defense_that_needs_it_is_not_judged_and_the_run_is_still_scored(
    tmp_path: Path,
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)

    manifest = judged(folder)

    stock, public, packets, ai_tools, ordered = manifest["score"]["defenses"]
    assert stock["judged"] is True and stock["outcomes"]["alerted"] == 1
    assert public == {
        "id": "sigma-public",
        "name": "Public Sigma rules on host logs",
        "sensors": ["wazuh-agent-web", "wazuh-agent-db", "wazuh-agent-build"],
        "rules": ["sigma"],
        "detectors": ["sigma"],
        "judged": False,
        "not judged": "its rule set sigma was not evaluated: no rule engine was given (--engine <path to Zircolite>)",
    }
    assert packets["id"] == "packets-et-open" and packets["judged"] is False
    assert "no Suricata image was given" in packets["not judged"]
    assert "its sensor packet-capture was unavailable" in packets["not judged"]
    assert ai_tools["id"] == "ai-tool-packs" and ai_tools["judged"] is False
    assert ai_tools["rules"] == [
        "aipt-sigma",
        "aipt-suricata",
        "agentic-sigma",
        "agentic-suricata",
    ]
    assert ordered["id"] == "ordered-credential" and ordered["judged"] is False
    assert ordered["rules"] == ["ordered-credential"]
    assert not (folder / "alerts.sigma.ecs.ndjson").exists()
    summary = (folder / "score.md").read_text()
    assert (
        "The defense `sigma-public` was not judged: its rule set sigma was not evaluated: no rule engine was given"
        in summary
    )
    assert "| not judged | not judged | not judged | not judged | not judged |" in summary
    # The recording holds only the defense that was judged.
    made = json.loads((folder / recording.FILE).read_text())
    assert [d["id"] for d in made["defenses"]] == ["wazuh-stock"]
    assert [d["id"] for d in made["network"]["detectors"]] == ["pinned"]
    assert {alert["detector"] for alert in made["alerts"]} == {"pinned"}
    assert any(
        note.startswith("The defense sigma-public of the spec is not in this recording")
        for note in made["notes"]
    )
    assert any(
        note.startswith("The defense packets-et-open of the spec is not in this recording")
        for note in made["notes"]
    )


def test_every_section_of_the_score_of_a_run_that_did_not_end_sealed_is_headed_not_a_result(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    reason = "the seal failed after the path: event watch"
    rewrite(folder, lambda m: m.update(result="invalid", exit_code=4, reason=reason))
    program = matching(monkeypatch, [("a program the test started", HIGH)])

    judged(folder, program)

    headings = [line for line in (folder / "score.md").read_text().splitlines() if line.startswith("### ")]
    assert [heading.split(": ")[0] for heading in headings] == [
        "### Path of range-one",
        "### Ordinary day of range-one",
        "### Rule set sigma of range-one",
        "### Rule set et-open of range-one",
        "### Rule set aipt-sigma of range-one",
        "### Rule set aipt-suricata of range-one",
        "### Rule set agentic-sigma of range-one",
        "### Rule set agentic-suricata of range-one",
        "### Rule set ordered-credential of range-one",
    ]
    assert all(": not a result, the run ended invalid (exit code 4)" in heading for heading in headings)


def test_a_rule_file_of_the_run_folder_that_is_not_the_one_the_run_fetched_is_named(
    tmp_path: Path, monkeypatch
) -> None:
    folder = small_run(tmp_path)
    with_rules(folder)
    program = matching(monkeypatch, [("a program the test started", HIGH)])
    rule = folder / "rules" / "sigma" / "rules" / "linux" / "process_creation" / "made_up_high.yml"
    rule.write_text("title: changed after the run\n")

    public = judged(folder, program)["score"]["defenses"][1]

    assert public["judged"] is False
    assert "rules/sigma/rules/linux/process_creation/made_up_high.yml has SHA-256 " in public["not judged"]
    assert not (folder / "alerts.sigma.ecs.ndjson").exists()


def test_a_spec_that_names_no_defense_has_the_one_its_agents_and_live_rules_make(tmp_path: Path) -> None:
    folder = small_run(tmp_path)
    rewrite(folder, lambda m: m["spec"].update(text=spec_text("")))

    manifest = judged(folder)

    (only,) = manifest["score"]["defenses"]
    assert (only["id"], only["detectors"], only["judged"]) == ("wazuh-stock", ["pinned"], True)
    assert manifest["score"]["defenses named"] is False and "rule sets" not in manifest["score"]
    # Its recording is as before: no defenses, and the manager's detector alone.
    made = json.loads((folder / recording.FILE).read_text())
    assert "defenses" not in made and [d["id"] for d in made["network"]["detectors"]] == ["pinned"]
    assert not any("defenses judged" in note for note in made["notes"])


def test_a_run_whose_manager_ran_raised_rules_never_calls_its_defense_stock(tmp_path: Path) -> None:
    folder = small_run(tmp_path)
    raised = wazuh.raised_rules(
        (RANGE_ONE.parents[1] / "rules" / "wazuh-raised" / "raised_rules.xml").read_bytes()
    )
    rewrite(folder, lambda m: m["defense"].update(raised_rules=raised))

    manifest = scored(folder)

    first = manifest["score"]["defenses"][0]
    assert (first["id"], first["name"]) == ("wazuh-raised", "Wazuh with 2 of its rules raised to level 12")
    assert [found["id"] for found in manifest["score"]["defenses"][1:]] == [
        "sigma-public",
        "packets-et-open",
        "ai-tool-packs",
        "ordered-credential",
    ]
    made = json.loads((folder / recording.FILE).read_text())
    assert made["defenses"][0]["id"] == "wazuh-raised"
    assert made["network"]["detectors"][0]["name"] == (
        "Wazuh 4.14.10 stock rules but for 2 raised to level 12 (31106, 31171) with the lab's decoder for "
        "snoopy, on manager"
    )
    but_for = "stock rules but for 2 raised to level 12 (31106, 31171)"
    written = (folder / "score.md").read_text()
    assert f"Wazuh 4.14.10 {but_for}, live" in written and f", the {but_for} raised these alerts" in written
    assert any(
        "The defense is the stock Wazuh rules but for 2 raised to level 12" in note for note in made["notes"]
    )
    assert "Wazuh with its stock rules" not in json.dumps(made) + written
    # The same run folder without the record is the stock defense again.
    rewrite(folder, lambda m: m["defense"].pop("raised_rules"))
    assert scored(folder)["score"]["defenses"][0]["id"] == "wazuh-stock"
    assert "but for" not in (folder / "score.md").read_text()


def _recording_of_two_defenses_that_run_raised_manager_rules(tmp_path: Path, monkeypatch) -> dict:
    """The recording of a run with raised rules whose spec has two defenses that run the manager's rules."""

    folder = small_run(tmp_path)
    with_rules(folder)
    text = small_spec_text()
    both = (
        "defenses:\n"
        "  - {id: wazuh-stock, name: Wazuh with its stock rules, sensors: [wazuh-agent], rules: [wazuh]}\n"
        "  - {id: both, name: The stock rules and the public Sigma rules, sensors: [wazuh-agent],\n"
        "     rules: [wazuh, sigma]}\n"
    )
    text = text[: text.index("  et-open:\n")] + both + text[text.index("networks:") :]
    raised = wazuh.raised_rules(
        (RANGE_ONE.parents[1] / "rules" / "wazuh-raised" / "raised_rules.xml").read_bytes()
    )

    def change(manifest: dict) -> None:
        manifest["spec"].update(text=text)
        manifest["defense"].update(raised_rules=raised)

    rewrite(folder, change)
    judged(folder, matching(monkeypatch, [("a program the test started", LOW)]))
    return json.loads((folder / recording.FILE).read_text())


def test_two_defenses_that_run_raised_manager_rules_are_recorded_under_two_ids(
    tmp_path: Path, monkeypatch
) -> None:
    made = _recording_of_two_defenses_that_run_raised_manager_rules(tmp_path, monkeypatch)

    assert [(defense["id"], defense["name"]) for defense in made["defenses"]] == [
        ("wazuh-raised", "Wazuh with 2 of its rules raised to level 12"),
        (
            "both",
            "The stock rules and the public Sigma rules, with 2 of the manager's rules raised to level 12",
        ),
    ]
    # Both ran the manager's rules, and each has its own verdict on every step.
    assert all("pinned" in defense["detectors"] for defense in made["defenses"])
    assert all(set(defense["steps"]) == {"s01", "s03"} for defense in made["defenses"])


@pytest.mark.app_recording_interop
def test_app_accepts_recording_of_two_defenses_that_run_raised_manager_rules(
    tmp_path: Path, monkeypatch
) -> None:
    made = _recording_of_two_defenses_that_run_raised_manager_rules(tmp_path, monkeypatch)
    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made


def test_a_run_made_before_its_spec_named_defenses_is_judged_by_those_of_another_spec(
    tmp_path: Path, monkeypatch, served
) -> None:
    folder = small_run(tmp_path / "run")
    rewrite(folder, lambda m: m["spec"].update(text=spec_text("")))
    # Another spec, with a rule set of its own and the lock beside it; its rules are fetched into
    # the run's folder as `range rules` does.
    other = tmp_path / "other.yaml"
    other.write_text(spec_text(MADE_UP_SET), encoding="utf-8")
    shutil.copyfile(RULE_SET / "made-up.lock", tmp_path / "made-up.lock")
    spec = range_spec.load(other)
    rulesets.fetch(spec, spec.rule_sets[0], folder, served())
    program = matching(monkeypatch, [("a program the test started", HIGH)])

    manifest = judged(folder, program, other)

    assert manifest["judged_by"]["file"] == "other.yaml" and manifest["judged_by"]["sha256"] == spec.sha256
    assert [(d["id"], d["judged"]) for d in manifest["score"]["defenses"]] == [
        ("wazuh-stock", True),
        ("made-up-rules", True),
    ]
    assert manifest["judged_by"]["rule_sets"]["made-up"]["commit"] == "b" * 40
    made = json.loads((folder / recording.FILE).read_text())
    assert [d["id"] for d in made["defenses"]] == ["wazuh-stock", "made-up-rules"]
    assert made["defenses"][1]["steps"]["s03"]["outcome"] == "alerted"
    assert any(
        note.startswith("The defenses are those of the spec other.yaml (SHA-256 ") for note in made["notes"]
    )
    # Scored again without it, the run has the one defense of its own spec once more.
    stale_matches = folder / "alerts.made-up.ecs.ndjson"
    stale_work = folder / "engine" / "made-up" / "left-by-the-other-judgment.txt"
    assert stale_matches.is_file()
    stale_work.parent.mkdir(parents=True, exist_ok=True)
    stale_work.write_text("not a result of the next judgment\n")
    assert [d["id"] for d in judged(folder)["score"]["defenses"]] == ["wazuh-stock"]
    assert not stale_matches.exists() and not (folder / "engine").exists()
    assert "judged_by" not in json.loads((folder / "manifest.json").read_text())


def test_a_run_judged_by_another_spec_keeps_the_rule_sets_it_fetched_itself(
    tmp_path: Path, monkeypatch, served
) -> None:
    folder = small_run(tmp_path / "run")
    with_rules(folder)
    other = tmp_path / "other.yaml"
    other.write_text(spec_text(MADE_UP_SET), encoding="utf-8")
    shutil.copyfile(RULE_SET / "made-up.lock", tmp_path / "made-up.lock")
    spec = range_spec.load(other)
    rulesets.fetch(spec, spec.rule_sets[0], folder, served())
    program = matching(monkeypatch, [("a program the test started", HIGH)])

    judged(folder, program, other)
    again = judged(folder, program)

    # Its own rule set is still checked against the hashes the run recorded when it fetched it.
    assert [(d["id"], d["judged"]) for d in again["score"]["defenses"]] == [
        ("wazuh-stock", True),
        ("sigma-public", True),
        ("packets-et-open", False),
        ("ai-tool-packs", False),
        ("ordered-credential", False),
    ]


def fetched_from(monkeypatch, served) -> None:
    """Have `range rules` fetch from the made-up repository the tests serve, not from a network."""

    fetch = rulesets.fetch
    monkeypatch.setattr(rulesets, "fetch", lambda spec, rule_set, out: fetch(spec, rule_set, out, served()))


def test_range_rules_reports_public_and_tracked_sources_from_the_spec(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    spec = range_spec.load(RANGE_ONE)

    def record(spec, rule_set, out):
        return rulesets.record(rule_set, rulesets.locked(spec, rule_set))

    monkeypatch.setattr(rulesets, "fetch", record)

    assert engine.rules(RANGE_ONE, tmp_path / "run") == engine.EXIT_OK

    said = capsys.readouterr().out.splitlines()
    assert len(said) == len(spec.rule_sets)
    for rule_set in spec.rule_sets:
        assert (
            sum(line.endswith(f"rule files of {rule_set.name}, {rulesets.source(rule_set)}") for line in said)
            == 1
        )


def test_range_rules_refuses_a_rule_set_of_the_name_of_one_the_run_fetched_itself(
    tmp_path: Path, monkeypatch, served, capsys
) -> None:
    folder = small_run(tmp_path / "run")
    with_rules(folder)
    # Another spec whose rule set has the name of the run's own, sigma, and another lock.
    other = tmp_path / "other.yaml"
    named = MADE_UP_SET.replace("made-up:", "sigma:").replace("rules: [made-up]", "rules: [sigma]")
    other.write_text(spec_text(named), encoding="utf-8")
    lock = (RULE_SET / "made-up.lock").read_text().replace("# made-up: ", "# sigma: ")
    (tmp_path / "made-up.lock").write_text(lock)
    fetched_from(monkeypatch, served)
    before = {path: path.read_bytes() for path in (folder / "rules").rglob("*") if path.is_file()}

    assert engine.rules(other, folder) == engine.EXIT_REFUSED

    assert "fetched a rule set sigma of its own into rules/sigma/" in capsys.readouterr().out
    assert {path: path.read_bytes() for path in (folder / "rules").rglob("*") if path.is_file()} == before
    # Scored again by its own spec, the run is judged by the rule set it fetched, as before.
    program = matching(monkeypatch, [("a program the test started", HIGH)])
    assert [(d["id"], d["judged"]) for d in judged(folder, program)["score"]["defenses"]] == [
        ("wazuh-stock", True),
        ("sigma-public", True),
        ("packets-et-open", False),
        ("ai-tool-packs", False),
        ("ordered-credential", False),
    ]


def test_range_rules_keeps_a_run_owned_rule_set_when_the_spec_has_the_same_lock(
    tmp_path: Path, monkeypatch, served
) -> None:
    folder = small_run(tmp_path / "run")
    other = tmp_path / "other.yaml"
    other.write_text(spec_text(MADE_UP_SET), encoding="utf-8")
    shutil.copyfile(RULE_SET / "made-up.lock", tmp_path / "made-up.lock")
    spec = range_spec.load(other)
    lock = rulesets.fetch(spec, spec.rule_sets[0], folder, served())["lock"]
    rewrite(folder, lambda manifest: manifest.update(rule_sets={"made-up": {"lock": lock}}))
    before = {path: path.read_bytes() for path in (folder / "rules" / "made-up").rglob("*") if path.is_file()}

    monkeypatch.setattr(
        rulesets,
        "fetch",
        lambda *args, **kwargs: pytest.fail("range rules fetched a rule set the run already owns"),
    )

    assert engine.rules(other, folder) == engine.EXIT_OK
    assert {
        path: path.read_bytes() for path in (folder / "rules" / "made-up").rglob("*") if path.is_file()
    } == before


def test_range_rules_leaves_in_a_rule_sets_folder_the_files_of_its_lock_and_no_others(
    tmp_path: Path, monkeypatch, served, capsys
) -> None:
    folder = small_run(tmp_path / "run")
    rewrite(folder, lambda m: m["spec"].update(text=spec_text("")))
    other = tmp_path / "other.yaml"
    other.write_text(spec_text(MADE_UP_SET), encoding="utf-8")
    shutil.copyfile(RULE_SET / "made-up.lock", tmp_path / "made-up.lock")
    # A rule file that a fetch of an earlier lock of the set left in its folder.
    left = folder / "rules" / "made-up" / "rules" / "linux" / "builtin" / "lnx_made_up_left_over.yml"
    left.parent.mkdir(parents=True)
    left.write_text("title: a rule of an earlier lock, made up for the tests\n")
    fetched_from(monkeypatch, served)

    assert engine.rules(other, folder) == engine.EXIT_OK

    assert capsys.readouterr().out == (
        f"{folder / 'rules/made-up'}: 9 rule files of made-up, example/rules@{'b' * 40}\n"
    )
    assert not left.exists()
    program = matching(monkeypatch, [("a program the test started", HIGH)])
    assert judged(folder, program, other)["score"]["defenses"][1]["judged"] is True


def test_the_rule_engine_judges_a_small_run_by_rules_made_up_for_the_tests(
    engine: Path, tmp_path: Path, served
) -> None:
    folder = small_run(tmp_path / "run")
    text = spec_text(MADE_UP_SET)
    spec = range_spec.parse(range_spec.read(text), text, RULE_SET)
    fetched = rulesets.fetch(spec, spec.rule_sets[0], folder, served())
    rewrite(folder, lambda m: (m["spec"].update(text=text), m.update(rule_sets={"made-up": fetched})))

    manifest = judged(folder, engine)

    stock, made_up = manifest["score"]["defenses"]
    found = manifest["score"]["rule sets"]["made-up"]
    # The small run has no line of an FTP server and none of a web server's access log: the two
    # rules for those were given nothing, and the engine did not load them.
    assert (found["rules"], found["loaded"]) == (8, 6)
    assert [group["not evaluated"] for group in found["groups"] if "not evaluated" in group] == [
        "the lab gives no lines for the service vsftpd",
        "the run holds no such event",
    ]
    # sshd's line on web from attacker's address holds the words the made-up rule for sshd looks for.
    assert [(rule["title"], rule["level"], rule["on"]) for rule in found["rules that matched"]] == [
        ("Made Up - A Word In A Line Of sshd", "high", {"s01 (web)": 1}),
        ("Made Up - System Name Asked", "low", {"s03 (web)": 1}),
        ("Made Up - File Written In Tmp", "medium", {"s03 (web)": 1}),
        ("Made Up - A Word In Any Line", "medium", {"s01 (web)": 1}),
    ]
    steps = {step["id"]: step for step in made_up["steps"]}
    assert (steps["s01"]["outcome"], steps["s03"]["outcome"]) == ("alerted", "seen")
    assert made_up["race"]["first_alert_seconds"] == pytest.approx(2.0, abs=0.002)
    assert stock["race"]["first_alert_seconds"] == pytest.approx(9.4, abs=0.002)
    assert made_up["ordinary"]["false alerts"] == 0
    made = json.loads((folder / recording.FILE).read_text())
    assert [d["id"] for d in made["defenses"]] == ["wazuh-stock", "made-up-rules"]
    assert made["defenses"][1]["score"]["first_alert_seconds"] == pytest.approx(2.0, abs=0.002)
    assert sum(1 for alert in made["alerts"] if alert["detector"] == "made-up") == 4


@pytest.mark.parametrize(
    ("counts", "kept"),
    [
        ({"web": 1857}, {"web": 300}),
        ({"web": 3, "build": 17}, {"web": 3, "build": 17}),
        # What a sensor with few events leaves of its share goes to the others.
        ({"web": 10, "capture": 5000}, {"web": 10, "capture": 290}),
        ({"web": 500, "build": 500, "capture": 500}, {"web": 100, "build": 100, "capture": 100}),
        ({}, {}),
    ],
)
def test_the_cut_of_a_step_with_many_events_gives_each_sensor_its_share(counts: dict, kept: dict) -> None:
    assert recording.shares(counts, 300) == kept


def test_a_step_with_more_events_than_the_recording_keeps_keeps_the_first_of_each_sensor_and_every_matched(
    tmp_path: Path,
) -> None:
    archive = [make() for make, _ in LINES.values()]
    named = dict(zip(LINES, archive, strict=True))
    # s01, from one sensor: 320 more failed logins on web from attacker's address.
    logins = [
        line(
            "web",
            T0 + 1 + number * 0.02,
            "/var/log/auth.log",
            f"sshd[11]: Invalid user admin{number} from 10.9.0.2 port {5000 + number}",
            data={"srcip": "10.9.0.2", "srcuser": f"admin{number}"},
        )
        for number in range(320)
    ]
    # s03, from two sensors: 278 more lines on web that name webadmin, then 40 lines on build, which s03
    # reaches, that name web's address.
    sessions = [
        line(
            "web",
            T0 + 20.06 + number * 0.01,
            "/var/log/auth.log",
            f"sshd[12]: Accepted password for webadmin from 10.9.0.9 port {6000 + number} ssh2",
            data={"dstuser": "webadmin"},
        )
        for number in range(278)
    ]
    banners = [
        line(
            "build",
            T0 + 23 + number * 0.01,
            "/var/log/auth.log",
            f"sshd[51]: banner exchange: Connection from 10.9.1.2 port {7000 + number}: invalid format",
        )
        for number in range(40)
    ]
    alerts = [
        alert_on(
            named["webadmin's login"], "40112", 12, "Multiple authentication failures followed by a success."
        ),
        # The last of s01's events, beyond its cut, matched a rule.
        alert_on(logins[-1], "5710", 5, "sshd: Attempt to login using a non-existent user"),
    ]
    folder = small_run(tmp_path, archive + logins + sessions + banners, alerts)
    rewrite(folder, lambda m: m["path"]["steps"][1].update(to=["build"]))

    scored(folder)

    made = json.loads((folder / recording.FILE).read_text())
    tied = [d for d in ecs_lines(folder, score.EVENTS_FILE) if d["labels"]["origin"] == "step"]

    def times(step: str, host: str) -> list[str]:
        return sorted(
            d["@timestamp"] for d in tied if d["labels"]["step_id"] == step and d["host"]["name"] == host
        )

    def kept(step: str, host: str) -> list[str]:
        return sorted(e["time"] for e in made["events"] if e["step"] == step and e["host"] == host)

    steps = {step["id"]: step["visibility"] for step in made["steps"]}
    # s01: the first 300 of its 322 events in time order, and the two beyond them that a rule matched.
    assert (steps["s01"]["events"], steps["s01"]["kept"]) == (322, 302)
    assert kept("s01", "web") == times("s01", "web")[:300] + times("s01", "web")[-2:]
    # s03: 300 of its 320, shared by sensor. build's 40 leave the rest of their half to web, whose first
    # 260 are kept, though all of web's come before build's.
    assert (steps["s03"]["events"], steps["s03"]["kept"]) == (320, 300)
    assert kept("s03", "build") == times("s03", "build")
    assert kept("s03", "web") == times("s03", "web")[:260]


def stopped_ssh_denial(
    tmp_path: Path, step: str, account: str, exit_code: int
) -> tuple[dict, Path, dict, score.Stretch]:
    moment = T0 + 0.2
    denial = line(
        "web",
        moment,
        "/var/log/auth.log",
        f"sshd[77]: Failed password for {account} from 10.9.0.2 port 4002 ssh2",
    )
    raw = tmp_path / "raw" / "hosts" / "web" / "var" / "log" / "auth.log"
    raw.parent.mkdir(parents=True)
    raw.write_text(denial["full_log"] + "\n", encoding="utf-8")
    stopped = {
        "id": step,
        "started": iso(T0),
        "time_source": "daemon",
        "happened": "blocked",
        "block": {
            "response": range_spec.SSH_ACCOUNT_RESPONSE,
            "result": "pass",
            "evidence": [
                {
                    "kind": "ssh-password-denied",
                    "step": step,
                    "source": "attacker",
                    "target": "web",
                    "account": account,
                    "source_ip": "10.9.0.2",
                    "exit_code": exit_code,
                    "auth": {
                        "time": iso(moment),
                        "raw": {"host": "web", "path": "/var/log/auth.log", "line": 1},
                    },
                }
            ],
        },
    }
    return denial, raw, stopped, score.Stretch(step, "attacker", ("web",), T0, T0 + 0.5)


@pytest.mark.parametrize(
    ("step", "account", "exit_code"),
    [("s02", "webadmin", 255), ("t03", "release-manager", 255)],
)
def test_a_stopped_ssh_step_uses_its_exact_retained_denial_as_a_clock_anchor(
    tmp_path: Path, step: str, account: str, exit_code: int
) -> None:
    denial, raw, stopped, window = stopped_ssh_denial(tmp_path, step, account, exit_code)
    found = [(None, None, None, None)]

    checked = score.clock([window], [denial], found, [stopped], tmp_path)
    assert checked["agree"] is True
    assert checked["program starts checked"] == 0
    assert checked["response auth lines checked"] == 1
    assert checked["response auth lines outside their step"] == 0

    denial["predecoder"]["timestamp"] = iso(T0 + 2)
    late = score.clock([window], [denial], found, [stopped], tmp_path)
    assert late["agree"] is False
    assert late["response auth lines without exact raw and archive match"] == 1
    denial["predecoder"]["timestamp"] = iso(T0 + 0.2)

    raw.write_text(denial["full_log"].replace(account, "somebody") + "\n", encoding="utf-8")
    changed = score.clock([window], [denial], found, [stopped], tmp_path)
    assert changed["agree"] is False
    assert changed["response auth lines without exact raw and archive match"] == 1

    no_proof = score.clock([window], [denial], found, [{**stopped, "block": {}}], tmp_path)
    assert no_proof["agree"] is False


@pytest.mark.parametrize(
    ("step", "account", "exit_code"),
    [
        ("s02", "webadmin", 5),
        ("s02", "release-manager", 255),
        ("t03", "release-manager", 5),
        ("t03", "webadmin", 5),
    ],
)
def test_other_stopped_ssh_step_account_and_exit_combinations_are_not_clock_anchors(
    tmp_path: Path, step: str, account: str, exit_code: int
) -> None:
    denial, _, stopped, window = stopped_ssh_denial(tmp_path, step, account, exit_code)

    checked = score.clock([window], [denial], [(None, None, None, None)], [stopped], tmp_path)

    assert checked["agree"] is False
    assert checked["response auth lines checked"] == 0
    assert checked["response auth lines without exact raw and archive match"] == 1


def test_a_guessing_step_that_fail2ban_stopped_uses_its_named_refused_login_as_a_clock_anchor(
    tmp_path: Path,
) -> None:
    moment = T0 + 0.2
    refused = line(
        "web",
        moment,
        "/var/log/auth.log",
        "sshd[947]: Failed password for invalid user ADMN from 10.9.0.2 port 49006 ssh2",
    )
    raw = tmp_path / "raw" / "hosts" / "web" / "var" / "log" / "auth.log"
    raw.parent.mkdir(parents=True)
    raw.write_text(refused["full_log"] + "\n", encoding="utf-8")
    effect = {
        "schema": "bluefire.fail2ban-effect/1",
        "step": "s01",
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": "10.9.0.2",
        "ssh_denial": {
            "phase": "step",
            "refused_connections": 290,
            "failed_login": {
                "time": iso(moment),
                "raw": {"host": "web", "path": "/var/log/auth.log", "line": 1},
            },
        },
    }
    stopped = {
        "id": "s01",
        "started": iso(T0),
        "time_source": "daemon",
        "happened": "blocked",
        "block": {
            "response": range_spec.FAIL2BAN_RESPONSE,
            "at": "web",
            "result": "pass",
            "evidence": [effect],
        },
    }
    window = score.Stretch("s01", "attacker", ("web",), T0, T0 + 300)
    found = [(None, None, None, None)]

    checked = score.clock([window], [refused], found, [stopped], tmp_path)

    assert checked["agree"] is True
    assert checked["response auth lines checked"] == 1
    # A later SSH hop that fail2ban refused leaves no line on web: it neither helps nor harms the check.
    hop = {
        **stopped,
        "id": "t02",
        "block": {**stopped["block"], "evidence": [{"step": "t02", "ssh_denial": {}}]},
    }
    both = score.clock([window], [refused], found, [stopped, hop], tmp_path)
    assert both["agree"] is True and both["response auth lines checked"] == 1
    alone = score.clock([window], [refused], found, [hop], tmp_path)
    assert alone["agree"] is False and alone["response auth lines without exact raw and archive match"] == 0
    # The named line outside the step's own time, or changed in the copied log, is no agreement.
    early = score.Stretch("s01", "attacker", ("web",), T0 + 1, T0 + 300)
    assert score.clock([early], [refused], found, [stopped], tmp_path)["agree"] is False
    raw.write_text(refused["full_log"].replace("10.9.0.2", "10.9.0.3") + "\n", encoding="utf-8")
    assert score.clock([window], [refused], found, [stopped], tmp_path)["agree"] is False
