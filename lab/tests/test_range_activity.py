"""The ordinary activity of a range: what its loader refuses, its schedule, what it bakes in, and its counts."""

import copy
import json
import math
import re
import shutil
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from bluefire_lab.range import activity, build, engine
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
FIXTURES = Path(__file__).parent / "fixtures" / "range" / "activity"


def document() -> dict:
    return range_spec.read(RANGE_ONE.read_text())


def loaded(changed: dict | None = None) -> range_spec.Spec:
    data = changed if changed is not None else document()
    return range_spec.parse(data, "", RANGE_ONE.parent)


def with_job(**job) -> dict:
    data = document()
    data["activity"]["jobs"] = [job]
    return data


def refused(data: dict) -> str:
    with pytest.raises(range_spec.SpecError) as error:
        loaded(data)
    return str(error.value)


CRON = {"name": "tidy", "host": "web", "account": "www-data", "every": 60, "do": "cron", "run": "true"}


def named_path() -> dict:
    return {
        "start": {"host": "attacker"},
        "default_route": "ssh",
        "routes": [
            {
                "name": "ssh",
                "steps": [{"host": "web", "account": "webadmin"}],
            },
            {
                "name": "shop",
                "steps": [
                    {
                        "host": "web",
                        "account": "release-manager",
                        "args": {"domain": "deploy@build"},
                    }
                ],
            },
        ],
    }


def test_path_uses_collects_step_and_argument_accounts_from_every_named_route() -> None:
    spec = loaded()

    accounts, sources = activity.path_uses(named_path(), spec.hosts)

    assert accounts == {
        ("web", "webadmin"),
        ("web", "release-manager"),
        ("build", "deploy"),
    }
    assert "attacker" in sources


@pytest.mark.parametrize(
    ("host", "account"),
    [
        ("web", "webadmin"),
        ("web", "release-manager"),
        ("build", "deploy"),
    ],
)
def test_an_account_from_either_named_route_is_refused_for_ordinary_activity(host: str, account: str) -> None:
    spec = loaded()
    hosts = spec.hosts.copy()
    hosts["web"] = replace(
        hosts["web"],
        accounts=hosts["web"].accounts + (range_spec.Account("release-manager", "/bin/bash"),),
    )
    ordinary = {
        "seed": 1,
        "warmup_seconds": 0,
        "tail_seconds": 0,
        "jobs": [{**CRON, "host": host, "account": account}],
    }

    with pytest.raises(range_spec.SpecError) as error:
        activity.parse(ordinary, hosts, named_path(), spec.watch)

    assert f"uses the account {account} on {host}, which the path uses" in str(error.value)


def test_path_uses_refuses_a_malformed_named_route_wrapper() -> None:
    with pytest.raises(
        range_spec.SpecError,
        match="path.routes must be a non-empty list of named routes",
    ):
        activity.path_uses(
            {"default_route": "ssh", "routes": {}},
            loaded().hosts,
        )


def test_range_one_has_the_busier_jobs_on_accounts_the_path_does_not_use() -> None:
    jobs = loaded().activity.jobs

    assert [(j.name, j.host, j.account, j.do) for j in jobs] == [
        ("browse", "client", "ops", "http"),
        ("admin", "client", "ops", "ssh"),
        ("mistyped-admin", "client", "ops", "ssh"),
        ("cache", "web", "www-data", "cron"),
        ("build", "build", "ci", "cron"),
        ("monitor", "build", "monitor", "monitor"),
        ("offsite-backup", "web", "shoparchive", "upload"),
        ("staff1-login", "client", "staff1", "ssh"),
        ("staff2-login", "client", "staff2", "ssh"),
        ("staff3-login", "client", "staff3", "ssh"),
        ("backup", "db", "root", "cron"),
    ]
    assert [j.acts_on for j in jobs] == [
        "web",
        "web",
        "web",
        "web",
        "build",
        "build",
        "web",
        "web",
        "web",
        "web",
        "db",
    ]
    assert next(job for job in jobs if job.name == "monitor").network_targets == ("web", "db")
    assert next(job for job in jobs if job.name == "offsite-backup").network_targets == ("inet",)


@pytest.mark.parametrize(
    ("job", "reason"),
    [
        ({**CRON, "account": "webadmin"}, "uses the account webadmin on web, which the path uses"),
        # deploy is named only in a step's arguments (domain: deploy@build).
        (
            {**CRON, "host": "build", "account": "deploy"},
            "uses the account deploy on build, which the path uses",
        ),
        (
            {
                "name": "peek",
                "host": "client",
                "account": "ops",
                "every": 60,
                "do": "ssh",
                "target": "webadmin@web",
                "run": "true",
            },
            "uses the account webadmin on web, which the path uses",
        ),
        ({**CRON, "host": "attacker", "account": "root"}, "whose address the path comes from"),
        (
            {
                "name": "look",
                "host": "client",
                "account": "ops",
                "every": 5,
                "do": "http",
                "target": "attacker",
                "paths": ["/"],
            },
            "reaches attacker, whose address the path comes from",
        ),
        ({**CRON, "do": "ftp"}, "do must be one of http, ssh, cron"),
        ({**CRON, "account": "nobody"}, "'nobody' is not an account of host web"),
        ({**CRON, "every": 90}, "every must be whole minutes"),
        ({**CRON, "every": [120, 60]}, "120 is more than 60"),
        ({**CRON, "host": "client", "account": "ops"}, "host client does not run cron"),
        ({**CRON, "host": "manager"}, "not built from base"),
        ({**CRON, "run": "true\nfalse"}, "run must be a command on one line"),
        ({**CRON, "paths": ["/"]}, "a job that does cron takes no paths"),
        ({**CRON, "writes": ["tmp/x"]}, "writes must list absolute paths"),
        (
            {
                "name": "look",
                "host": "inet",
                "account": "root",
                "every": 5,
                "do": "http",
                "target": "web",
                "paths": ["/"],
            },
            "host inet needs the package curl",
        ),
        (
            {
                "name": "look",
                "host": "client",
                "account": "ops",
                "every": 5,
                "do": "http",
                "target": "inet",
                "paths": ["/"],
            },
            "target inet runs no nginx",
        ),
        (
            {
                "name": "look",
                "host": "client",
                "account": "ops",
                "every": 5,
                "do": "http",
                "target": "web",
                "paths": ["no-slash"],
            },
            "paths must list paths of the web server",
        ),
    ],
)
def test_the_loader_refuses_a_job_that_cannot_run_or_could_be_taken_for_the_path(
    job: dict, reason: str
) -> None:
    assert reason in refused(with_job(**job))


def test_a_job_whose_runs_no_agent_would_see_is_refused() -> None:
    data = with_job(**CRON)
    data["hosts"]["web"]["agent"] = False
    del data["hosts"]["web"]["watch"]

    assert "acts on web, which has no agent" in refused(data)


def test_an_account_the_path_uses_is_refused_by_its_name_on_any_host() -> None:
    # deploy is the path's account on build; here db has an account of that name too.
    data = with_job(**{**CRON, "host": "db", "account": "deploy"})
    data["hosts"]["db"]["accounts"] = [{"name": "deploy", "shell": "/bin/bash"}]

    assert "uses the account deploy on db, which the path uses" in refused(data)


def test_an_ssh_job_needs_a_known_hosts_entry_for_its_target() -> None:
    data = with_job(
        name="peek", host="client", account="ops", every=60, do="ssh", target="ops@web", run="true"
    )
    del data["hosts"]["client"]["known_hosts"]

    assert "ops on client has no known_hosts entry for web" in refused(data)


def test_an_http_job_whose_access_log_no_agent_collects_is_refused() -> None:
    data = with_job(name="look", host="client", account="ops", every=5, do="http", target="web", paths=["/"])
    logs = data["hosts"]["web"]["watch"]["logs"]
    data["hosts"]["web"]["watch"]["logs"] = [
        log for log in logs if log["path"] != "/var/log/nginx/access.log"
    ]

    assert "/var/log/nginx/access.log on web, which no agent collects" in refused(data)


def test_an_ssh_job_needs_a_key_the_target_accepts() -> None:
    data = with_job(
        name="peek", host="client", account="ops", every=60, do="ssh", target="ops@web", run="true"
    )
    data["hosts"]["web"]["keys"] = [k for k in data["hosts"]["web"]["keys"] if k["name"] != "ops"]

    assert "ops on client holds no key that ops@web accepts" in refused(data)


def test_an_ssh_job_logs_in_with_the_accepted_key_only_whatever_its_file_is_called() -> None:
    data = with_job(
        name="peek", host="client", account="ops", every=60, do="ssh", target="ops@web", run="true"
    )
    key = next(entry for entry in data["hosts"]["client"]["keys"] if entry["name"] == "ops")
    key["file"] = "ops-key"
    loop = activity.loop_script(loaded(data).activity, "client")

    (once,) = [line for line in loop.splitlines() if line.startswith("  once() {")]
    file = f"{range_spec.home('ops')}/.ssh/ops-key"
    assert f" -o IdentitiesOnly=yes -i {file} ops@web " in once


def test_two_jobs_of_one_name_are_refused() -> None:
    data = document()
    data["activity"]["jobs"] = [CRON, {**CRON, "host": "db", "account": "root"}]

    assert "lists the job tidy twice" in refused(data)


LOOK = {"name": "look", "host": "client", "account": "ops", "every": 5, "do": "http", "target": "web"}
PEEK = {"name": "peek", "host": "client", "account": "ops", "every": 60, "do": "ssh", "run": "true"}


@pytest.mark.parametrize(
    ("jobs", "reason"),
    [
        (
            [{**LOOK, "paths": ["/", "/cart"]}, {**LOOK, "name": "shop", "paths": ["/cart"]}],
            "jobs look and shop both fetch /cart of web from client",
        ),
        (
            [{**PEEK, "target": "ops@web"}, {**PEEK, "name": "check", "target": "ops@web"}],
            "jobs peek and check both log in as ops on web from client",
        ),
        (
            [{**CRON, "writes": ["/tmp/shop-*"]}, {**CRON, "name": "sweep", "writes": ["/tmp/*.json"]}],
            "jobs tidy and sweep both write files of /tmp/shop-* and /tmp/*.json on web",
        ),
    ],
)
def test_two_jobs_whose_lines_cannot_be_told_apart_are_refused(jobs: list, reason: str) -> None:
    data = document()
    data["activity"]["jobs"] = jobs

    assert reason in refused(data)


def counted_on_the_excerpts(jobs: list) -> dict:
    """Range one's activity with `jobs` in place of its own, counted on the trimmed logs of a run."""

    record = json.loads((FIXTURES / "window.json").read_text())
    data = document()
    data["activity"]["jobs"] = jobs
    logs = {
        ("web", "/var/log/nginx/access.log"): excerpt("web-nginx-access.txt"),
        ("web", "/var/log/auth.log"): excerpt("web-auth.txt"),
        ("web", "/var/log/snoopy.log"): excerpt("web-snoopy.txt"),
        ("db", "/var/log/snoopy.log"): excerpt("db-snoopy.txt"),
    }
    events = [json.loads(line) for line in excerpt("archive.ndjson")]
    return activity.count(
        loaded(data).activity, logs, events, record["addresses"], record["go"], record["stop"]
    )


def test_two_http_jobs_to_one_server_are_counted_by_their_own_paths() -> None:
    # In the trimmed window client fetched /, /?item=1, /?item=2, /?item=3, /cart, /missing and / again.
    pages = {**LOOK, "name": "pages", "paths": ["/", "/?item=1", "/?item=2", "/?item=3"]}
    errors = {**LOOK, "name": "errors", "paths": ["/cart", "/missing"]}
    other = {**LOOK, "name": "other", "paths": ["/other-only"]}

    counted = counted_on_the_excerpts([other, pages, errors])

    assert {name: entry["runs"] for name, entry in counted.items()} == {"other": 0, "pages": 5, "errors": 2}
    assert {name: entry["archived runs"] for name, entry in counted.items()} == {
        "other": 0,
        "pages": 5,
        "errors": 2,
    }
    assert counted["other"]["archive events"] == 0
    summary = activity.summary({"range": "range-one", "activity": {"jobs": counted, "schedule": {}}})
    assert summary.startswith("### Ordinary activity of range-one: NOT every job ran")


def test_two_cron_jobs_of_one_account_are_counted_by_their_tags() -> None:
    jobs = document()["activity"]["jobs"]
    cache = next(job for job in jobs if job["name"] == "cache")

    counted = counted_on_the_excerpts([{**cache, "name": "again", "writes": []}, cache])

    assert counted["cache"]["runs"] == 1
    assert counted["again"]["runs"] == 0
    assert counted["again"]["archive events"] == 0


def test_a_job_that_runs_as_the_account_an_ssh_job_logs_in_as_is_refused() -> None:
    # admin logs in to ops@web. A cron job on web as ops would leave PAM, sudo and cron lines that
    # name ops and no job, so they could not be told from admin's.
    jobs = document()["activity"]["jobs"]
    admin = next(job for job in jobs if job["name"] == "admin")
    data = document()
    data["activity"]["jobs"] = [admin, {**CRON, "account": "ops"}]

    assert "jobs admin and tidy both act as ops on web" in refused(data)

    # The same cron job as another account of web is told apart by that account, and loads.
    data["activity"]["jobs"] = [admin, CRON]
    assert [job.name for job in loaded(data).activity.jobs] == ["admin", "tidy"]


def test_the_same_seed_gives_the_same_waits_and_another_seed_others() -> None:
    first = loaded().activity
    again = loaded().activity
    data = document()
    data["activity"]["seed"] = 2
    other = loaded(data).activity

    for job in first.jobs:
        assert activity.waits(first, job) == activity.waits(again, job)
    browse, admin = first.jobs[0], first.jobs[1]
    assert activity.waits(first, browse) != activity.waits(other, other.jobs[0])
    assert activity.waits(first, admin) != activity.waits(other, other.jobs[1])


def test_every_wait_is_inside_its_range_and_the_waits_cover_an_hour() -> None:
    spec = loaded().activity

    for job in spec.jobs:
        waits = activity.waits(spec, job)
        low, high = job.every
        assert all(low <= wait <= high for wait in waits), job.name
        assert sum(waits) >= activity.HORIZON
        if job.do == "cron":
            assert all(wait % 60 == 0 for wait in waits)
    browse = activity.waits(spec, spec.jobs[0])
    assert len(set(browse)) == 11  # every whole second from 5 to 15 is drawn in an hour


def small_activity() -> range_spec.Spec:
    data = document()
    data["activity"] = {
        "seed": 7,
        "warmup_seconds": 0,
        "tail_seconds": 0,
        "jobs": [
            {
                "name": "look",
                "host": "client",
                "account": "ops",
                "every": [2, 3],
                "do": "http",
                "target": "web",
                "paths": ["/", "/?item=1"],
            },
            {
                "name": "tidy",
                "host": "web",
                "account": "www-data",
                "every": [60, 120],
                "do": "cron",
                "run": "php /var/www/app/cron.php",
                "writes": ["/tmp/shop-cache-*.json"],
            },
        ],
    }
    return loaded(data)


def test_a_cron_job_is_gated_on_the_go_tagged_and_run_as_its_account() -> None:
    spec = small_activity()
    files = activity.files(spec.activity, "web")

    entry = files["files/web/cron-tidy"].decode().splitlines()
    assert "BLUEFIRE_TAG=job:tidy" in entry
    assert (
        entry[-1]
        == "* * * * * www-data test -e /run/bluefire/go || exit 0; exec /usr/local/lib/bluefire/job-tidy"
    )
    script = files["files/web/job-tidy"].decode().splitlines()
    commands = [line for line in script if not line.startswith("#")]
    assert commands[0] == "test -e /run/bluefire/go || exit 0"
    assert commands[1] == "export BLUEFIRE_TAG=job:tidy"
    assert commands[-1] == "/bin/bash -c 'php /var/www/app/cron.php' > /run/bluefire/job-tidy/output 2>&1"
    lines = activity.dockerfile_lines(spec.activity, "web")
    assert "COPY --chmod=0644 files/web/cron-tidy /etc/cron.d/bluefire-tidy" in lines
    assert "install -d -o www-data -g www-data -m 0700 /run/bluefire/job-tidy" in build.start_script(
        spec, "web"
    )


def test_the_loop_script_runs_each_job_as_its_account_once_the_go_is_there() -> None:
    spec = small_activity()
    loop = activity.files(spec.activity, "client")["files/client/activity"].decode()

    assert "  export BLUEFIRE_TAG=job:look" in loop.splitlines()
    assert "  test -e /run/bluefire/go || { nap 1; continue; }" in loop.splitlines()
    assert "paths=(/ '/?item=1')" in loop
    start = build.start_script(spec, "client").splitlines()
    assert "su -s /bin/bash -c '/usr/local/lib/bluefire/activity look' ops > /dev/null 2>&1 &" in start
    assert start[-1] == "exec sleep infinity"
    # A host without a loop job gets no loop script.
    assert "files/web/activity" not in activity.files(spec.activity, "web")


def minute() -> int:
    return int(
        subprocess.run(["bash", "-c", "echo $((EPOCHSECONDS / 60))"], capture_output=True, text=True).stdout
    )


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_a_cron_jobs_script_runs_once_when_due_and_waits_its_minutes(tmp_path: Path) -> None:
    spec = small_activity()
    job = spec.activity.jobs[1]
    script = activity.cron_script(spec.activity, job)
    # The same script with its paths moved into a folder of the test, and the job's run made harmless.
    script = script.replace(activity.GO, str(tmp_path / "go")).replace(activity.STATE, str(tmp_path))
    script = script.replace("'php /var/www/app/cron.php'", "'echo ran'")
    (tmp_path / "job-tidy").mkdir()
    path = tmp_path / "job"
    path.write_text(script)

    def started() -> str:
        subprocess.run(["bash", str(path)], check=True)
        state = tmp_path / "job-tidy" / "state"
        return state.read_text() if state.exists() else ""

    assert started() == ""  # no go: nothing runs
    assert not (tmp_path / "job-tidy" / "output").exists()
    (tmp_path / "go").touch()
    before = minute()
    first = started()
    after = minute()
    assert (tmp_path / "job-tidy" / "output").read_text() == "ran\n"
    runs, due = (int(value) for value in first.split())
    assert runs == 1
    assert due - activity.waits(spec.activity, job)[0] // 60 in (before, after)
    if minute() < due:
        assert started() == first  # not due again before its wait is over


def excerpt(name: str) -> list[str]:
    return (FIXTURES / name).read_text().splitlines()


def test_runs_and_archive_events_are_counted_per_job_from_a_runs_trimmed_logs() -> None:
    # A run of range one, trimmed to each host's go and 70 s after it, which stands in for its stop:
    # browse's first seven pages, admin's first login, and the first runs of cache and backup. The
    # expected counts were made by plain filters apart from the lab's code. build is left out.
    record = json.loads((FIXTURES / "window.json").read_text())
    spec = loaded(selected_jobs("browse", "admin", "cache", "build", "backup")).activity
    logs = {
        ("web", "/var/log/nginx/access.log"): excerpt("web-nginx-access.txt"),
        ("web", "/var/log/auth.log"): excerpt("web-auth.txt"),
        ("web", "/var/log/snoopy.log"): excerpt("web-snoopy.txt"),
        ("db", "/var/log/snoopy.log"): excerpt("db-snoopy.txt"),
    }
    events = [json.loads(line) for line in excerpt("archive.ndjson")]

    counted = activity.count(spec, logs, events, record["addresses"], record["go"], record["stop"])

    expected_sources = copy.deepcopy(record["sources"])
    # sshd's login line names ops in its text; its line of the login's end ("Disconnected from user ops
    # <address> port <port>") names it only as the decoder takes it out.
    expected_sources["admin"] = {
        "/var/log/auth.log, by address and account": 2,
        "/var/log/auth.log, by account": 4,
        "snoopy, by address and account": 1,
        "snoopy, by tag": 4,
        "/var/log/auth.log, by the sudo session it closes": 1,
    }
    assert {name: entry["runs"] for name, entry in counted.items()} == record["runs"]
    assert {name: entry["archived runs"] for name, entry in counted.items()} == record["archived runs"]
    assert {name: entry["archive events by source"] for name, entry in counted.items()} == expected_sources
    sessions = {
        name: entry["cron sessions of the account"]
        for name, entry in counted.items()
        if "cron sessions of the account" in entry
    }
    assert sessions == record["cron sessions of the account"]


def test_cron_sessions_and_a_minutes_start_of_the_script_are_not_taken_for_a_run_that_was_seen() -> None:
    # Root's stock /etc/crontab on db opens the same session lines as backup's entry, and cron starts
    # backup's script each minute, also when backup is not due.
    spec = loaded().activity
    stamp = "2026-11-23T23:17:01.000000+00:00"
    session = {
        "agent": {"name": "db"},
        "location": "/var/log/auth.log",
        "full_log": f"{stamp} db CRON[700]: pam_unix(cron:session): session opened for user root",
        "predecoder": {"timestamp": stamp},
    }
    script = {
        "agent": {"name": "db"},
        "location": "/var/log/snoopy.log",
        "full_log": f"{stamp} db snoopy[702]: [login:root ssh:((undefined)) sid:702 uid:0 euid:0 cwd:/root "
        "tag:job:backup]: /usr/local/lib/bluefire/job-backup",
        "predecoder": {"timestamp": stamp},
        "data": {"tag": "job:backup", "command": "/usr/local/lib/bluefire/job-backup"},
    }
    go, stop = {"db": 1795475000.0}, {"db": 1795480000.0}  # 23:03:20 to 00:26:40, around the lines

    counted = activity.count(spec, {("db", "/var/log/snoopy.log"): []}, [session, script], {}, go, stop)

    assert counted["backup"]["cron sessions of the account"] == 1
    assert counted["backup"]["archive events by source"] == {"snoopy, by tag": 1}
    assert counted["backup"]["archived runs"] == 0
    summary = activity.summary({"range": "range-one", "activity": {"jobs": counted, "schedule": {}}})
    assert summary.startswith("### Ordinary activity of range-one: NOT every job ran")


def a_page(written: str, received: str) -> dict:
    """An archived nginx line of a page client fetched at `written`, which the manager received at `received`."""

    return {
        "timestamp": f"2026-11-24T09:18:{received}+0000",
        "agent": {"name": "web"},
        "full_log": f'172.18.0.3 - - [24/Nov/2026:09:18:{written} +0000] "GET / HTTP/1.1" 200 251 "-" "curl/8.5.0"',
        "data": {"protocol": "GET", "srcip": "172.18.0.3", "id": "200", "url": "/"},
        "location": "/var/log/nginx/access.log",
    }


def test_a_line_is_sorted_to_a_job_by_its_own_time_not_by_when_the_manager_received_it() -> None:
    # The engine's plant check fetched a page 1.9 s before the go, and the manager received the line
    # after the go. browse's first page in the second of the go counts, as `runs` counts it.
    spec = loaded().activity
    go = {host: 1795511935.880936 for host in spec.hosts}  # 2026-11-24T09:18:55.88
    plant_check, first_page = a_page("54", "56.314"), a_page("55", "56.402")

    found = activity.attribute(spec, [plant_check, first_page], {"client": ["172.18.0.3"]}, go, {})

    assert found == {1: ("browse", "/var/log/nginx/access.log, by address")}


def test_the_go_starts_a_new_second_so_that_nothing_the_engine_did_before_it_shares_its_second(
    tmp_path: Path,
) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    run.containers = {host: host[0] * 64 for host in run.spec.hosts}
    # The containers share the clock of the machine the engine runs on.
    run.execute = lambda identifier, script, timeout, tag="": subprocess.CompletedProcess(
        [], 0, f"{time.time():.6f}", ""
    )

    before = time.time()
    run.activity_go()

    go = run.manifest["activity"]["go"]
    assert set(go) == set(run.spec.activity.hosts)
    assert math.floor(min(go.values())) > math.floor(before)
    assert min(go.values()) - before < 1.5


def test_the_tail_waits_for_the_scheduled_monitor_to_finish_before_stopping(tmp_path: Path) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    run.containers = {host: host[0] * 64 for host in run.spec.hosts}
    run.manifest["activity"]["go"] = {host: 100.0 for host in run.spec.activity.hosts}
    complete = "\n".join(monitor_scan_proof("200", "200")) + "\n"
    outputs = iter(["", complete])
    calls = []

    def execute(identifier: str, script: str, timeout: float, tag: str = "") -> subprocess.CompletedProcess:
        calls.append((identifier, script, timeout, tag))
        if tag == "engine:activity-finish":
            output = next(outputs)
            return subprocess.CompletedProcess([], 0 if output else 1, output, "")
        assert tag == "engine:stop"
        return subprocess.CompletedProcess([], 0, "700.0", "")

    pauses = []
    run.execute = execute
    run.pause = pauses.append

    run.activity_tail()

    finish = [call for call in calls if call[3] == "engine:activity-finish"]
    stops = [call for call in calls if call[3] == "engine:stop"]
    assert len(finish) == 2
    assert all(call[1] == "cat -- /run/bluefire/job-monitor/output" for call in finish)
    assert len(stops) == len(run.spec.activity.hosts)
    assert calls.index(stops[0]) > calls.index(finish[-1])
    assert pauses == [run.spec.activity.tail_seconds, engine.POLL_SECONDS, activity.GRACE]
    assert run.manifest["activity"]["stop"] == {host: 700.0 for host in run.spec.activity.hosts}


def test_the_tail_fails_instead_of_claiming_an_unfinished_monitor_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = engine.Run(loaded(), "range-one.yaml", tmp_path, None, 0)
    run.containers = {host: host[0] * 64 for host in run.spec.hosts}
    run.manifest["activity"]["go"] = {host: 100.0 for host in run.spec.activity.hosts}
    calls = []

    def execute(identifier: str, script: str, timeout: float, tag: str = "") -> subprocess.CompletedProcess:
        calls.append((identifier, script, timeout, tag))
        assert tag == "engine:activity-finish"
        return subprocess.CompletedProcess([], 1, "", "not complete")

    monkeypatch.setattr(engine, "ACTIVITY_FINISH_SECONDS", 0)
    run.execute = execute
    run.pause = lambda _seconds: None

    with pytest.raises(engine.EngineError, match="ordinary activity did not finish within 0 s: monitor"):
        run.activity_tail()

    assert calls
    assert all(call[3] != "engine:stop" for call in calls)
    assert run.manifest["activity"]["stop"] == {}


def test_a_job_on_a_host_where_the_go_was_never_written_is_not_counted() -> None:
    spec = loaded().activity

    counted = activity.count(spec, {}, [], {}, {"client": 1.0}, {})

    assert counted["browse"]["runs"] is None
    assert counted["browse"]["not counted"] == "/var/log/nginx/access.log was not copied out of web"
    assert counted["cache"]["runs"] is None
    assert counted["cache"]["not counted"] == "the engine did not write the go on its host"


def test_the_summary_says_when_a_job_did_not_run() -> None:
    manifest = {
        "range": "range-one",
        "activity": {
            "minutes": 2.5,
            "schedule": {"backup": {"every": [300, 300]}},
            "jobs": {
                "backup": {
                    "host": "db",
                    "account": "root",
                    "do": "cron",
                    "runs": 0,
                    "runs counted from": "db: /var/log/snoopy.log",
                    "archived runs": 0,
                    "archive events": 4,
                    "archive events by source": {"snoopy, by tag": 4},
                    "cron sessions of the account": 8,
                },
            },
        },
    }

    text = activity.summary(copy.deepcopy(manifest))

    assert text.startswith(
        "### Ordinary activity of range-one: NOT every job ran and had a run reach the archive"
    )
    assert (
        "| backup | db | root | cron | 300 | 0 | db: /var/log/snoopy.log | 0 | 4 | snoopy, by tag 4 | 8 |"
        in text
    )


def selected_jobs(*names: str) -> dict:
    data = document()
    wanted = set(names)
    data["activity"]["jobs"] = [job for job in data["activity"]["jobs"] if job["name"] in wanted]
    return data


def test_three_ssh_jobs_from_one_jump_host_load_when_the_target_accounts_differ() -> None:
    spec = loaded(selected_jobs("staff1-login", "staff2-login", "staff3-login"))

    assert [(job.host, job.target, job.target_account) for job in spec.activity.jobs] == [
        ("client", "web", "staff1"),
        ("client", "web", "staff2"),
        ("client", "web", "staff3"),
    ]


def test_key_and_password_ssh_jobs_to_the_same_account_are_refused() -> None:
    data = selected_jobs("mistyped-admin")
    data["hosts"]["client"]["keys"].append(
        {
            "name": "siteadmin-login",
            "type": "ed25519",
            "private": "ops@client",
            "authorized": "siteadmin@web",
        }
    )
    key_job = {
        "name": "siteadmin-key",
        "host": "client",
        "account": "ops",
        "every": 60,
        "do": "ssh",
        "target": "siteadmin@web",
        "run": "id -un",
    }
    data["activity"]["jobs"].append(key_job)

    assert "both log in as siteadmin on web from client" in refused(data)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("no-password", "has no planted password"),
        ("no-mistypes", "a password login needs mistypes"),
        ("key-with-mistypes", "mistypes belongs to authentication: password"),
        ("password-disabled", "does not accept SSH passwords"),
        ("bad-mistypes", "needs mistypes: [least, most], from 1 to 3"),
    ],
)
def test_mistyped_password_job_requires_a_real_password_login(change: str, reason: str) -> None:
    data = selected_jobs("mistyped-admin")
    if change == "no-password":
        siteadmin = next(
            account for account in data["hosts"]["web"]["accounts"] if account["name"] == "siteadmin"
        )
        del siteadmin["password"]
    elif change == "no-mistypes":
        del data["activity"]["jobs"][0]["mistypes"]
    elif change == "key-with-mistypes":
        data["activity"]["jobs"][0]["authentication"] = "key"
    elif change == "password-disabled":
        data["hosts"]["web"]["sshd"]["password_auth"] = False
    else:
        data["activity"]["jobs"][0]["mistypes"] = [0, 4]

    assert reason in refused(data)


def test_the_seed_draws_a_stable_mistype_schedule_on_about_half_the_runs() -> None:
    first = loaded(selected_jobs("mistyped-admin")).activity
    job = first.jobs[0]
    again = loaded(selected_jobs("mistyped-admin")).activity
    changed = selected_jobs("mistyped-admin")
    changed["activity"]["seed"] = 2
    other = loaded(changed).activity

    drawn = activity.mistyped_passwords(first, job)
    assert drawn == activity.mistyped_passwords(again, again.jobs[0])
    assert drawn != activity.mistyped_passwords(other, other.jobs[0])
    assert set(drawn) <= {0, 1, 2, 3}
    first_six = drawn[:6]
    first_seven = drawn[:7]
    assert len(first_seven) == 7
    assert all(
        sum(value > 0 for value in pair) == 1 for pair in zip(first_six[::2], first_six[1::2], strict=True)
    )
    assert sum(value > 0 for value in first_six) == 3
    assert sum(value > 0 for value in first_seven) in (3, 4)
    assert activity.schedule(first)["mistyped-admin"]["mistyped passwords"] == drawn


def test_password_ssh_renders_wrong_attempts_then_the_correct_tagged_command() -> None:
    spec = loaded(selected_jobs("mistyped-admin"))
    job = spec.activity.jobs[0]
    loop = activity.loop_script(spec.activity, "client")

    assert "mistakes=(" in loop
    assert "SSH_ASKPASS_REQUIRE=force" in loop
    assert "PubkeyAuthentication=no" in loop
    assert "NumberOfPasswordPrompts=1" in loop
    assert "bluefire-wrong-password" in loop
    assert job.password in loop
    assignment = loop.index('attempts="${mistakes[$1 % ${#mistakes[@]}]}"')
    wrong_loop = loop.index("for ((attempt=0; attempt<attempts; attempt++)); do")
    wrong_call = loop.index("BLUEFIRE_PASSWORD=bluefire-wrong-password", wrong_loop)
    done = loop.index("done;", wrong_call)
    correct_call = loop.index(f"BLUEFIRE_PASSWORD={job.password}", done)
    assert assignment < wrong_loop < wrong_call < done < correct_call
    assert "export BLUEFIRE_TAG=job:mistyped-admin; id -un; uptime" in loop


def auth_event(stamp: str, text: str, account: str, address: str) -> dict:
    return {
        "agent": {"name": "web"},
        "location": activity.AUTH_LOG,
        "full_log": f"{stamp} web sshd[700]: {text} for {account} from {address} port 45000 ssh2",
        "predecoder": {"timestamp": stamp},
        "data": {"dstuser": account, "srcip": address},
    }


def snoopy_event(stamp: str, account: str, address: str, tag: str = "(undefined)") -> dict:
    return {
        "agent": {"name": "web"},
        "location": activity.SNOOPY_LOG,
        "full_log": (
            f"{stamp} web snoopy[701]: [login:{account} ssh:({address} 45000 172.18.0.4 22) "
            f"sid:701 uid:1001 euid:1001 cwd:/home/{account} exe:/usr/bin/id tag:{tag}]: id -un"
        ),
        "predecoder": {"timestamp": stamp},
        "data": {
            "login": account,
            "ssh": f"{address} 45000 172.18.0.4 22",
            "tag": tag,
            "command": "id -un",
        },
    }


def test_shared_jump_address_events_are_attributed_by_their_login_account() -> None:
    spec = loaded(selected_jobs("mistyped-admin", "staff1-login", "staff2-login", "staff3-login")).activity
    address = "172.18.0.3"
    wrong_address = "172.18.0.99"
    stamp = "2026-11-29T10:00:10.000000+00:00"
    events = [
        auth_event(stamp, "Failed password", "siteadmin", address),
        auth_event(stamp, "Accepted password", "siteadmin", address),
        snoopy_event(stamp, "siteadmin", address, "job:mistyped-admin"),
        auth_event(stamp, "Accepted publickey", "staff1", address),
        snoopy_event(stamp, "staff1", address),
        auth_event(stamp, "Accepted publickey", "staff2", address),
        snoopy_event(stamp, "staff2", address),
        auth_event(stamp, "Accepted publickey", "staff3", address),
        snoopy_event(stamp, "staff3", address),
        auth_event(stamp, "Accepted publickey", "staff1", wrong_address),
        snoopy_event(stamp, "staff1", wrong_address),
    ]

    found = activity.attribute(
        spec,
        events,
        {"client": [address]},
        {"client": 1795946400.0},
        {"client": 1795946500.0},
    )

    assert [found[index][0] for index in range(9)] == [
        "mistyped-admin",
        "mistyped-admin",
        "mistyped-admin",
        "staff1-login",
        "staff1-login",
        "staff2-login",
        "staff2-login",
        "staff3-login",
        "staff3-login",
    ]
    assert set(found) == set(range(9))


def test_pams_line_of_a_wrong_password_is_the_jobs_as_sshds_line_of_it_is() -> None:
    # Each wrong password the job types makes one sshd process write two lines: sshd's own, which
    # names the account in its text, and PAM's, which names it only as "user=siteadmin", taken out by
    # the decoder. The attacker's same PAM line, from its own address, is not the job's.
    spec = loaded(selected_jobs("mistyped-admin")).activity
    stamp = "2026-11-29T10:00:10.243810+00:00"

    def pam(address: str) -> dict:
        return {
            "agent": {"name": "web"},
            "location": activity.AUTH_LOG,
            "full_log": f"{stamp} web sshd[741]: pam_unix(sshd:auth): authentication failure; logname= "
            f"uid=0 euid=0 tty=ssh ruser= rhost={address}  user=siteadmin",
            "predecoder": {"timestamp": stamp},
            "data": {"srcip": address, "dstuser": "siteadmin", "uid": "0", "euid": "0", "tty": "ssh"},
        }

    events = [
        pam("172.18.0.3"),
        auth_event(stamp, "Failed password", "siteadmin", "172.18.0.3"),
        pam("172.18.0.1"),
    ]

    found = activity.attribute(
        spec, events, {"client": ["172.18.0.3"]}, {"client": 1795946400.0}, {"client": 1795946500.0}
    )

    assert found == {
        0: ("mistyped-admin", "/var/log/auth.log, by address and account"),
        1: ("mistyped-admin", "/var/log/auth.log, by address and account"),
    }


def tagged_run(job: activity.Job, stamp: str, host: str) -> tuple[str, dict]:
    line = (
        f"{stamp} {host} snoopy[702]: [login:{job.account} ssh:((undefined)) sid:702 uid:1001 "
        f"euid:1001 cwd:/home/{job.account} exe:/bin/bash tag:{job.tag}]: {job.command}"
    )
    event = {
        "agent": {"name": host},
        "location": activity.SNOOPY_LOG,
        "full_log": line,
        "predecoder": {"timestamp": stamp},
        "data": {"tag": job.tag, "command": job.command},
    }
    return line, event


def attempted_scan(target: str) -> list[str]:
    return [f"attempted {target} {first} {min(first + 31, 65535)}" for first in range(1, 65536, 32)]


def monitor_scan_proof(web_when: str = "150", db_when: str = "151") -> list[str]:
    return [
        "web 22 succeeded",
        *attempted_scan("web"),
        f"complete web 65535 {web_when}",
        "db 3306 succeeded",
        *attempted_scan("db"),
        f"complete db 65535 {db_when}",
    ]


@pytest.mark.parametrize(
    "case",
    [
        "coarse-range",
        "gap",
        "overlap",
        "duplicate-attempt",
        "unknown-target",
        "malformed-attempt",
        "missing-completion",
        "malformed-completion",
        "before-window",
        "after-window",
        "out-of-order",
        "duplicate-completion",
    ],
)
def test_monitor_raw_run_rejects_incomplete_or_invalid_scan_proof(case: str) -> None:
    monitor = loaded(selected_jobs("monitor")).activity.jobs[0]
    lines = monitor_scan_proof()
    second = "attempted web 33 64"
    if case == "coarse-range":
        lines[1 : 1 + len(attempted_scan("web"))] = ["attempted web 1 65535"]
    elif case == "gap":
        lines.remove(second)
    elif case == "overlap":
        lines[lines.index(second)] = "attempted web 32 63"
    elif case == "duplicate-attempt":
        lines.append(second)
    elif case == "unknown-target":
        lines.append("attempted inet 1 32")
    elif case == "malformed-attempt":
        lines[lines.index(second)] = "attempted web thirty-three 64"
    elif case == "missing-completion":
        lines.remove("complete web 65535 150")
    elif case == "malformed-completion":
        lines[lines.index("complete web 65535 150")] = "complete web 65535"
    elif case == "before-window":
        lines[lines.index("complete web 65535 150")] = "complete web 65535 99"
    elif case == "after-window":
        lines[lines.index("complete db 65535 151")] = "complete db 65535 201"
    elif case == "out-of-order":
        first = lines.index("attempted web 1 32")
        second_index = lines.index(second)
        lines[first], lines[second_index] = lines[second_index], lines[first]
    else:
        lines.append("complete web 65535 150")

    assert activity.runs(monitor, lines, [], 100, 200) == 0


def test_monitor_must_run_once_per_activity_hour_for_last_output_to_prove_completion() -> None:
    data = selected_jobs("monitor")
    data["activity"]["jobs"][0]["every"] = 1800

    assert "a monitor runs once in the activity hour, so every must be 3600" in refused(data)


def test_monitor_raw_run_accepts_exact_chunks_answered_ports_and_completion_times() -> None:
    monitor = loaded(selected_jobs("monitor")).activity.jobs[0]
    lines = monitor_scan_proof()

    assert len([line for line in lines if line.startswith("attempted ")]) == 4096
    assert activity.runs(monitor, lines, [], 100, 200) == 1


def test_monitor_and_offsite_upload_are_cron_gated_tagged_and_counted_from_their_real_logs() -> None:
    whole = loaded(selected_jobs("monitor", "offsite-backup"))
    monitor, upload = whole.activity.jobs
    assert monitor.cron and upload.cron
    monitor_output = "/run/bluefire/job-monitor/output"
    assert activity.counted_from(monitor) == ("build", monitor_output)
    assert activity.archived_from(monitor) == ("build", activity.SNOOPY_LOG)
    assert activity.counted_from(upload) == ("inet", activity.INET_ACCESS)
    assert activity.archived_from(upload) == ("web", activity.SNOOPY_LOG)

    rendered = activity.files(whole.activity, "build") | activity.files(whole.activity, "web")
    assert "BLUEFIRE_TAG=job:monitor" in rendered["files/build/cron-monitor"].decode()
    monitor_script = rendered["files/build/job-monitor"].decode()
    assert "1-65535" not in monitor_script
    assert 'while [ "$first" -le 65535 ]' in monitor_script
    assert "first + 31" in monitor_script
    assert "first=$((last + 1))" in monitor_script
    assert "scan web &" in monitor_script
    assert "scan db &" in monitor_script
    assert "*succeeded*)" in monitor_script
    assert "nc -4 -zv -w 1" in monitor_script
    assert 'expected=$((last - first + 1)); [ "$outcomes" -eq "$expected" ] || return 1' in monitor_script
    verified = monitor_script.index('[ "$outcomes" -eq "$expected" ] || return 1')
    attempted = monitor_script.index("printf 'attempted %s %s %s")
    completed = monitor_script.index("printf 'complete %s 65535 %s")
    assert verified < attempted < completed
    assert 'wait "$web_pid" || status=1' in monitor_script
    assert 'wait "$db_pid" || status=1' in monitor_script
    assert '[ "$status" -eq 0 ] || exit 1' in monitor_script
    assert "BLUEFIRE_TAG=job:offsite-backup" in rendered["files/web/cron-offsite-backup"].decode()
    upload_script = rendered["files/web/job-offsite-backup"].decode()
    assert "tar -czf /var/tmp/shop-backup.tar.gz -C /var/www app" in upload_script
    assert "--data-binary @/var/tmp/shop-backup.tar.gz" in upload_script
    assert "upload?job=offsite-backup" in upload_script

    stamp = "2026-11-29T10:00:10.000000+00:00"
    _, monitor_event = tagged_run(monitor, stamp, "build")
    upload_line, upload_event = tagged_run(upload, stamp, "web")
    upload_access = "172.18.0.4 POST /upload?job=offsite-backup 200 1795946410.000000"
    upload_decoys = [
        "172.18.0.4 POST /upload 200 1795946411.000000",
        "172.18.0.4 POST /upload?job=another 200 1795946412.000000",
    ]
    counted = activity.count(
        whole.activity,
        {
            ("build", monitor_output): monitor_scan_proof("1795946410.000000", "1795946411.000000"),
            ("inet", activity.INET_ACCESS): [upload_access, *upload_decoys],
        },
        [monitor_event, upload_event],
        {"build": ["172.19.0.5"], "web": ["172.18.0.4"]},
        {"build": 1795946400.0, "web": 1795946400.0},
        {"build": 1795946500.0, "web": 1795946500.0},
    )

    assert (counted["monitor"]["runs"], counted["monitor"]["archived runs"]) == (1, 1)
    assert (counted["offsite-backup"]["runs"], counted["offsite-backup"]["archived runs"]) == (1, 1)
    assert counted["offsite-backup"]["runs counted from"] == "inet: /var/log/inet/access.log"
    assert counted["offsite-backup"]["archive events by source"] == {"snoopy, by tag": 1}


SEARCHES = ("/search.php?q=boots", "/search.php?q=red%20scarf", "/search.php?q=o%27neill%20jacket")
# 2026-12-01T18:36:00Z, the go of the excerpts below, and a stop one minute later.
GO, STOP = 1796150160.0, 1796150220.0


def test_range_one_browses_and_searches_the_shop_with_three_fixed_queries() -> None:
    jobs = loaded().activity.jobs
    browse = next(job for job in jobs if job.name == "browse")

    assert browse.paths == ("/", "/?item=1", "/?item=2", "/?item=3", "/cart", "/missing", *SEARCHES)
    # The search page reads its query from q: boots, red scarf and o'neill jacket.
    assert [parse_qs(urlsplit(path).query)["q"] for path in SEARCHES] == [
        ["boots"],
        ["red scarf"],
        ["o'neill jacket"],
    ]
    # Eleven jobs of nine kinds: the three staff logins are one kind of job for three accounts.
    kinds = {re.sub(r"[0-9]+", "", job.name) for job in jobs}
    assert (len(jobs), len(kinds)) == (11, 9)


def access(address: str, path: str, status: int, second: int) -> str:
    return f'{address} - - [01/Dec/2026:18:36:{second:02d} +0000] "GET {path} HTTP/1.1" {status} 512 "-" "curl/8.5.0"'


def test_the_status_of_each_answer_to_an_http_job_is_kept_by_path_whatever_it_is() -> None:
    spec = loaded(selected_jobs("browse"))
    lines = [
        access("10.0.0.4", "/", 200, 1),
        access("10.0.0.4", SEARCHES[2], 403, 2),
        access("10.0.0.4", SEARCHES[2], 500, 3),
        access("10.0.0.4", SEARCHES[0], 200, 4),
        # Another address, a path the job does not fetch, and a request after the stop: not its answers.
        access("10.0.0.9", "/", 200, 5),
        access("10.0.0.4", "/search.php?q=Blue%20mug", 200, 6),
        access("10.0.0.4", "/", 200, 59).replace("18:36:59", "18:37:01"),
    ]

    counted = activity.count(
        spec.activity,
        {("web", activity.NGINX_ACCESS): lines},
        [],
        {"client": ["10.0.0.4"]},
        {"client": GO},
        {"client": STOP},
    )

    assert counted["browse"]["runs"] == 4
    assert counted["browse"]["responses"] == {
        "/": {"200": 1},
        SEARCHES[0]: {"200": 1},
        SEARCHES[2]: {"403": 1, "500": 1},
    }
    # Only a 403 is a refusal: a page that fails by itself is not the firewall's doing.
    assert activity.ordinary_requests(spec.activity, counted, "web") == (
        {"what": "HTTP requests to web from the staff machine", "tried": 4, "refused": 1},
        {SEARCHES[2]: 1},
    )
    assert activity.ordinary_requests(spec.activity, {"browse": {"runs": None}}, "web") is None
    text = activity.summary({"range": "range-one", "activity": {"jobs": counted, "schedule": {}}})
    assert f"`{SEARCHES[2]}` 403 1 times, 500 1 times" in text


def accepted_key(account: str, moment: str) -> str:
    return f"2026-12-01T18:{moment}+00:00 web sshd[9]: Accepted publickey for {account} from 10.0.0.4 port 5 ssh2: ED25519 SHA256:x"


def test_an_ssh_jobs_refused_logins_are_its_own_started_runs_that_the_target_did_not_accept() -> None:
    spec = loaded(selected_jobs("admin", "staff1-login"))
    lines = [
        accepted_key("ops", "36:01.000000"),
        accepted_key("ops", "36:40.000000"),
        # In flight at the stop, and accepted two seconds after it: a login that worked.
        accepted_key("ops", "37:02.000000"),
        accepted_key("staff1", "36:05.000000"),
        # Another address is not this job's login.
        accepted_key("staff1", "36:06.000000").replace("10.0.0.4", "10.0.0.9"),
    ]

    def counted(counters: dict) -> dict:
        return activity.count(
            spec.activity,
            {("web", activity.AUTH_LOG): lines},
            [],
            {"client": ["10.0.0.4"]},
            {"client": GO},
            {"client": STOP},
            counters,
        )

    found = counted({"admin": "5\n", "staff1-login": "1\n"})

    assert (found["admin"]["runs"], found["admin"]["launched"], found["admin"]["refused"]) == (2, 5, 2)
    assert (found["staff1-login"]["launched"], found["staff1-login"]["refused"]) == (1, 0)
    assert activity.ordinary_logins(spec.activity, found, "web") == {
        "what": "SSH logins from the staff machine",
        "tried": 6,
        "refused": 2,
    }
    assert activity.ordinary_logins(spec.activity, found, "build") is None
    assert "admin 5 and 2, staff1-login 1 and 0" in activity.summary(
        {"range": "range-one", "activity": {"jobs": found, "schedule": {}}}
    )
    # A counter that was not copied out, or holds no count, gives no number at all.
    for missing in ({"admin": "5\n"}, {"admin": "5\n", "staff1-login": "five\n"}, None):
        unknown = counted(missing)
        assert unknown["staff1-login"]["launched"] is None and unknown["staff1-login"]["refused"] is None
        assert activity.ordinary_logins(spec.activity, unknown, "web") is None


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_an_ssh_jobs_counter_counts_a_login_that_is_still_running(tmp_path: Path) -> None:
    spec = loaded(selected_jobs("admin"))
    script = activity.loop_script(spec.activity, "client")
    # The same script with its paths moved into a folder of the test, and the job's login made a run
    # that goes on until the test lets it end.
    script = script.replace(activity.GO, str(tmp_path / "go")).replace(activity.STATE, str(tmp_path))
    started, release = tmp_path / "started", tmp_path / "release"
    lines = [
        f"  once() {{ touch {started}; until test -e {release}; do sleep 0.05; done; }}"
        if line.startswith("  once() {")
        else line
        for line in script.splitlines()
    ]
    path = tmp_path / "activity"
    path.write_text("\n".join(lines) + "\n")
    (tmp_path / "job-admin").mkdir()
    (tmp_path / "go").touch()
    loop = subprocess.Popen(["bash", str(path), "admin"])
    try:
        deadline = time.monotonic() + 10
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert started.exists()
        counter = tmp_path / "job-admin" / "runs"
        assert activity.launched(counter.read_text() if counter.exists() else None) == 1
    finally:
        release.touch()
        loop.kill()
        loop.wait(timeout=10)
