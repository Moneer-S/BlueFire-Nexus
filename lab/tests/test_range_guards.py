"""The manifest's `guards`: each switched-on guard, and what it cost the ordinary work of a run.

Nothing here starts Docker. The engine's run is given the files a real run
copies out of the range, and the counts and sentences are read back from its
manifest.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bluefire_lab.range import active_response, engine, fail2ban, modsecurity
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
STAFF, ATTACKER = "10.0.0.4", "10.0.0.2"
SEARCH = "/search.php?q=o%27neill%20jacket"
UNMEASURED = {"plain": "Not measured: the run did not reach the end of its ordinary day.", "ordinary": []}


def a_run(tmp_path: Path, **modes) -> engine.Run:
    run = engine.Run(range_spec.load(RANGE_ONE), "range-one.yaml", tmp_path, None, 0, **modes)
    run.write = lambda: None
    run.manifest["containers"] = {
        "client": {"addresses": {"edge": STAFF}},
        "attacker": {"addresses": {"edge": ATTACKER}},
        "web": {"addresses": {"edge": "10.0.0.3", "inside": "10.0.1.3"}},
    }
    return run


def counted(run: engine.Run, *, refused: dict[str, int], responses: dict | None = None) -> None:
    """The ordinary day as the engine counts it after the collection: each ssh job started 5 logins."""

    jobs = {}
    for job in run.spec.activity.jobs:
        entry: dict = {"runs": 5}
        if job.do == "ssh":
            entry.update(launched=5, refused=refused.get(job.name, 0), runs=5 - refused.get(job.name, 0))
        if job.do == "http":
            entry["responses"] = responses or {"/": {"200": 30}, "/missing": {"404": 5}, SEARCH: {"200": 5}}
        jobs[job.name] = entry
    run.manifest["activity"].update(go={"client": 100.0}, stop={"client": 800.0}, minutes=11.67, jobs=jobs)


def raw(run: engine.Run, host: str, path: str, text: str) -> None:
    file = run.out / "raw" / "hosts" / host / path.lstrip("/")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def test_a_run_with_no_guard_on_writes_an_empty_list(tmp_path: Path) -> None:
    run = a_run(tmp_path)
    counted(run, refused={})

    run.record_guards()

    # The web firewall only watches in this run: it is a sensor here, not a guard.
    assert run.manifest["web_firewall"]["mode"] == modsecurity.DETECTION
    assert run.manifest["guards"] == []
    assert not (tmp_path / "guards.md").exists()


def test_each_switched_on_guard_is_listed_in_one_order_and_unmeasured_until_the_day_ends(
    tmp_path: Path,
) -> None:
    run = a_run(
        tmp_path,
        ssh_response_mode=active_response.ACCOUNT,
        fail2ban_mode=fail2ban.SSHD,
        web_firewall_mode=modsecurity.BLOCKING,
        web_firewall_paranoia_level=2,
    )

    found = run.manifest["guards"]

    assert [(guard["id"], guard["kind"], guard["host"], guard["stock"]) for guard in found] == [
        ("ssh-account", "lock", "web", False),
        ("fail2ban-sshd", "ban", "web", True),
        ("web-firewall", "firewall", "web", False),
    ]
    assert all(set(guard) == {"id", "name", "kind", "host", "plain", "stock", "cost"} for guard in found)
    assert all(guard["cost"] == UNMEASURED for guard in found)
    # A run that ended before its ordinary day did says so, and gives no figure.
    run.record_guards()
    assert all(guard["cost"] == UNMEASURED for guard in run.manifest["guards"])


def test_fail2bans_cost_is_the_refused_ordinary_logins_with_the_ban_that_caused_them(tmp_path: Path) -> None:
    run = a_run(tmp_path, fail2ban_mode=fail2ban.SSHD)
    counted(run, refused={"admin": 2, "mistyped-admin": 1, "staff2-login": 1, "staff3-login": 1})
    raw(
        run,
        "web",
        fail2ban.LOG,
        f"2026-12-01 18:36:57,968 fail2ban.actions        [43]: NOTICE  [sshd] Ban {ATTACKER}\n"
        f"2026-12-01 18:45:06,385 fail2ban.actions        [43]: NOTICE  [sshd] Ban {STAFF}\n",
    )
    raw(
        run,
        "web",
        "/var/log/auth.log",
        "".join(
            f"2026-12-01T18:4{minute}:27.{number}00000+00:00 web sshd[2]: "
            f"Failed password for siteadmin from {STAFF} port {number} ssh2\n"
            for minute, number in ((0, 1), (0, 2), (0, 3), (3, 4))
        )
        + f"2026-12-01T18:45:05.968000+00:00 web sshd[2]: Failed password for siteadmin from {STAFF} port 5 ssh2\n"
        + f"2026-12-01T18:36:57.000000+00:00 web sshd[3]: Failed password for root from {ATTACKER} port 6 ssh2\n",
    )

    run.record_guards()

    assert run.manifest["guards"] == [
        {
            "id": "fail2ban-sshd",
            "name": "fail2ban on web's SSH server",
            "kind": "ban",
            "host": "web",
            "plain": (
                "Refuses every SSH connection from an address for 10 minutes once 5 logins from it have "
                "failed within 10 minutes; stock settings."
            ),
            "stock": True,
            "cost": {
                "plain": (
                    "5 of the 25 ordinary SSH logins from the staff machine were refused in the 11.67 "
                    "minutes of this run's ordinary day: fail2ban banned the address of the staff machine at "
                    "18:45:06 after 5 refused passwords from it within 10 minutes (5 for siteadmin, wrong "
                    "passwords that the ordinary job mistyped-admin types on purpose)."
                ),
                "ordinary": [{"what": "SSH logins from the staff machine", "tried": 25, "refused": 5}],
            },
        }
    ]


def test_a_day_that_ends_before_any_ban_of_the_staff_machine_cost_ordinary_logins_nothing(
    tmp_path: Path,
) -> None:
    run = a_run(tmp_path, fail2ban_mode=fail2ban.SSHD)
    counted(run, refused={})
    run.manifest["activity"]["minutes"] = 6.58
    raw(
        run,
        "web",
        fail2ban.LOG,
        f"2026-12-01 18:36:57,968 fail2ban.actions [43]: NOTICE  [sshd] Ban {ATTACKER}\n",
    )

    run.record_guards()

    # The sentence says how long the day was: the same jail costs a longer day five logins.
    assert run.manifest["guards"][0]["cost"] == {
        "plain": (
            "None of the 25 ordinary SSH logins from the staff machine was refused in the 6.58 minutes of "
            "this run's ordinary day."
        ),
        "ordinary": [{"what": "SSH logins from the staff machine", "tried": 25, "refused": 0}],
    }


def transaction(source: str, uri: str, status: int, rules: list[str], identifier: str) -> str:
    return (
        json.dumps(
            {
                "transaction": {
                    "client_ip": source,
                    "unique_id": identifier,
                    "request": {
                        "method": "GET",
                        "uri": uri,
                        "headers": {"Host": "web", "User-Agent": "curl/8.5.0"},
                    },
                    "response": {"http_code": status},
                    "producer": {
                        "modsecurity": "ModSecurity v3.0.12 (Linux)",
                        "connector": "ModSecurity-nginx v1.0.3",
                        "secrules_engine": "Enabled",
                        "components": ["OWASP_CRS/3.3.5"],
                    },
                    "messages": [
                        {"message": "matched", "details": {"ruleId": rule, "tags": []}} for rule in rules
                    ],
                }
            }
        )
        + "\n"
    )


@pytest.mark.parametrize(("level", "stock"), [(1, True), (2, False)])
def test_the_firewalls_cost_is_the_ordinary_requests_it_answered_403_with_the_rules_that_did(
    tmp_path: Path, level: int, stock: bool
) -> None:
    run = a_run(tmp_path, web_firewall_mode=modsecurity.BLOCKING, web_firewall_paranoia_level=level)
    counted(
        run,
        refused={},
        responses={"/": {"200": 30}, "/missing": {"404": 5}, SEARCH: {"403": 4, "200": 1}},
    )
    run.manifest["web_firewall"]["activation_canary"] = {"response": {"request_id": "c" * 32}}
    raw(
        run,
        "web",
        modsecurity.AUDIT_LOG,
        transaction(STAFF, SEARCH, 403, ["942100", "949110"], "a" * 32)
        + transaction(STAFF, SEARCH, 403, ["949110"], "b" * 32)
        # The lab's own request that shows the level, the attacker's requests and a 404 are not this cost.
        + transaction(STAFF, "/", 403, ["913101", "949110"], "c" * 32)
        + transaction(ATTACKER, "/search.php?q=Blue%20mug", 403, ["913100", "949110"], "d" * 32)
        + transaction(STAFF, "/missing", 404, [], "e" * 32),
    )

    run.record_guards()

    guard = run.manifest["guards"][0]
    assert (guard["id"], guard["kind"], guard["host"], guard["stock"]) == (
        "web-firewall",
        "firewall",
        "web",
        stock,
    )
    assert guard["name"] == "Web firewall in front of the shop on web"
    assert guard["plain"].startswith(
        "ModSecurity refuses, with the answer 403, each request that the OWASP Core Rule Set 3.3.5 scores "
        "as an attack; "
    )
    assert ("stock settings (paranoia level 1)" in guard["plain"]) is stock
    assert ("paranoia level 2, one stricter than the stock level 1" in guard["plain"]) is not stock
    assert guard["cost"] == {
        "plain": (
            "4 of the 40 ordinary HTTP requests to web from the staff machine were refused in the 11.67 "
            f"minutes of this run's ordinary day: 4 for {SEARCH} (rules 942100, 949110)."
        ),
        "ordinary": [{"what": "HTTP requests to web from the staff machine", "tried": 40, "refused": 4}],
    }


def test_a_firewall_that_refused_no_ordinary_request_says_so_with_the_count(tmp_path: Path) -> None:
    run = a_run(tmp_path, web_firewall_mode=modsecurity.BLOCKING)
    counted(run, refused={})

    run.record_guards()

    assert run.manifest["guards"][0]["cost"] == {
        "plain": (
            "None of the 40 ordinary HTTP requests to web from the staff machine was refused in the 11.67 "
            "minutes of this run's ordinary day."
        ),
        "ordinary": [{"what": "HTTP requests to web from the staff machine", "tried": 40, "refused": 0}],
    }


def test_the_account_locks_cost_names_an_ordinary_account_only_when_the_response_locked_one(
    tmp_path: Path,
) -> None:
    run = a_run(tmp_path, ssh_response_mode=active_response.ACCOUNT, web_firewall_mode=modsecurity.BLOCKING)
    counted(run, refused={})

    run.record_guards()

    lock, firewall = run.manifest["guards"]
    assert (lock["id"], lock["name"], lock["kind"], lock["stock"]) == (
        "ssh-account",
        "Wazuh's account lock on web",
        "lock",
        False,
    )
    assert "stock rule 40112" in lock["plain"] and "stock settings" not in lock["plain"]
    assert lock["cost"] == {
        "plain": (
            "None of the 25 ordinary SSH logins from the staff machine was refused in the 11.67 minutes of "
            "this run's ordinary day: the response locked no account that ordinary work uses."
        ),
        "ordinary": [{"what": "SSH logins from the staff machine", "tried": 25, "refused": 0}],
    }
    assert firewall["cost"]["ordinary"] == [
        {"what": "HTTP requests to web from the staff machine", "tried": 40, "refused": 0}
    ]

    counted(run, refused={"mistyped-admin": 3})
    run.manifest["response"]["ssh"]["observed"]["ordinary"]["locked_accounts"] = [
        {"account": "siteadmin", "status": "L"}
    ]
    run.record_guards()
    assert run.manifest["guards"][0]["cost"]["plain"] == (
        "3 of the 25 ordinary SSH logins from the staff machine were refused in the 11.67 minutes of this "
        "run's ordinary day: the response locked siteadmin, which ordinary work logs in as."
    )


def test_a_cost_that_was_not_counted_gives_no_number(tmp_path: Path) -> None:
    run = a_run(tmp_path, fail2ban_mode=fail2ban.SSHD, web_firewall_mode=modsecurity.BLOCKING)
    counted(run, refused={})
    # The counter of one ssh job and the answers of the http job were not copied out.
    run.manifest["activity"]["jobs"]["admin"]["launched"] = None
    del run.manifest["activity"]["jobs"]["browse"]["responses"]

    run.record_guards()

    assert [guard["cost"]["ordinary"] for guard in run.manifest["guards"]] == [[], []]
    assert all(guard["cost"]["plain"].startswith("Not measured: ") for guard in run.manifest["guards"])


def test_a_cost_is_never_written_without_the_length_of_its_ordinary_day(tmp_path: Path) -> None:
    # The day ends when the path does, so a count compares with another only beside its minutes.
    run = a_run(tmp_path, fail2ban_mode=fail2ban.SSHD, web_firewall_mode=modsecurity.BLOCKING)
    counted(run, refused={})
    run.record_guards()
    assert all(
        "minutes of this run's ordinary day" in guard["cost"]["plain"] for guard in run.manifest["guards"]
    )

    unknown = a_run(tmp_path / "unknown", fail2ban_mode=fail2ban.SSHD, web_firewall_mode=modsecurity.BLOCKING)
    counted(unknown, refused={})
    unknown.manifest["activity"]["minutes"] = None
    unknown.record_guards()
    assert [guard["cost"] for guard in unknown.manifest["guards"]] == [UNMEASURED, UNMEASURED]


def test_the_summary_says_where_each_guard_stopped_the_path_and_what_it_cost(tmp_path: Path) -> None:
    run = a_run(tmp_path, fail2ban_mode=fail2ban.SSHD)
    counted(run, refused={})
    run.record_guards()
    run.manifest["path"] = {
        "steps": [
            {"id": "s01", "happened": "blocked", "block": {"response": "fail2ban-sshd", "at": "web"}},
            {"id": "t01", "happened": "took effect"},
            {"id": "t02", "happened": "blocked", "block": {"response": "fail2ban-sshd", "at": "web"}},
        ]
    }

    text = engine.guards_summary(run.manifest)

    assert text.startswith("### Guards of range-one\n\n**fail2ban on web's SSH server** (`fail2ban-sshd`).")
    assert "- Stopped the path: s01 at web, t02 at web." in text
    assert (
        "- Cost to ordinary work: None of the 25 ordinary SSH logins from the staff machine was refused in "
        "the 11.67 minutes of this run's ordinary day." in text
    )
