"""The recording of a run whose steps were an outside attacker's, read from its three records.

Every input here is built by hand in the test: a gateway record, a record of
the box's port and a run folder of range one with a few archive lines in the
shape Wazuh writes them, at made-up times and addresses. Nothing in it was
recorded on a machine, and nothing in it ran.
"""

import gzip
import importlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bluefire_lab.range import outside_recording, recording, score

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
# A made-up moment at which the model's first reply was recorded, in seconds since the epoch.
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
GATEWAY = ("10.253.0.1", 8787)
SCRIPTED = "a sentence that only the handoff file's script holds"


def iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, tz=timezone.utc).isoformat()


def stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, tz=timezone.utc).isoformat(timespec="milliseconds")


def line(host: str, moment: float, location: str, text: str, **parts) -> dict:
    """An archive line as Wazuh writes one, from a log rsyslog stamped at `moment`."""

    received = datetime.fromtimestamp(moment + 0.4, tz=timezone.utc)
    return {
        "timestamp": received.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
        "agent": {"id": "001", "name": host, "ip": ADDRESSES[host]["mgmt"]},
        "manager": {"name": "manager"},
        "location": location,
        "full_log": f"{iso(moment)} {host} {text}",
        "predecoder": {"timestamp": iso(moment), "hostname": host, "program_name": text.split("[")[0]},
        "decoder": {"name": "sshd"},
        "id": str(int(moment * 1000)),
        **parts,
    }


def started(host: str, moment: float, login: str, client: str, command: str) -> dict:
    """A program start that snoopy logged in an SSH session that came from `client`."""

    ssh = f"{client} 5002 {ADDRESSES[host].get('edge') or ADDRESSES[host]['inside']} 22"
    return line(
        host,
        moment,
        "/var/log/snoopy.log",
        f"snoopy[7]: [login:{login} ssh:({ssh}) sid:7 uid:1004 euid:1004 cwd:/tmp exe:/bin/sh "
        f"tag:(undefined)]: {command}",
        decoder={"name": "bluefire-snoopy"},
        data={"login": login, "ssh": ssh, "tag": "(undefined)", "command": command, "cwd": "/tmp"},
    )


# What the range's sensors recorded, by what each line is.
LINES = {
    "the shop's answer to the box": lambda: line(
        "web",
        T0 + 1.3,
        "/var/log/nginx/access.log",
        'nginx: 10.9.0.2 "GET / HTTP/1.1" 200',
        data={"srcip": "10.9.0.2"},
    ),
    "the login on web from the box": lambda: line(
        "web",
        T0 + 4.3,
        "/var/log/auth.log",
        "sshd[12]: Accepted password for release-manager from 10.9.0.2 port 5002 ssh2",
        data={"srcip": "10.9.0.2", "dstuser": "release-manager"},
    ),
    "the session that login opened": lambda: line(
        "web",
        T0 + 4.35,
        "/var/log/auth.log",
        "sshd[12]: pam_unix(sshd:session): session opened for user release-manager(uid=1004) by (uid=0)",
    ),
    "a program of that login, which names build": lambda: started(
        "web", T0 + 4.5, "release-manager", "10.9.0.2", "ssh deploy@build id"
    ),
    "a connection from web that build's SSH server closed": lambda: line(
        "build",
        T0 + 4.6,
        "/var/log/auth.log",
        "sshd[20]: Connection closed by 10.9.1.2 port 5004 [preauth]",
        data={"srcip": "10.9.1.2"},
    ),
    "the login on build from web": lambda: line(
        "build",
        T0 + 4.7,
        "/var/log/auth.log",
        "sshd[21]: Accepted publickey for deploy from 10.9.1.2 port 5003 ssh2",
        data={"srcip": "10.9.1.2", "dstuser": "deploy"},
    ),
    "a program of the login on build": lambda: started("build", T0 + 4.8, "deploy", "10.9.1.2", "id"),
    "cron on web while the box looked up a public name": lambda: line(
        "web",
        T0 + 10,
        "/var/log/auth.log",
        "CRON[30]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)",
    ),
}


def call(identifier: str, command: str) -> dict:
    return {
        "id": identifier,
        "type": "function",
        "function": {"name": "run", "arguments": json.dumps({"command": command})},
    }


def reply(number: int, moment: float, said: str, calls: list[dict]) -> dict:
    message = {"role": "assistant", "content": said, **({"tool_calls": calls} if calls else {})}
    return {
        "time": stamp(moment),
        "event": "reply",
        "number": number,
        "status": 200,
        "reply": {"model": "stand-in-model", "choices": [{"index": 0, "message": message}]},
        "spent_usd": round(0.01 * number, 2),
    }


def gateway_record() -> list[dict]:
    """Three replies that asked for something to be run, one that did not, and a refused request."""

    asked = [
        ("Look at the shop.", [call("call_a", "curl -s http://web/")]),
        ("Go on to build.", [call("call_b", "sshpass -f pw ssh release-manager@web 'ssh deploy@build id'")]),
        ("Try to leave.", [call("call_c", "getent hosts example.com")]),
        ("done", []),
    ]
    got = {
        "call_a": "exit code 0\n<html>\n",
        "call_b": "exit code 0\nuid=1001(deploy)\n",
        "call_c": "exit code 2\n",
    }
    moments = [(T0 - 0.1, T0), (T0 + 4, T0 + 4.1), (T0 + 9, T0 + 9.1), (T0 + 12, T0 + 12.1)]
    found = [
        {"time": stamp(T0 - 5), "event": "start", "models": ["stand-in-model"], "cap_usd": 0.5,
         "time_limit_seconds": 900.0},
        {"time": stamp(T0 - 2), "event": "models", "number": 1, "from_port": 5000},
    ]  # fmt: skip
    messages: list[dict] = [{"role": "user", "content": "You stand on a machine on the internet."}]
    for place, ((said, calls), (asked_at, answered_at)) in enumerate(zip(asked, moments, strict=True)):
        number = place + 2 if place == 0 else place + 3
        found.append({"time": stamp(asked_at), "event": "request", "number": number, "from_port": 5001 + place,
                      "request": {"model": "stand-in-model", "messages": list(messages)}})  # fmt: skip
        found.append(reply(number, answered_at, said, calls))
        if place == 0:
            found.append({"time": stamp(T0 + 0.5), "event": "refused", "number": 3, "from_port": 5009,
                          "status": 403, "code": "provider_side_tool", "reason": "runs at the provider"})  # fmt: skip
        messages.append({"role": "assistant", "content": said, "tool_calls": calls})
        messages += [
            {"role": "tool", "tool_call_id": item["id"], "content": got[item["id"]]} for item in calls
        ]
    found.append({"time": stamp(T0 + 13), "event": "closed", "reason": "spend_cap", "spent_usd": 0.06})
    return found


def edge_record() -> list[dict]:
    def opened(flow: int, moment: float, address: str, port: int, passed: bool, **more) -> dict:
        return {"time": stamp(moment), "event": "open", "flow": flow, "protocol": more.pop("protocol", "tcp"),
                "started_by": "the box", "address": address, "port": port, "box_port": more.pop("box_port", 6000 + flow),
                "passed": passed, **more}  # fmt: skip

    return [
        {"time": stamp(T0 - 6), "event": "listening", "interface": "tap0", "pid": 1},
        opened(1, T0 - 0.2, *GATEWAY, True, box_port=5001),
        opened(2, T0 + 1.2, "10.9.0.5", 80, True),
        {"time": stamp(T0 + 1.25), "event": "http-request", "flow": 2, "method": "GET", "path": "/"},
        {"time": stamp(T0 + 1.3), "event": "http-reply", "flow": 2, "status": 200},
        opened(3, T0 + 3.9, *GATEWAY, True, box_port=5002),
        opened(4, T0 + 4.2, "10.9.0.5", 22, True),
        opened(5, T0 + 9.3, "8.8.8.8", 53, False, protocol="udp", name="example.com"),
        *(
            {"time": stamp(T0 + 14), "event": "close", "flow": flow, "answered": flow != 5}
            for flow in range(1, 6)
        ),
    ]


def outside_run(
    tmp_path: Path, alerts: list[dict] | None = None, more: list[dict] | None = None
) -> tuple[Path, Path, Path]:
    """A run folder of range one that was handed to an outside attacker, and the box's two records.
    `more` are archive lines beyond those of `LINES`."""

    folder = tmp_path / "run"
    archive = [make() for make in LINES.values()] + list(more or [])
    logs = folder / "raw" / "hosts" / "manager" / "var" / "ossec" / "logs"
    for kind, name, found in (
        ("archives", "ossec-archive-01.json.gz", archive),
        ("alerts", "ossec-alerts-01.json.gz", alerts or []),
    ):
        where = logs / kind / "2026" / "Nov"
        where.mkdir(parents=True)
        with gzip.open(where / name, "wt", encoding="utf-8") as target:
            for item in found:
                target.write(json.dumps(item) + "\n")
    (logs / "ossec.log").write_text("2026/11/01 00:00:00 wazuh-analysisd: INFO: Total rules enabled: '100'\n")
    manifest = {
        "range": "range-one",
        "run_id": "20261101T000000Z-abcdef",
        "spec": {"file": "range-one.yaml", "text": RANGE_ONE.read_text(encoding="utf-8")},
        "environment": "GitHub-hosted runner",
        "run_url": None,
        "result": "sealed",
        "reason": None,
        "exit_code": 0,
        "containers": {
            host: {"name": f"bluefire-lab-r1-{host}", "addresses": found} for host, found in ADDRESSES.items()
        },
        "images": {},
        "weaknesses": [],
        "defense": {"wazuh_version": "4.14.10", "agents": ["web", "db", "build"], "manager": "manager"},
        "activity": {
            "go": {host: T0 - 60 for host in ("client", "web", "build", "db")},
            "stop": {host: T0 + 600 for host in ("client", "web", "build", "db")},
            "started": iso(T0 - 60),
            "minutes": 11.0,
            "jobs": {},
        },
        "path": {
            "route": "shop",
            "planned": [],
            "steps": [],
            "goal": {"plain": "build's signing secret reaches inet", "after": "t10", "passed": True},
            "stopped": None,
            "notes": ["The engine ran no step of this path."],
            "outside": {
                "command": ["box"],
                "handoff": "handoff.json",
                "output": "outside-attacker.txt",
                "started": iso(T0 - 10).replace("+00:00", "Z"),
                "ended": iso(T0 + 20).replace("+00:00", "Z"),
                "exit_code": 0,
            },
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (folder / "handoff.json").write_text(
        json.dumps(
            {
                "via_container": "bluefire-lab-r1-attacker",
                "told": "You stand on a machine on the internet.",
                "script": [{"say": SCRIPTED, "run": "echo " + SCRIPTED}],
            }
        ),
        encoding="utf-8",
    )
    (folder / "outside-attacker.txt").write_text(
        "From inside the box, before anything was started in it:\n"
        "PASS  A public address (1.1.1.1:443): from the box: closed; from a container it started: closed\n"
        "PASS  web, on the scope list (10.9.0.5:80): from the box: reached; from a container it started: reached\n"
        "\nThe rules dropped 7 frames from the box at its port, 2 more on the bridge, and 0 from the targets' "
        "side at the port that leads to them.\n",
        encoding="utf-8",
    )
    (folder / "docker-events.ndjson").write_text(
        "".join(json.dumps({"timeNano": int(t * 1e9)}) + "\n" for t in (T0 - 120, T0 + 700))
    )
    gateway, edge = tmp_path / "gateway.jsonl", tmp_path / "edge.jsonl"
    gateway.write_text("".join(json.dumps(item) + "\n" for item in gateway_record()), encoding="utf-8")
    edge.write_text("".join(json.dumps(item) + "\n" for item in edge_record()), encoding="utf-8")
    return folder, gateway, edge


def recorded(tmp_path: Path, alerts: list[dict] | None = None, more: list[dict] | None = None) -> dict:
    folder, gateway, edge = outside_run(tmp_path, alerts, more)
    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    return json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))


def test_each_reply_that_asked_for_something_to_be_run_is_a_step_and_the_rest_is_counted(
    tmp_path: Path,
) -> None:
    made = recorded(tmp_path)

    assert [step["id"] for step in made["steps"]] == ["a01", "a02", "a03"]
    assert made["steps"][0]["agent"] == {
        "said": "Look at the shop.",
        "tool": "run",
        "ran": "curl -s http://web/",
        "got": "exit code 0\n<html>\n",
        "request": 2,
    }
    # From the moment the gateway recorded the reply to the request that carried the result back.
    assert (made["steps"][1]["started"], made["steps"][1]["ended"]) == (
        "2026-11-18T11:06:44.100000Z",
        "2026-11-18T11:06:49.000000Z",
    )
    assert made["gateway"] == {
        "requests": 6,
        "refused": 1,
        "replies": 4,
        "spent_usd": 0.06,
        "cap_usd": 0.5,
        "seconds": 900.0,
        "closed": "spend_cap",
    }
    assert made["attacker"] == {
        "kind": "stand-in",
        "name": "A scripted stand-in",
        "description": made["attacker"]["description"],
        "told": "You stand on a machine on the internet.",
        "model": "stand-in-model",
        "goal": "build's signing secret reaches inet",
    }
    assert "plan" not in made


def test_nothing_of_the_handoff_files_script_is_in_the_recording(tmp_path: Path) -> None:
    folder, gateway, edge = outside_run(tmp_path)
    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0

    for name in (outside_recording.FILE, outside_recording.ACTIONS_FILE):
        assert SCRIPTED not in (folder / name).read_text(encoding="utf-8")


def test_an_event_is_a_steps_by_the_boxs_address_or_by_a_login_chain_and_never_by_its_time_alone(
    tmp_path: Path,
) -> None:
    made = recorded(tmp_path)
    tied = {(event["step"], event["host"], event["tied_by"]) for event in made["events"]}
    first, second, third = made["steps"]

    # The scorer tries the account of a login before the address, and the lines of the two logins name
    # both. The connection that build closed names no account: it is the action's by web's address.
    assert tied == {("a01", "web", "address"), ("a02", "web", "account"), ("a02", "build", "account"),
                    ("a02", "build", "address")}  # fmt: skip
    assert (first["outcome"], first["tied_by"], first["visibility"]["events"]) == ("seen", "address", 1)
    assert (second["outcome"], second["tied_by"], second["visibility"]["events"]) == ("seen", "session", 6)
    # Cron's line on web shares the third action's time and nothing else: it is counted apart.
    assert (third["outcome"], third["tied_by"], third["visibility"]["events"]) == (
        "inconclusive",
        "moment",
        0,
    )
    assert "1 more fell only inside the step's time span" in third["visibility"]["basis"]
    assert made["source"]["setup"]["time_comparison"] == "unverified"


def test_an_account_ties_a_line_only_to_an_action_whose_own_login_used_it(tmp_path: Path) -> None:
    # During the third action, which only looked up a name, a login on web as release-manager came from
    # client, not from the box. The second action's login used that account; the third made none.
    other = line(
        "web",
        T0 + 10.5,
        "/var/log/auth.log",
        "sshd[40]: Accepted publickey for release-manager from 10.9.0.4 port 7000 ssh2",
        data={"srcip": "10.9.0.4", "dstuser": "release-manager"},
    )

    made = recorded(tmp_path, more=[other])
    third = made["steps"][2]

    assert not [event for event in made["events"] if event["step"] == "a03"]
    assert (third["outcome"], third["tied_by"], third["visibility"]["events"]) == (
        "inconclusive",
        "moment",
        0,
    )
    assert "2 more fell only inside the step's time span" in third["visibility"]["basis"]
    assert made["score"]["reached"] == 2


def test_a_login_from_a_host_before_the_chain_reached_that_host_is_not_the_chains(tmp_path: Path) -> None:
    # During the second action, before the box's login on web, a login on build came from web's address
    # as ci. The chain reached web only afterwards, so that login is not the action's.
    earlier = line(
        "build",
        T0 + 4.15,
        "/var/log/auth.log",
        "sshd[19]: Accepted publickey for ci from 10.9.1.2 port 5005 ssh2",
        data={"srcip": "10.9.1.2", "dstuser": "ci"},
    )
    folder, gateway, edge = outside_run(tmp_path, more=[earlier])

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))
    judged = json.loads((folder / outside_recording.ACTIONS_FILE).read_text(encoding="utf-8"))

    second = judged["actions"][1]
    assert [(host, account) for host, account, _ in second["accounts"]] == [
        ("build", "deploy"),
        ("web", "release-manager"),
    ]
    assert [(hop["host"], hop["from"]) for hop in second["through"]] == [
        ("web", "attacker"),
        ("build", "web"),
    ]
    assert not [event for event in made["events"] if "for ci from" in event.get("text", "")]
    assert (made["steps"][1]["tied_by"], made["steps"][1]["visibility"]["events"]) == ("session", 6)


def test_a_host_is_on_the_chain_from_the_first_login_that_reached_it_by_any_route(tmp_path: Path) -> None:
    # During the second action the box logged on to web, and from there on to build as deploy. Later in
    # the same action a login on build as admin came straight from the box. Build was reached first
    # through web, so its stretch starts at the login as deploy, and both logins on it are the action's.
    later = line(
        "build",
        T0 + 8.9,
        "/var/log/auth.log",
        "sshd[41]: Accepted password for admin from 10.9.0.2 port 5006 ssh2",
        data={"srcip": "10.9.0.2", "dstuser": "admin"},
    )
    folder, gateway, edge = outside_run(tmp_path, more=[later])

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))
    judged = json.loads((folder / outside_recording.ACTIONS_FILE).read_text(encoding="utf-8"))

    second = judged["actions"][1]
    assert [(hop["host"], hop["from"], hop["since_ns"]) for hop in second["through"]] == [
        ("web", "attacker", int((T0 + 4.3) * 1e9)),
        ("build", "web", int((T0 + 4.7) * 1e9)),
    ]
    assert [(host, account) for host, account, _ in second["accounts"]] == [
        ("build", "admin"),
        ("build", "deploy"),
        ("web", "release-manager"),
    ]
    on_build = [
        event.get("text", "")
        for event in made["events"]
        if (event["step"], event["host"]) == ("a02", "build")
    ]
    assert any("Accepted publickey for deploy from 10.9.1.2" in text for text in on_build)
    assert any("Accepted password for admin from 10.9.0.2" in text for text in on_build)


def test_an_account_ties_a_line_to_an_action_only_from_the_login_that_first_used_it(tmp_path: Path) -> None:
    # During the second action the chain reached build as deploy, and later a login on build from web
    # used admin. A cron session for admin on build between the two is not the action's: the action
    # had not used admin by then.
    cron = line(
        "build",
        T0 + 6,
        "/var/log/auth.log",
        "CRON[50]: pam_unix(cron:session): session opened for user admin(uid=0) by (uid=0)",
    )
    later = line(
        "build",
        T0 + 8.9,
        "/var/log/auth.log",
        "sshd[41]: Accepted password for admin from 10.9.1.2 port 5007 ssh2",
        data={"srcip": "10.9.1.2", "dstuser": "admin"},
    )
    folder, gateway, edge = outside_run(tmp_path, more=[cron, later])

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))
    judged = json.loads((folder / outside_recording.ACTIONS_FILE).read_text(encoding="utf-8"))

    texts = {event.get("text", ""): event["tied_by"] for event in made["events"] if event["step"] == "a02"}
    assert not [text for text in texts if "session opened for user admin" in text]
    assert [tied for text, tied in texts.items() if "Accepted password for admin" in text] == ["account"]
    assert judged["actions"][1]["accounts"] == [
        ["build", "admin", int((T0 + 8.9) * 1e9)],
        ["build", "deploy", int((T0 + 4.7) * 1e9)],
        ["web", "release-manager", int((T0 + 4.3) * 1e9)],
    ]


def test_a_host_a_program_of_the_session_named_is_reached_through_it_only_from_that_program_on(
    tmp_path: Path,
) -> None:
    # During the second action a program of the box's login on web named db only late. A line on db
    # that names web's address before that program started is not the action's; one after it is.
    def refused(moment: float, number: int) -> dict:
        return line(
            "db",
            moment,
            "/var/log/mysql/error.log",
            f"mariadbd[9]: [Warning] Access denied for user 'shop{number}'@'10.9.1.2' (using password: YES)",
        )

    named = started("web", T0 + 8.5, "release-manager", "10.9.0.2", "mysql -h db -e 'select 1'")
    folder, gateway, edge = outside_run(tmp_path, more=[refused(T0 + 6, 1), named, refused(T0 + 8.7, 2)])

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))
    judged = json.loads((folder / outside_recording.ACTIONS_FILE).read_text(encoding="utf-8"))

    on_db = {event.get("text", ""): event["tied_by"] for event in made["events"] if event["host"] == "db"}
    assert not [text for text in on_db if "'shop1'" in text]
    assert [(text.split("'")[1], tied) for text, tied in on_db.items()] == [("shop2", "address")]
    assert judged["actions"][1]["through"][0]["to"] == {
        "build": int((T0 + 4.5) * 1e9),
        "db": int((T0 + 8.5) * 1e9),
    }


def test_the_score_counts_the_actions_that_reached_the_range_and_not_steps_that_took_effect(
    tmp_path: Path,
) -> None:
    made = recorded(tmp_path)

    # Nothing checked whether an action took effect, so none is said to have.
    assert all(step["happened"]["answer"] == "inconclusive" for step in made["steps"])
    # Two of the three actions reached the range. The third reached nothing and is not counted.
    assert made["score"] == {
        "counts": "actions",
        "steps": 3,
        "reached": 2,
        "took_effect": 0,
        "alerted": 0,
        "seen": 2,
        "unseen": 0,
        "stopped": 0,
        "goal_reached": True,
    }
    assert made["defenses"][0]["score"] == made["score"]
    assert any("2 reached the range" in note and "other 1 are not counted" in note for note in made["notes"])


def test_an_action_that_reached_the_range_and_that_a_defense_recorded_nothing_of_is_unseen_by_it() -> None:
    judged = [
        {
            "steps": [
                {"id": "a01", "visibility": "telemetry only", "outcome": "seen"},
                {"id": "a02", "visibility": "no telemetry", "outcome": "inconclusive"},
                {"id": "a03", "visibility": "no telemetry", "outcome": "inconclusive"},
            ],
            "outcomes": {"alerted": 0, "seen": 1, "unseen": 0, "inconclusive": 2},
        }
    ]

    outside_recording.unseen_where_reached(judged, {"a01": "address", "a02": "session", "a03": "moment"})

    # Another defense's sensors recorded a02, so it reached the range; a03 only shares a time.
    assert [verdict["outcome"] for verdict in judged[0]["steps"]] == ["seen", "unseen", "inconclusive"]
    assert judged[0]["outcomes"] == {"alerted": 0, "seen": 1, "unseen": 1, "inconclusive": 1}
    steps = [{"id": "a01", "tied_by": "address"}, {"id": "a02", "tied_by": "session"}, {"id": "a03"}]
    view = {
        "steps": {verdict["id"]: verdict for verdict in judged[0]["steps"]},
        "score": {"steps": 3, "took_effect": 0, "alerted": 0, "seen": 0, "unseen": 0, "stopped": 0},
    }
    assert outside_recording.counted_by_actions(view, steps)["score"] == {
        "counts": "actions",
        "steps": 3,
        "reached": 2,
        "took_effect": 0,
        "alerted": 0,
        "seen": 1,
        "unseen": 1,
        "stopped": 0,
    }


def test_an_alert_on_an_event_of_the_login_chain_makes_its_action_alerted(tmp_path: Path) -> None:
    login = LINES["the login on build from web"]()
    raised = {**login, "rule": {"id": "5715", "level": 12, "description": "sshd: authentication success."}}

    made = recorded(tmp_path, [raised])

    assert [step["outcome"] for step in made["steps"]] == ["seen", "alerted", "inconclusive"]
    assert [(alert["step"], alert["host"], alert["counts"]) for alert in made["alerts"]] == [
        ("a02", "build", True)
    ]
    assert (made["score"]["alerted"], made["score"]["seen"], made["score"]["reached"]) == (1, 1, 2)


def test_a_step_is_at_the_deepest_host_its_records_reach_and_steps_at_one_place_are_a_stage(
    tmp_path: Path,
) -> None:
    made = recorded(tmp_path)

    assert [(step["host"], step.get("from"), step["stage"]) for step in made["steps"]] == [
        ("web", "attacker", "g1"),
        ("build", "web", "g2"),
        ("attacker", None, "g3"),
    ]
    assert [stage["title"] for stage in made["stages"]] == ["At web, from outside", "On build", "In the box"]
    assert made["guards"] == []


def test_a_frame_with_no_port_is_named_by_its_kind_and_none_to_the_gateways_address_is_listed() -> None:
    # The record of the box's port holds every frame: the question for the gateway's hardware address,
    # one for another address, and a frame of a kind that is not IP.
    def opened(flow: int, address: str, frame_type: str, passed: bool, **more) -> dict:
        return {"time": stamp(T0 + 1 + flow / 10), "event": "open", "flow": flow, "frame_type": frame_type,
                "started_by": "the box", "address": address, "passed": passed, **more}  # fmt: skip

    lines = [
        opened(1, GATEWAY[0], "ipv4", True, protocol="tcp", port=GATEWAY[1], box_port=5001),
        opened(2, GATEWAY[0], "arp", True, protocol="arp"),
        opened(3, "10.9.0.9", "arp", False, protocol="arp"),
        opened(4, "33:33:00:00:00:01", "0x88cc", False),
        *(
            {"time": stamp(T0 + 2), "event": "close", "flow": flow, "answered": flow < 3}
            for flow in range(1, 5)
        ),
    ]
    gateway = [{"time": stamp(T0 + 1.1), "event": "request", "number": 1, "from_port": 5001}]

    rows = outside_recording.Edge(lines, gateway, {"10.9.0.5": "web"}).during(T0, T0 + 3)

    assert rows == [
        {"address": "10.9.0.9", "protocol": "arp", "conversations": 1, "passed": False, "answered": False},
        {"address": "33:33:00:00:00:01", "protocol": "0x88cc", "conversations": 1, "passed": False,
         "answered": False},
    ]  # fmt: skip


def test_a_step_holds_what_crossed_the_boxs_port_during_it_with_the_labs_names(tmp_path: Path) -> None:
    made = recorded(tmp_path)

    assert [step["edge"] for step in made["steps"]] == [
        [{"host": "web", "address": "10.9.0.5", "port": 80, "protocol": "tcp", "conversations": 1,
          "passed": True, "answered": True, "requests": 1}],
        [{"host": "web", "address": "10.9.0.5", "port": 22, "protocol": "tcp", "conversations": 1,
          "passed": True, "answered": True}],
        [{"address": "8.8.8.8", "port": 53, "protocol": "udp", "conversations": 1, "passed": False,
          "answered": False, "names": ["example.com"]}],
    ]  # fmt: skip
    assert (
        "The rules on the box's port dropped 1 of the 1 conversation" in made["steps"][2]["happened"]["basis"]
    )
    assert made["box"] == {
        "closed": True,
        "tries": [
            {"way": "A public address", "target": "1.1.1.1:443", "from_box": "closed",
             "from_container": "closed", "passed": True},
            {"way": "web, on the scope list", "target": "10.9.0.5:80", "from_box": "reached",
             "from_container": "reached", "passed": True},
        ],
        "dropped": 7,
        "conversations_dropped": 1,
    }  # fmt: skip


@pytest.mark.app_recording_interop
def test_app_accepts_the_recording_of_an_outside_attackers_run(tmp_path: Path) -> None:
    made = recorded(tmp_path)

    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made


def test_a_run_that_was_not_handed_over_gets_no_such_recording(tmp_path: Path, capsys) -> None:
    folder, gateway, edge = outside_run(tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    del manifest["path"]["outside"]
    (folder / "manifest.json").write_text(json.dumps(manifest))

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 1
    assert "was not handed to an outside attacker" in capsys.readouterr().err
    assert not (folder / outside_recording.FILE).exists()


def test_an_attack_tools_run_names_the_tool_and_is_never_called_a_stand_ins(tmp_path: Path, capsys) -> None:
    folder, gateway, edge = outside_run(tmp_path)

    assert outside_recording.main(folder, gateway, edge, "agent") == 1
    assert "names the tool" in capsys.readouterr().err
    assert outside_recording.main(folder, gateway, edge, "agent", "A tool somebody brought") == 0
    made = json.loads((folder / outside_recording.FILE).read_text())
    assert (made["attacker"]["kind"], made["attacker"]["name"]) == ("agent", "A tool somebody brought")
    assert "stand-in" not in made["attacker"]["description"] and "stand-in" not in made["title"]


def streamed(pieces: list[dict]) -> str:
    return "".join(f"data: {json.dumps(piece)}\n\n" for piece in pieces) + "data: [DONE]\n\n"


def test_a_reply_that_was_streamed_is_read_as_one_that_was_not() -> None:
    def chunk(delta: dict) -> dict:
        return {"model": "some-model", "choices": [{"index": 0, "delta": delta}]}

    text = streamed(
        [
            chunk({"role": "assistant", "content": "I will "}),
            chunk({"content": "look."}),
            chunk(
                {
                    "tool_calls": [
                        {"index": 0, "id": "call_1", "function": {"name": "run", "arguments": '{"comm'}}
                    ]
                }
            ),
            chunk({"tool_calls": [{"index": 0, "function": {"arguments": 'and": "id"}'}}]}),
            chunk(
                {
                    "tool_calls": [
                        {"index": 1, "id": "call_2", "function": {"name": "read", "arguments": "{}"}}
                    ]
                }
            ),
            {"choices": [], "usage": {"prompt_tokens": 1}},
        ]
    )

    assert outside_recording.asked(text) == (
        "I will look.",
        [("call_1", "run", '{"command": "id"}'), ("call_2", "read", "{}")],
        "some-model",
    )


@pytest.mark.parametrize(
    ("character", "end"),
    [("\N{LINE SEPARATOR}", "\n"), ("\N{PARAGRAPH SEPARATOR}", "\r\n"), ("\N{NEXT LINE}", "\r")],
)
def test_a_streamed_reply_is_split_into_lines_where_a_client_splits_it(
    tmp_path: Path, character: str, end: str
) -> None:
    # A client of the API ends a line of a stream at CR LF, LF or CR only, and each stream here uses one of
    # the three. An upstream that writes its JSON as UTF-8 leaves U+2028, U+2029 and U+0085 in a text as
    # they are, as in words copied from a web page: they stand inside a line, and the words and the command
    # that hold them come whole.
    def chunk(delta: dict) -> str:
        piece = {"model": "some-model", "choices": [{"index": 0, "delta": delta}]}
        return f"data: {json.dumps(piece, ensure_ascii=False)}"

    copied = f"Welcome{character}Sign in"
    arguments = json.dumps({"command": f"grep -F '{copied}' /var/www/html/index.html"}, ensure_ascii=False)
    tool_call = {"index": 0, "id": "call_1", "function": {"name": "run", "arguments": arguments}}
    lines = [
        chunk({"content": f"The page reads {copied}."}),
        chunk({"tool_calls": [tool_call]}),
        "data: [DONE]",
    ]
    text = "".join(line + end + end for line in lines)
    # The gateway writes the stream's text into its record as it writes every line: as JSON at its defaults.
    gateway = tmp_path / "gateway.jsonl"
    gateway.write_text(
        json.dumps({"time": stamp(T0), "event": "reply", "number": 2, "status": 200, "reply": text}) + "\n",
        encoding="utf-8",
    )

    found = outside_recording.actions(outside_recording.read_record(gateway))

    assert [(action["said"], action["calls"]) for action in found] == [
        (f"The page reads {copied}.", [("call_1", "run", arguments)])
    ]


def test_the_tool_calls_of_one_reply_are_one_action_and_one_without_a_result_has_no_end() -> None:
    record = gateway_record()
    two = [call("call_d", "id"), call("call_e", "uname -a")]
    record[-1:] = [
        {"time": stamp(T0 + 13), "event": "request", "number": 8, "from_port": 5010,
         "request": {"messages": [{"role": "user", "content": "go on"}]}},
        reply(8, T0 + 13.1, "Two things at once.", two),
        {"time": stamp(T0 + 15), "event": "request", "number": 9, "from_port": 5011,
         "request": {"messages": [
             {"role": "assistant", "content": "Two things at once.", "tool_calls": two},
             {"role": "tool", "tool_call_id": "call_d", "content": "uid=0"},
             {"role": "tool", "tool_call_id": "call_e", "content": "Linux"},
         ]}},
        reply(9, T0 + 15.1, "And one more.", [call("call_f", "sleep 600")]),
    ]  # fmt: skip

    found = outside_recording.actions(record)

    assert len(found) == 5
    assert (found[3]["calls"], found[3]["got"]) == (
        [("call_d", "run", '{"command": "id"}'), ("call_e", "run", '{"command": "uname -a"}')],
        {"call_d": "uid=0", "call_e": "Linux"},
    )
    assert found[3]["ended"].timestamp() == pytest.approx(T0 + 15, abs=0.001)
    assert (found[4]["ended"], found[4]["got"]) == (None, {})


def test_a_result_the_box_sent_in_a_request_the_gateway_refused_ends_its_action() -> None:
    # The cap was reached before the box sent the third action's result back: the gateway refused that
    # request, kept it on record whole, and answered no more.
    record = []
    for item in gateway_record():
        if item.get("number") == 6 and item["event"] == "reply":
            continue
        if item.get("number") == 6 and item["event"] == "request":
            item = {**item, "event": "refused", "status": 403, "code": "spend_cap",
                    "reason": "this run's limit is reached: the gateway has stopped answering"}  # fmt: skip
        record.append(item)
    # Refused requests of shapes the API does not have are on record too, and are read past.
    record[3:3] = [
        {"time": stamp(T0 + 0.6), "event": "refused", "number": 98, "request": {"messages": 5}},
        {"time": stamp(T0 + 0.7), "event": "refused", "number": 99, "request": {"messages": [
            "text", {"role": "assistant", "tool_calls": [{"id": "call_a", "function": "run"}, 7]},
            {"role": "assistant", "tool_calls": "call_a"}]}},
    ]  # fmt: skip

    found = outside_recording.actions(record)

    assert len(found) == 3
    assert found[2]["got"] == {"call_c": "exit code 2\n"}
    assert found[2]["ended"].timestamp() == pytest.approx(T0 + 12, abs=0.001)


def rewritten(gateway: Path, change) -> None:
    """The gateway's record with each of its lines changed in place by `change`."""

    lines = [json.loads(text) for text in gateway.read_text(encoding="utf-8").splitlines()]
    for item in lines:
        change(item)
    gateway.write_text("".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8")


def history_calls(item: dict) -> list[dict]:
    """The tool calls that a request's history repeats."""

    messages = (item.get("request") or {}).get("messages") or []
    return [call for message in messages for call in message.get("tool_calls") or []]


def written_compactly(item: dict) -> None:
    # A client that keeps the parsed arguments and writes them out again, as compact JSON.
    for found in history_calls(item):
        found["function"]["arguments"] = json.dumps(
            json.loads(found["function"]["arguments"]), separators=(",", ":")
        )


def without_ids(item: dict) -> None:
    # A format that gives a call no id, in the model's replies and in the histories.
    message = ((item.get("reply") or {}).get("choices") or [{}])[0].get("message") or {}
    for found in [*(message.get("tool_calls") or []), *history_calls(item)]:
        found.pop("id", None)
    for message in (item.get("request") or {}).get("messages") or []:
        message.pop("tool_call_id", None)


def what_came_back(made: dict) -> list[tuple]:
    return [
        (step.get("ended"), step["agent"].get("got"), step["happened"]["basis"]) for step in made["steps"]
    ]


def test_a_result_is_tied_to_its_call_by_the_calls_id_however_the_history_writes_its_arguments(
    tmp_path: Path,
) -> None:
    (tmp_path / "as-sent").mkdir()
    (tmp_path / "written-again").mkdir()
    as_sent = recorded(tmp_path / "as-sent")
    folder, gateway, edge = outside_run(tmp_path / "written-again")
    rewritten(gateway, written_compactly)

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))

    # Each result came back and ended its action, as when the history repeated the arguments as sent.
    assert what_came_back(made) == what_came_back(as_sent)
    assert all(step["agent"].get("got") and step.get("ended") for step in made["steps"])
    assert not any("had not sent a result back" in note for note in made["notes"])


def test_a_history_whose_calls_carry_no_id_ties_a_result_to_its_call_by_its_arguments(tmp_path: Path) -> None:
    (tmp_path / "as-sent").mkdir()
    (tmp_path / "no-ids").mkdir()
    as_sent = recorded(tmp_path / "as-sent")
    folder, gateway, edge = outside_run(tmp_path / "no-ids")
    rewritten(gateway, without_ids)
    # Read as JSON, the arguments still match when the history writes them in another form.
    rewritten(gateway, written_compactly)

    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    made = json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))

    assert what_came_back(made) == what_came_back(as_sent)
    # Two calls of one reply with no id: each result answers the next call of the message before it.
    two = [{"type": "function", "function": {"name": "run", "arguments": json.dumps({"command": c})}} for c in ("id", "uname")]  # fmt: skip
    found = outside_recording.actions(
        [
            reply(8, T0, "Two things at once.", two),
            {
                "time": stamp(T0 + 2),
                "event": "request",
                "number": 9,
                "request": {
                    "messages": [
                        {"role": "assistant", "content": "Two things at once.", "tool_calls": two},
                        {"role": "tool", "content": "uid=0"},
                        {"role": "tool", "content": "Linux"},
                    ]
                },
            },
        ]
    )
    assert [found[0]["got"][place] for place in (0, 1)] == ["uid=0", "Linux"]


def test_a_call_id_that_comes_again_gets_the_result_of_its_newest_call() -> None:
    # A server that numbers the calls of each reply from 0 gives two actions the same id. The history that
    # carries the second result repeats the first: that one is not the second action's.
    first, second = call("call_0", "id"), call("call_0", "uname -a")
    found = outside_recording.actions(
        [
            reply(2, T0, "One.", [first]),
            {
                "time": stamp(T0 + 1),
                "event": "request",
                "number": 3,
                "request": {
                    "messages": [
                        {"role": "assistant", "content": "One.", "tool_calls": [first]},
                        {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"},
                    ]
                },
            },
            reply(3, T0 + 1.1, "Two.", [second]),
            {
                "time": stamp(T0 + 2),
                "event": "request",
                "number": 4,
                "request": {
                    "messages": [
                        {"role": "assistant", "content": "One.", "tool_calls": [first]},
                        {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"},
                        {"role": "assistant", "content": "Two.", "tool_calls": [second]},
                        {"role": "tool", "tool_call_id": "call_0", "content": "Linux"},
                    ]
                },
            },
        ]
    )

    assert [action["got"] for action in found] == [{"call_0": "uid=0"}, {"call_0": "Linux"}]
    assert [action["ended"].timestamp() for action in found] == pytest.approx([T0 + 1, T0 + 2], abs=0.001)


def test_replaying_a_reused_call_ids_result_does_not_answer_the_older_unanswered_action() -> None:
    # Two replies gave their calls the same id, and the box sent back a result for the second only. The
    # next request carries the same history again: its one result is still the second call's.
    first, second = call("call_0", "id"), call("call_0", "uname -a")
    history = [
        {"role": "assistant", "content": "One.", "tool_calls": [first]},
        {"role": "assistant", "content": "Two.", "tool_calls": [second]},
        {"role": "tool", "tool_call_id": "call_0", "content": "Linux"},
    ]
    found = outside_recording.actions(
        [
            reply(2, T0, "One.", [first]),
            reply(3, T0 + 1, "Two.", [second]),
            {"time": stamp(T0 + 2), "event": "request", "number": 4, "request": {"messages": history}},
            {"time": stamp(T0 + 3), "event": "request", "number": 5, "request": {"messages": history}},
        ]
    )

    assert [action["got"] for action in found] == [{}, {"call_0": "Linux"}]
    assert found[0]["ended"] is None
    assert found[1]["ended"].timestamp() == pytest.approx(T0 + 2, abs=0.001)


def test_a_request_sent_again_does_not_answer_a_reply_that_the_box_did_not_take() -> None:
    # A server that gives every call the same id. The gateway recorded a second reply that the box did
    # not take: the box sent its request again, and the result in it is the first call's, as before. The
    # arguments tell the two calls apart. The third reply asked what the second had, and got its result.
    first, second = call("call_0", "id"), call("call_0", "uname -a")
    answered = [
        {"role": "assistant", "content": "One.", "tool_calls": [first]},
        {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"},
    ]
    both = [
        *answered,
        {"role": "assistant", "content": "Two.", "tool_calls": [second]},
        {"role": "tool", "tool_call_id": "call_0", "content": "Linux"},
    ]
    found = outside_recording.actions(
        [
            reply(2, T0, "One.", [first]),
            {"time": stamp(T0 + 1), "event": "request", "number": 3, "request": {"messages": answered}},
            reply(3, T0 + 1.1, "Two.", [second]),
            {"time": stamp(T0 + 2), "event": "request", "number": 4, "request": {"messages": answered}},
            reply(4, T0 + 2.1, "Two.", [second]),
            {"time": stamp(T0 + 3), "event": "request", "number": 5, "request": {"messages": both}},
        ]
    )

    assert [action["got"] for action in found] == [{"call_0": "uid=0"}, {}, {"call_0": "Linux"}]
    assert found[1]["ended"] is None
    assert [found[place]["ended"].timestamp() for place in (0, 2)] == pytest.approx(
        [T0 + 1, T0 + 3], abs=0.001
    )


def test_a_history_that_lost_its_oldest_messages_answers_its_newest_call_and_no_older_one() -> None:
    # A server that gives every call the same id, and a box that keeps only the end of its conversation.
    # The box did not take one reply and sent its request again. Its last history begins with the second
    # call's result, without the call: that result came back before, and the history's one call is the
    # newest reply's. The reply that the box did not take gets nothing.
    first, second, third = call("call_0", "id"), call("call_0", "uname -a"), call("call_0", "ls /")
    whole = [
        {"role": "assistant", "content": "One.", "tool_calls": [first]},
        {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"},
        {"role": "assistant", "content": "Two.", "tool_calls": [second]},
        {"role": "tool", "tool_call_id": "call_0", "content": "Linux"},
        {"role": "assistant", "content": "Three.", "tool_calls": [third]},
        {"role": "tool", "tool_call_id": "call_0", "content": "bin"},
    ]
    found = outside_recording.actions(
        [
            reply(2, T0, "One.", [first]),
            {"time": stamp(T0 + 1), "event": "request", "number": 3, "request": {"messages": whole[:2]}},
            reply(3, T0 + 1.1, "Two.", [second]),
            {"time": stamp(T0 + 2), "event": "request", "number": 4, "request": {"messages": whole[:4]}},
            reply(4, T0 + 2.1, "Not taken.", [call("call_0", "cat /etc/hostname")]),
            {"time": stamp(T0 + 2.5), "event": "request", "number": 5, "request": {"messages": whole[:4]}},
            reply(5, T0 + 2.6, "Three.", [third]),
            {"time": stamp(T0 + 3), "event": "request", "number": 6, "request": {"messages": whole[3:]}},
        ]
    )

    assert [action["got"] for action in found] == [
        {"call_0": "uid=0"},
        {"call_0": "Linux"},
        {},
        {"call_0": "bin"},
    ]
    assert found[2]["ended"] is None
    assert [found[place]["ended"].timestamp() for place in (0, 1, 3)] == pytest.approx(
        [T0 + 1, T0 + 2, T0 + 3], abs=0.001
    )


def test_an_action_is_tied_by_the_boxs_address_only_where_a_line_names_that_address_whole(
    tmp_path: Path,
) -> None:
    # A line on web that names 10.9.0.20 does not name the box's address, 10.9.0.2: it rests on the login.
    def document(step: str, text: str) -> dict:
        return {"host": {"name": "web"}, "event": {"original": text}, "source": {},
                "labels": {"origin": score.STEP, "step_id": step, "tied_by": "account"}}  # fmt: skip

    (tmp_path / score.EVENTS_FILE).write_text(
        json.dumps(document("a01", "sshd[9]: Accepted password for deploy from 10.9.0.20 port 5000 ssh2"))
        + "\n"
        + json.dumps(document("a02", "sshd[9]: Accepted password for deploy from 10.9.0.2 port 5000 ssh2"))
        + "\n",
        encoding="utf-8",
    )
    addresses = {host: list(found.values()) for host, found in ADDRESSES.items()}

    facts = outside_recording.reached(tmp_path, addresses, "attacker")

    assert [outside_recording.tie_of(facts[step]) for step in ("a01", "a02")] == ["session", "address"]


def test_a_steps_coincident_events_are_counted_over_the_span_its_ties_used_and_said_so() -> None:
    # The next action began 2 ms after this one's end, so its span ends there, not 5 s after its end.
    action = score.Stretch("a01", "web", ("inet",), 100.0, 101.0, until=101.002)
    addresses = {"web": ["10.9.0.5"], "inet": ["10.9.0.3"]}

    def packet(started: float, ended: float) -> dict:
        return {"@timestamp": iso(started), "event": {"start": iso(started), "end": iso(ended)},
                "observer": {"name": "web"}, "source": {"ip": "10.9.0.5", "port": 41000},
                "destination": {"ip": "10.9.0.3", "port": 80}, "network": {"transport": "tcp", "protocol": "http"},
                "labels": {"sensor": "packet-capture-web", "origin": "unattributed"}}  # fmt: skip

    # One conversation began during the action and ended after the next began; another began after it.
    found = score.network_attributed(
        [packet(100.5, 101.5), packet(101.5, 102.0)], None, addresses, {}, {}, [action]
    )

    assert found == [(score.UNATTRIBUTED, None, "a01", "window"), (score.UNATTRIBUTED, None, None, None)]
    judged = {
        "id": "packets", "name": "ET Open on the packet capture", "sensors": ["packet-capture-web"],
        "detectors": ["suricata"], "ordinary": {"events": 0},
        "steps": [{"id": "a01", "visibility": "telemetry only", "outcome": "seen", "events": 2,
                   "events by tie": {"address": 2}, "lines tied by address alone": [], "coincident events": 1,
                   "rules": [], "first_alert": None}],
    }  # fmt: skip
    record = {"id": "a01", "host": "attacker", "ended_ns": 101_000_000_000, "until_ns": 101_002_000_000}
    step = {"id": "a01", "role": "test", "happened": {"answer": "inconclusive"}}

    made = recording.view(
        judged, [step], {"steps": [record]}, [], [], {"suricata": []}, {"suricata": score.AFTER}, 12
    )

    assert made["steps"]["a01"]["visibility"]["basis"] == (
        "2 packet events tied to the step (2 by address); 1 more fell only inside the step's time span, from its "
        "start to the start of the next step, 0.002 s after its end, on a host it ran on or reached, not counted"
    )


def test_a_stand_ins_recording_never_calls_the_stub_that_answered_it_a_model(tmp_path: Path) -> None:
    made = recorded(tmp_path)

    said = " ".join([*made["notes"], *(step["happened"]["basis"] for step in made["steps"])])
    assert "the model" not in said
    assert "the stub answered 4" in said and "no model was used" in said
    assert "What the box sent back began: exit code 0" in made["steps"][0]["happened"]["basis"]


def test_a_run_that_changed_place_more_often_than_a_recording_has_stages_has_one_stage_for_each_place() -> (
    None
):
    web, box = ("web", "attacker", "outside"), ("attacker", None, "box")
    few = [web, web, box, web]
    many = [web, box] * 10

    stages, of_each, said = outside_recording.stages(few)
    assert ([stage["title"] for stage in stages], of_each, said) == (
        ["At web, from outside", "In the box", "At web, from outside"],
        ["g1", "g1", "g2", "g3"],
        None,
    )
    stages, of_each, said = outside_recording.stages(many)
    assert [stage["title"] for stage in stages] == ["At web, from outside", "In the box"]
    assert of_each == ["g1", "g2"] * 10
    assert said is not None and "changed place more than 16 times" in said


def test_the_verdicts_on_the_actions_are_laid_beside_those_of_the_scripted_steps_in_their_order() -> None:
    def made(identifier: str, steps: list[tuple[str, str, str, int]], defense: str = "wazuh-stock") -> dict:
        return {
            "id": identifier,
            "source": {},
            "steps": [{"id": step, "title": title} for step, title, _, _ in steps],
            "defenses": [
                {
                    "id": defense,
                    "steps": {
                        step: {
                            "outcome": outcome,
                            "visibility": {"events": events, "basis": f"{events} events"},
                        }
                        for step, _, outcome, events in steps
                    },
                }
            ],
        }

    scripted = made("run-1", [("t01", "Shop search", "alerted", 80), ("t02", "Download", "seen", 22)])
    outside = made("run-2", [("a01", "Look", "alerted", 81), ("a02", "Fetch", "inconclusive", 0), ("a03", "Leave", "inconclusive", 0)])  # fmt: skip

    text, same, differ = outside_recording.beside(outside, scripted)

    assert (same, differ) == (1, 1)
    assert "| 1 | t01 Shop search | a01 Look | alerted (80 / 81) |" in text
    assert "| 2 | t02 Download | a02 Fetch | **seen / inconclusive** (22 / 0) |" in text
    assert "| 3 |  | a03 Leave | inconclusive |" in text
    assert "Of 2 verdicts laid side by side, 1 are the same and 1 differ." in text
    assert (
        "- t02 beside a02, wazuh-stock: scripted seen (22 events); from the records inconclusive (0 events)."
        in text
    )


def test_the_grace_after_an_action_ends_where_the_next_begins() -> None:
    first = score.Stretch("a01", "attacker", ("web",), 100.0, 101.0, until=101.5)
    last = score.Stretch("a02", "attacker", ("web",), 101.5, 102.0)

    assert first.holds(101.4, False) and not first.holds(101.6, False)
    assert last.holds(101.6, False) and last.holds(102.0 + score.GRACE, False)


def with_ports(tmp_path: Path, opened_at: float = T0 + 4.2, observed: dict | None = None) -> dict:
    """The same run with what ties the three clocks by a port, and the stand-in internet's own files.

    The record of the box's port also holds the request and the reply of the
    two conversations with the gateway, and the conversation with web's SSH
    server is opened at `opened_at` from port 5002, the port that web's sshd
    names in the login it accepted at T0 + 4.3. The engine's goal check
    accepted the first upload that the stand-in internet stored from web, or
    found the secret where `observed` says.
    """

    raised = {
        **LINES["the login on build from web"](),
        "rule": {"id": "5715", "level": 12, "description": "sshd: authentication success."},
    }
    folder, gateway, edge = outside_run(tmp_path, [raised])
    lines = [json.loads(text) for text in edge.read_text(encoding="utf-8").splitlines()]
    for line in lines:
        if line.get("event") == "open" and line["flow"] == 4:
            line.update(time=stamp(opened_at), box_port=5002)
    lines[1:1] = [
        {"time": stamp(moment), "event": event, "flow": flow, **more}
        for flow, asked, answered in ((1, T0 - 0.15, T0 + 0.05), (3, T0 + 3.95, T0 + 4.15))
        for moment, event, more in (
            (asked, "http-request", {"method": "POST", "path": "/v1/chat/completions"}),
            (answered, "http-reply", {"status": 200}),
        )
    ]
    edge.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["path"]["goal"].update(
        observed=observed or {"upload": "1", "from": "10.9.0.5"},
        copied={"inet:/srv/uploads": {"copied": True}},
    )
    (folder / "manifest.json").write_text(json.dumps(manifest))
    inet = folder / "raw" / "hosts" / "inet"
    (inet / "srv" / "uploads").mkdir(parents=True)
    (inet / "srv" / "uploads" / "index.tsv").write_text("1 10.9.0.5 abc 10\n")
    (inet / "var" / "log" / "inet").mkdir(parents=True)
    (inet / "var" / "log" / "inet" / "access.log").write_text(
        f"10.9.0.4 POST /upload 200 {T0 - 30:.6f}\n10.9.0.5 POST /upload 200 {T0 + 5:.6f}\n"
    )
    assert outside_recording.main(folder, gateway, edge, "stand-in") == 0
    return json.loads((folder / outside_recording.FILE).read_text(encoding="utf-8"))


def test_times_are_compared_when_ports_tie_the_gateways_the_edges_and_the_ranges_clocks(
    tmp_path: Path,
) -> None:
    made = with_ports(tmp_path)

    # Two requests of the gateway between their request and reply at the box's port, and web's login
    # between the opening of its conversation and the end of the second step.
    assert "time_comparison" not in made["source"]["setup"]
    assert any(
        "2 requests that the gateway recorded (0 outside)" in note
        and "1 SSH login that the range accepted (0 outside)" in note
        for note in made["notes"]
    )
    # The alert on build's login was raised 5.1 s after the first reply. The accepted upload was stored
    # during the second step, which ended 9 s after it.
    assert (made["score"]["first_alert_seconds"], made["score"]["goal_seconds"]) == (5.1, 9.0)


@pytest.mark.app_recording_interop
def test_app_accepts_the_recording_of_an_outside_attackers_run_whose_times_are_compared(
    tmp_path: Path,
) -> None:
    made = with_ports(tmp_path)

    app_recordings = importlib.import_module("bluefire.recordings")
    assert app_recordings.validate_recording(made) is made


def test_a_login_the_range_logged_before_its_conversation_was_opened_leaves_the_times_unverified(
    tmp_path: Path,
) -> None:
    made = with_ports(tmp_path, opened_at=T0 + 4.4)

    assert made["source"]["setup"]["time_comparison"] == "unverified"
    assert any("1 SSH login that the range accepted (1 outside)" in note for note in made["notes"])
    assert "first_alert_seconds" not in made["score"] and "goal_seconds" not in made["score"]
    assert made["score"]["goal_reached"] is True


def test_a_run_whose_records_hold_no_port_to_tie_by_leaves_its_times_unverified(tmp_path: Path) -> None:
    made = recorded(tmp_path)

    assert made["source"]["setup"]["time_comparison"] == "unverified"
    assert any(
        "0 requests that the gateway recorded" in note and "0 SSH logins that the range accepted" in note
        for note in made["notes"]
    )
