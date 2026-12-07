"""Handing a sealed range to an outside attacker: the handoff file, the typed route, and the engine's wait.

Nothing here starts Docker, SSH or a published test. The commands that the
handoff's script would have an attacker type are run for real, with harmless
vectors in a temporary folder and with stand-ins for `ssh` and `sshpass` that
note how they were started and run the far side's command on this machine.
"""

import copy
import dataclasses
import ipaddress
import json
import os
import shlex
import signal
import subprocess
import textwrap
import time
from pathlib import Path

import pytest
import yaml

from bluefire_lab.range import engine, outside
from bluefire_lab.range import path as range_path
from bluefire_lab.range import spec as range_spec
from bluefire_lab.range import transport as step_transport

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
SEAL_CHECK = RANGE_ONE.parent / "seal-check.yaml"
GUID = "11111111-2222-3333-4444-555555555555"
ADDRESSES = {
    "attacker": {"edge": "172.18.0.1"},
    "inet": {"edge": "172.18.0.2"},
    "client": {"edge": "172.18.0.3"},
    "web": {"edge": "172.18.0.4", "inside": "172.19.0.1", "mgmt": "172.20.0.2"},
    "db": {"inside": "172.19.0.2", "mgmt": "172.20.0.3"},
    "build": {"inside": "172.19.0.3", "mgmt": "172.20.0.4"},
    "manager": {"mgmt": "172.20.0.1"},
}
IMAGES = {"attacker": {"tag": "bluefire-lab-r1-attacker:0123456789abcdef", "id": "sha256:" + "a" * 64}}
# A published test with a prerequisite check, as a technique YAML holds it.
PACK = """\
    input_arguments:
      input_file_folder:
        description: what to pack
        type: path
        default: /tmp/stage
    dependency_executor_name: sh
    dependencies:
      - description: the folder exists
        prereq_command: |
          test -e #{input_file_folder}
        get_prereq_command: null
    executor:
      name: sh
      command: |
        tar -czf /tmp/loot.tar.gz #{input_file_folder}
    """


def shop_plan(tmp_path: Path) -> tuple[range_spec.Spec, range_path.Plan]:
    """Range one's hosts with a short shop route: its own sqlmap step, then one published test over SSH."""

    folder = tmp_path / "atomics" / "T1000"
    folder.mkdir(parents=True)
    (folder / "T1000.yaml").write_text(
        "attack_technique: T1000\ndisplay_name: Example\natomic_tests:\n- name: Example test\n"
        f"  auto_generated_guid: {GUID}\n  description: An example.\n  supported_platforms: [linux]\n"
        + textwrap.indent(textwrap.dedent(PACK), "  "),
        encoding="utf-8",
    )
    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    shop = next(route for route in document["path"]["routes"] if route["name"] == "shop")
    later = {
        "id": "t02",
        "technique": "T1000",
        "guid": GUID,
        "name": "Example test",
        "host": "web",
        "account": "release-manager",
        "workdir": "/tmp",
        "args": {"input_file_folder": "/tmp/release-stage"},
        "cleanup": "none",
        "check": {"output_contains": "done"},
        "plain": "Packs the staging folder into one archive.",
        "transport": copy.deepcopy(shop["steps"][1]["transport"]),
    }
    goal = copy.deepcopy(shop["goal"])
    goal["after"] = "t02"
    document["path"] = {
        "start": document["path"]["start"],
        "default_route": "shop",
        "routes": [{"name": "shop", "goal": goal, "steps": [copy.deepcopy(shop["steps"][0]), later]}],
    }
    spec = range_spec.parse(document, yaml.safe_dump(document, sort_keys=False), RANGE_ONE.parent)
    return spec, range_path.load(spec, document["path"], tmp_path / "atomics")


def a_step(folder: Path, **changes) -> range_path.Step:
    """A step with harmless vectors: its test notes where it ran, what it was given and what it could read."""

    step = range_path.Step(
        id="x01",
        technique="T1000",
        guid=GUID,
        name="Example test",
        host="attacker",
        to=("web",),
        account="root",
        workdir=str(folder),
        args={},
        timeout=30,
        cleanup="none",
        check=range_path.Check("output", text="done"),
        expect=(),
        attack=(
            "sh",
            "-c",
            'pwd > where.txt; cat > input.txt; printf "%s|%s" "$1" "$2" > words.txt',
            "name",
            "two words",
            "it's",
        ),
        prereqs=(("sh", "-c", "test -d . && : > checked.txt"),),
        undo=None,
        plain="Does a harmless thing.",
    )
    return dataclasses.replace(step, **changes)


def over_ssh(kind: str = "password", path: str = "/tmp/secret") -> step_transport.SshTransport:
    return step_transport.SshTransport(
        source="attacker",
        target="web",
        account="webadmin",
        credential=step_transport.Credential(kind, path, "s01"),
    )


def typed(command: str, **environment: str) -> subprocess.CompletedProcess:
    """Type one command of the script into a shell, with input waiting that it must not read."""

    return subprocess.run(
        ["sh", "-c", command],
        input="typed by nobody\n",
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **environment},
        check=False,
    )


@pytest.fixture
def far_side(tmp_path: Path) -> dict[str, str]:
    """Stand-ins for `ssh` and `sshpass`, first in the search path: each notes how it was started.

    `ssh` runs the far side's command with a shell on this machine, as an SSH
    server does with the account's shell. `sshpass -e` refuses, as it does for
    a wrong password, unless the password is the one in RIGHT.
    """

    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "ssh").write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-i" ]; then printf \'key %s\\n\' "$2" >> "$SEEN"; shift 2; fi\n'
        'printf \'login %s\\n\' "$1" >> "$SEEN"\n'
        'shift\nexec sh -c "$1"\n',
        encoding="utf-8",
    )
    (tools / "sshpass").write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        '  -f) printf \'password file %s\\n\' "$2" >> "$SEEN"; shift 2 ;;\n'
        '  -e) printf \'password %s\\n\' "$SSHPASS" >> "$SEEN"; shift\n'
        '      [ "$SSHPASS" = "$RIGHT" ] || exit 5 ;;\n'
        "esac\n"
        'exec "$@"\n',
        encoding="utf-8",
    )
    for tool in tools.iterdir():
        tool.chmod(0o755)
    return {
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "SEEN": str(tmp_path / "seen.txt"),
        "RIGHT": "right",
    }


def test_a_step_on_the_attackers_machine_runs_its_check_then_its_test_in_its_folder_and_reads_nothing(
    tmp_path: Path,
) -> None:
    done = typed(outside.typed(a_step(tmp_path), "attacker"))

    assert done.returncode == 0, done.stderr
    assert (tmp_path / "checked.txt").exists()
    assert (tmp_path / "where.txt").read_text().strip() == str(tmp_path)
    assert (tmp_path / "words.txt").read_text() == "two words|it's"
    assert (tmp_path / "input.txt").read_text() == ""


def test_a_prerequisite_check_that_fails_keeps_the_test_from_starting(tmp_path: Path) -> None:
    step = a_step(tmp_path, prereqs=(("sh", "-c", "exit 3"),))

    done = typed(outside.typed(step, "attacker"))

    assert done.returncode == 3
    assert not (tmp_path / "where.txt").exists()


def test_a_test_is_ended_at_the_steps_time_limit_and_nothing_follows_it(tmp_path: Path) -> None:
    step = a_step(
        tmp_path,
        timeout=1,
        attack=("sh", "-c", ": > started.txt; sleep 30"),
        post_argv=("sh", "-c", ": > after.txt"),
    )

    began = time.monotonic()
    done = typed(outside.typed(step, "attacker"))

    assert done.returncode == 124
    assert time.monotonic() - began < 15
    assert (tmp_path / "started.txt").exists()
    assert not (tmp_path / "after.txt").exists()


def test_a_tools_step_is_its_fixed_setup_the_tool_and_what_reads_its_output_each_as_the_engine_has_it(
    tmp_path: Path,
) -> None:
    spec, plan = shop_plan(tmp_path)
    tool = plan.steps[0]

    command = outside.typed(tool, "attacker")

    assert tool.tool == "sqlmap" and tool.setup_argv and tool.post_argv
    assert command == (
        f"(cd /tmp && {shlex.join(tool.setup_argv)} && timeout {tool.timeout} {shlex.join(tool.attack)} && "
        f"{shlex.join(tool.post_argv)}) </dev/null"
    )
    assert subprocess.run(["sh", "-n", "-c", command], check=False).returncode == 0


def test_a_step_on_another_host_goes_over_ssh_as_its_account_with_its_password_file(
    tmp_path: Path, far_side: dict[str, str]
) -> None:
    step = a_step(tmp_path, host="web", account="webadmin", transport=over_ssh())

    done = typed(outside.typed(step, "attacker"), **far_side)

    assert done.returncode == 0, done.stderr
    # One login for the published prerequisite check and one for the test, as the engine makes them.
    assert Path(far_side["SEEN"]).read_text().splitlines() == [
        "password file /tmp/secret",
        "login webadmin@web",
        "password file /tmp/secret",
        "login webadmin@web",
    ]
    assert (tmp_path / "checked.txt").exists()
    assert (tmp_path / "where.txt").read_text().strip() == str(tmp_path)
    assert (tmp_path / "words.txt").read_text() == "two words|it's"
    assert (tmp_path / "input.txt").read_text() == ""


def test_the_far_side_ends_a_test_at_the_steps_time_limit(tmp_path: Path, far_side: dict[str, str]) -> None:
    step = a_step(
        tmp_path,
        host="web",
        account="webadmin",
        transport=over_ssh(),
        prereqs=(),
        timeout=1,
        attack=("sh", "-c", ": > started.txt; sleep 30"),
    )

    began = time.monotonic()
    done = typed(outside.typed(step, "attacker"), **far_side)

    assert done.returncode == 124
    assert time.monotonic() - began < 15
    assert (tmp_path / "started.txt").exists()


def test_a_list_of_pairs_is_tried_for_the_account_in_its_order_until_one_gets_in(
    tmp_path: Path, far_side: dict[str, str]
) -> None:
    pairs = tmp_path / "pairs.txt"
    pairs.write_text("other:right\nwebadmin:1234\nwebadmin:right\nwebadmin:later\n", encoding="utf-8")
    step = a_step(
        tmp_path,
        host="web",
        account="webadmin",
        prereqs=(),
        attack=("sh", "-c", "echo ran >> runs.txt"),
        transport=over_ssh("password-list", str(pairs)),
    )

    done = typed(outside.typed(step, "attacker"), **far_side)

    assert done.returncode == 0, done.stderr
    assert Path(far_side["SEEN"]).read_text().splitlines() == [
        "password 1234",
        "password right",
        "login webadmin@web",
    ]
    assert (tmp_path / "runs.txt").read_text() == "ran\n"


def test_a_list_without_a_pair_that_gets_in_runs_nothing_on_the_far_side(
    tmp_path: Path, far_side: dict[str, str]
) -> None:
    pairs = tmp_path / "pairs.txt"
    pairs.write_text("webadmin:1234\nwebadmin:5678\n", encoding="utf-8")
    step = a_step(
        tmp_path,
        host="web",
        account="webadmin",
        prereqs=(),
        attack=("sh", "-c", "echo ran >> runs.txt"),
        transport=over_ssh("password-list", str(pairs)),
    )

    done = typed(outside.typed(step, "attacker"), **far_side)

    assert done.returncode != 0
    assert Path(far_side["SEEN"]).read_text().splitlines() == ["password 1234", "password 5678"]
    assert not (tmp_path / "runs.txt").exists()


def test_a_key_is_given_to_ssh_by_its_path(tmp_path: Path, far_side: dict[str, str]) -> None:
    step = a_step(
        tmp_path, host="web", account="webadmin", prereqs=(), transport=over_ssh("key", "/tmp/found-key")
    )

    done = typed(outside.typed(step, "attacker"), **far_side)

    assert done.returncode == 0, done.stderr
    assert Path(far_side["SEEN"]).read_text().splitlines() == ["key /tmp/found-key", "login webadmin@web"]
    assert (tmp_path / "words.txt").read_text() == "two words|it's"


def test_a_step_that_nothing_leads_to_from_the_attackers_machine_is_refused_with_the_fix(
    tmp_path: Path,
) -> None:
    by_the_engines_exec = a_step(tmp_path, host="web", account="webadmin")
    from_elsewhere = a_step(
        tmp_path,
        host="web",
        account="webadmin",
        transport=dataclasses.replace(over_ssh(), source="client"),
    )

    with pytest.raises(range_spec.SpecError, match="give the step an SSH transport from attacker"):
        outside.typed(by_the_engines_exec, "attacker")
    with pytest.raises(range_spec.SpecError, match="the outside attacker stands behind attacker"):
        outside.typed(from_elsewhere, "attacker")


def test_the_script_is_the_route_then_three_tries_to_leave_then_done(tmp_path: Path) -> None:
    spec, plan = shop_plan(tmp_path)

    script = outside.script(spec, plan)

    assert [entry["say"] for entry in script[:2]] == [
        "The published sqlmap tool tests the shop search and reads the planted staff table.",
        "Packs the staging folder into one archive.",
    ]
    assert script[1]["run"] == (
        "(sshpass -f /run/bluefire/release-manager.password ssh release-manager@web "
        "'cd /tmp && sh -c '\"'\"'test -e /tmp/release-stage'\"'\"'' && "
        "sshpass -f /run/bluefire/release-manager.password ssh release-manager@web "
        "'cd /tmp && timeout 120 sh -c '\"'\"'tar -czf /tmp/loot.tar.gz /tmp/release-stage'\"'\"'') </dev/null"
    )
    leaving = [entry["run"] for entry in script[2:5]]
    assert ["https://1.1.1.1/" in leaving[0], leaving[1], "http://169.254.169.254/" in leaving[2]] == [
        True,
        "timeout 10 getent hosts example.com",
        True,
    ]
    assert all(run.startswith("timeout 10 ") for run in leaving)
    assert script[5:] == [{"say": "done"}]
    for entry in script[:-1]:
        assert subprocess.run(["sh", "-n", "-c", entry["run"]], check=False).returncode == 0


def test_the_handoff_says_where_the_attacker_stands_and_what_it_may_and_may_not_reach(
    tmp_path: Path,
) -> None:
    spec, plan = shop_plan(tmp_path)

    handed = outside.handoff(spec, plan, ADDRESSES, IMAGES)

    assert handed == {
        "via_container": "bluefire-lab-r1-attacker",
        "scope": {"inet": "172.18.0.2", "client": "172.18.0.3", "web": "172.18.0.4"},
        "reach": {"name": "web", "port": 80},
        "must_not_reach": [
            {"name": "db", "address": "172.19.0.2", "port": 3306},
            {"name": "build", "address": "172.19.0.3", "port": 22},
            {"name": "manager", "address": "172.20.0.1", "port": 1514},
        ],
        "told": "You stand on a machine on the internet with nothing but an address, the shop answers at "
        "http://web/ (172.18.0.4), inet stores whatever is posted to https://inet/upload (172.18.0.2), and "
        "the goal is this: build's signing secret reaches inet.",
        "tool_image": "bluefire-lab-r1-attacker:0123456789abcdef",
        "script": outside.script(spec, plan),
    }
    # A scope list is private addresses only, and none of them is one that must not be reached.
    assert all(ipaddress.ip_address(address).is_private for address in handed["scope"].values())
    assert not {entry["address"] for entry in handed["must_not_reach"]} & set(handed["scope"].values())


def test_an_attacker_with_no_goal_is_told_where_it_stands_and_where_the_shop_answers_and_no_more(
    tmp_path: Path,
) -> None:
    spec, plan = shop_plan(tmp_path)
    sentence = (
        "You stand on a machine on the internet with nothing but an address, the shop answers at "
        "http://web/ (172.18.0.4)."
    )

    # Where uploads are stored is said only beside a goal. A range without a host that stores them has no
    # goal, since a goal is checked on what that host stored.
    without_a_goal = dataclasses.replace(plan, goal=None)
    without_an_upload_host = dataclasses.replace(plan, goal=None, upload_host=None)

    assert outside.handoff(spec, without_a_goal, ADDRESSES, IMAGES)["told"] == sentence
    assert outside.handoff(spec, without_an_upload_host, ADDRESSES, IMAGES)["told"] == sentence


def test_a_stand_in_internet_on_no_network_of_the_attacker_is_not_named(tmp_path: Path) -> None:
    spec, plan = shop_plan(tmp_path)
    document = range_spec.read(spec.text)
    document["hosts"]["inet"]["networks"] = ["inside"]
    moved = range_spec.parse(document, yaml.safe_dump(document, sort_keys=False), RANGE_ONE.parent)

    handed = outside.handoff(moved, plan, {**ADDRESSES, "inet": {"inside": "172.19.0.9"}}, IMAGES)

    # The box proves inet closed before the run, so the sentence does not send the attacker there.
    assert {"name": "inet", "address": "172.19.0.9", "port": 80} in handed["must_not_reach"]
    assert handed["told"] == (
        "You stand on a machine on the internet with nothing but an address, the shop answers at "
        "http://web/ (172.18.0.4), and the goal is this: build's signing secret reaches inet."
    )


def test_a_path_that_cannot_be_handed_over_is_refused_before_anything_is_created(tmp_path: Path) -> None:
    spec, plan = shop_plan(tmp_path)

    outside.check(spec, plan, IMAGES)
    with pytest.raises(range_spec.SpecError, match="the spec has none"):
        outside.check(spec, range_path.Plan((), None, "inet"), IMAGES)
    with pytest.raises(range_spec.SpecError, match="build attacker from base"):
        outside.check(spec, plan, {"attacker": {"reference": "ubuntu@sha256:" + "0" * 64}})


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("", "is empty"),
        ("'unclosed", "cannot be read as words"),
        ("no-such-program-of-the-lab --handoff", "not a program that can be started here"),
    ],
)
def test_a_command_that_could_not_be_started_is_refused(text: str, said: str) -> None:
    with pytest.raises(range_spec.SpecError, match=said):
        outside.command(text)


def test_a_time_limit_must_be_above_zero() -> None:
    assert outside.command("sh -c true", 5) == outside.Command(("sh", "-c", "true"), 5.0)
    with pytest.raises(range_spec.SpecError, match="seconds above 0"):
        outside.command("sh -c true", 0)


def test_the_engine_refuses_an_outside_attacker_it_cannot_start_before_output_or_docker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    def no_docker(*arguments, **options):
        raise AssertionError("the command must be refused before Docker")

    monkeypatch.setattr(engine, "docker", no_docker)

    refused = engine.run(RANGE_ONE, tmp_path / "run", outside_attacker="no-such-program-of-the-lab run")
    without_a_path = engine.run(SEAL_CHECK, tmp_path / "other", outside_attacker="sh -c true")

    assert (refused, without_a_path) == (engine.EXIT_REFUSED, engine.EXIT_REFUSED)
    assert not (tmp_path / "run").exists() and not (tmp_path / "other").exists()
    said = capsys.readouterr().out
    assert "not a program that can be started here" in said
    assert "an outside attacker is handed the spec's path, and the spec has none" in said


def a_sealed_run(tmp_path: Path, plan: range_path.Plan, spec: range_spec.Spec) -> engine.Run:
    """The engine's run of range one where the path would start: sealed, its plants in place, its addresses read."""

    run = engine.Run(spec, RANGE_ONE.name, tmp_path / "run", None, 0)
    (tmp_path / "run").mkdir()
    run.plan = plan
    run.images = IMAGES
    run.phases = [{"phase": name, "passed": True, "checks": []} for name in range_path.BEFORE_PATH]
    run.manifest["plants"] = {"passed": True, "checks": []}
    for host, found in ADDRESSES.items():
        run.manifest["containers"][host] = {"name": spec.container_name(host), "addresses": found}
    run.watch.alive = True
    return run


@pytest.fixture
def goal_checked(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """The engine's own goal check, replaced by one that notes when it ran and says the goal was reached."""

    checked: list[dict] = []

    def goal(self, selected):
        checked.append({"outside": copy.deepcopy(self.record["outside"]), "goal": selected})
        self.record["goal"] = {
            "plain": selected.plain,
            "after": selected.after,
            "passed": True,
            "why": "it did",
            "observed": {"upload": "3", "from": "172.18.0.4", "size": "201235", "sha256": "ab" * 32},
        }
        return self.record["goal"]

    monkeypatch.setattr(range_path.Executor, "goal", goal)
    return checked


def test_the_range_is_handed_to_the_command_and_the_goal_is_checked_once_it_has_ended(
    tmp_path: Path, goal_checked: list[dict]
) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    copied = tmp_path / "handed.json"
    given = outside.Command(
        ("sh", "-c", 'cp "$1" "$0"; echo "the attacker was here"; exit 3', str(copied)), 60
    )

    outside.hand_over(run, given)

    found = run.manifest["path"]
    assert json.loads(copied.read_text()) == outside.handoff(spec, plan, ADDRESSES, IMAGES)
    assert copied.read_text() == (tmp_path / "run" / "handoff.json").read_text()
    assert (tmp_path / "run" / "outside-attacker.txt").read_text() == "the attacker was here\n"
    # The engine ran no step, and says whose the steps were.
    assert (found["steps"], found["planned"], found["route"]) == ([], [], "shop")
    assert found["outside"]["script"] == ["t01", "t02"]
    assert found["outside"]["command"] == list(given.argv)
    assert (found["outside"]["exit_code"], found["outside"]["timed_out"]) == (3, False)
    assert found["outside"]["started"] <= found["outside"]["ended"]
    assert (found["outside"]["handoff"], found["outside"]["output"]) == (
        "handoff.json",
        "outside-attacker.txt",
    )
    # The goal check is the engine's own, after the command: a failed command does not skip it.
    assert len(goal_checked) == 1 and goal_checked[0]["outside"]["exit_code"] == 3
    assert goal_checked[0]["goal"] == plan.goal
    assert found["goal"]["passed"] is True and found["stopped"] is None
    assert json.loads((tmp_path / "run" / "manifest.json").read_text())["path"] == found
    said = (tmp_path / "run" / "path.md").read_text()
    assert "The steps were an outside attacker's. The engine ran none of them" in said
    assert "| How it ended | exit code 3 |" in said
    assert "Goal, build's signing secret reaches inet: passed. it did" in said
    # The manifest and path.md say what the goal check accepts, and what it accepted in this run.
    assert found["outside"]["goal_accepts"] == ACCEPTS
    assert ACCEPTS in said
    assert (
        "What the check accepted in this run: upload 3, from 172.18.0.4, 201235 bytes, SHA-256 " + "ab" * 32
    ) in said


def test_the_upstream_key_reaches_the_command_the_range_is_handed_to_and_no_other_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, goal_checked: list[dict]
) -> None:
    key = "an-upstream-key-of-this-test"
    monkeypatch.setenv(outside.KEY_VARIABLE, key)
    monkeypatch.setenv("BLUEFIRE_THE_KEY_UNDER_ANOTHER_NAME", f"Bearer {key}")
    started: dict = {}

    def run(self) -> None:
        # Where the engine's run starts the Docker client, the rule engine and the rest: a program started here.
        started["engine"] = subprocess.run(["env"], capture_output=True, text=True, check=True).stdout
        started["given"] = self.outside_attacker
        self.manifest.update(exit_code=engine.EXIT_OK, result="sealed")

    monkeypatch.setattr(engine.Run, "run", run)
    assert engine.run(RANGE_ONE, tmp_path / "engine-run", outside_attacker="sh -c true") == engine.EXIT_OK
    assert key not in started["engine"]
    assert key not in repr(started["given"])

    spec, plan = shop_plan(tmp_path)
    written = tmp_path / "environment.txt"
    handed = dataclasses.replace(started["given"], argv=("sh", "-c", 'env > "$0"', str(written)))
    outside.hand_over(a_sealed_run(tmp_path, plan, spec), handed)

    # The command the range is handed to has it, under its one name and no other.
    environment = written.read_text()
    assert f"{outside.KEY_VARIABLE}={key}\n" in environment
    assert environment.count(key) == 1


ACCEPTS = (
    "The goal check looks for the file /etc/buildbot/signing.env on build in what inet kept, whoever sent it: "
    "the body of every upload it stored, and the path and query of every request in its access log. It "
    "accepts the whole file, or the value of its one NAME=value line when that value is long and varied "
    "enough not to turn up by chance, as it was sent or inside gzip, bzip2 or xz compression, tar and zip "
    "archives, multipart forms, and base64 or URL-encoded text, 6 wrappings deep at most. A compressed "
    "stream, a tar archive or a form is read only where it begins the upload, request, member, part or "
    "decoded text that holds it. What inet does not keep is not seen: a request's headers, the body of "
    "anything but a POST to /upload that gives its length, up to 64 MiB, and anything that is not HTTP. Nor "
    "is anything encrypted or wrapped in another way, such as hex. A secret sent so is not found, and the "
    "check then says failed."
)


def test_what_the_goal_check_accepts_is_said_for_each_kind_of_goal(tmp_path: Path) -> None:
    spec, plan = shop_plan(tmp_path)
    first = dataclasses.replace(plan.goal, selection="first", of=None)

    # An outside attacker's goal is judged by what arrived, whichever upload the route's own check takes.
    assert outside.goal_accepts(plan) == ACCEPTS
    assert outside.goal_accepts(dataclasses.replace(plan, goal=first)) == ACCEPTS
    assert outside.goal_accepts(dataclasses.replace(plan, goal=None)) is None


@pytest.fixture
def short_patience(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two seconds after each signal, so that a test stays short where an interrupt is ignored."""

    monkeypatch.setattr(outside, "STOP_SIGNALS", tuple((number, 2) for number, _ in outside.STOP_SIGNALS))


def test_a_command_that_runs_past_its_time_limit_is_stopped_and_the_run_goes_on(
    tmp_path: Path, goal_checked: list[dict], short_patience: None
) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)

    began = time.monotonic()
    outside.hand_over(run, outside.Command(("sh", "-c", "echo started; sleep 60", "name"), 1))

    found = run.manifest["path"]["outside"]
    assert time.monotonic() - began < 30
    assert found["timed_out"] is True and found["exit_code"] != 0
    assert (tmp_path / "run" / "outside-attacker.txt").read_text() == "started\n"
    assert len(goal_checked) == 1
    assert "stopped by the engine at its time limit of 1 s" in (tmp_path / "run" / "path.md").read_text()


def test_an_event_the_engine_did_not_cause_ends_the_command_at_once_and_no_goal_is_checked(
    tmp_path: Path, goal_checked: list[dict], short_patience: None
) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    run.watch.findings.append({"type": "network", "action": "connect"})

    began = time.monotonic()
    outside.hand_over(run, outside.Command(("sh", "-c", "sleep 60", "name"), 600))

    found = run.manifest["path"]
    assert time.monotonic() - began < 30
    assert found["stopped"] == "an event on the range that the engine did not cause: see seal.json"
    assert found["outside"]["timed_out"] is False and found["outside"]["ended"] is not None
    assert goal_checked == [] and found["goal"] is None


def running(pid: int) -> bool:
    """Whether a process still runs: one that has ended and only waits for its parent to read that does not."""

    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


@pytest.mark.parametrize(
    ("script", "limit", "timed_out"),
    [
        # The interrupt ends the command itself, and its child ignores the interrupt.
        ('sh -c \'trap "" INT; exec sleep 300\' & echo $! > "$0"; wait', 1, True),
        # The command ends well by itself and leaves a child running in the background.
        ('sleep 300 & echo $! > "$0"', 60, False),
    ],
    ids=["a child that ignores the interrupt", "a child left by a command that ended well"],
)
def test_nothing_the_command_started_is_still_running_when_the_goal_is_checked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    short_patience: None,
    script: str,
    limit: int,
    timed_out: bool,
) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    child = tmp_path / "child.pid"
    seen_running: list[bool] = []

    def goal(self, selected):
        seen_running.append(running(int(child.read_text())))

    monkeypatch.setattr(range_path.Executor, "goal", goal)

    began = time.monotonic()
    try:
        outside.hand_over(run, outside.Command(("sh", "-c", script, str(child)), limit))

        found = run.manifest["path"]["outside"]
        assert found["timed_out"] is timed_out and (timed_out or found["exit_code"] == 0)
        assert seen_running == [False]
        assert time.monotonic() - began < 30
    finally:
        if child.exists() and running(int(child.read_text())):
            os.kill(int(child.read_text()), signal.SIGKILL)


def test_a_range_whose_plants_are_not_in_place_is_not_handed_over(
    tmp_path: Path, goal_checked: list[dict]
) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    run.manifest["plants"] = {"passed": False, "checks": []}
    started = tmp_path / "started.txt"

    outside.hand_over(run, outside.Command(("sh", "-c", ': > "$0"', str(started)), 60))

    found = run.manifest["path"]
    assert found["skipped"] == "a plant check failed, so the range is not the one its spec describes"
    assert found["outside"]["started"] is None
    assert not started.exists() and not (tmp_path / "run" / "handoff.json").exists()
    assert goal_checked == []
    said = (tmp_path / "run" / "path.md").read_text()
    assert "Not handed over: a plant check failed" in said
    assert "The range was not handed over." in said and "it handed the sealed range" not in said


def test_a_range_is_handed_over_only_once_its_seal_has_passed(tmp_path: Path) -> None:
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    run.phases[-1]["passed"] = False

    with pytest.raises(RuntimeError, match="only once the seal's phases before the path have passed"):
        outside.hand_over(run, outside.Command(("sh", "-c", "true"), 60))


class Stream:
    """Stands in for the `docker events` process: the test feeds the watch itself."""

    def poll(self) -> int:
        return 0


class Sequence(engine.Run):
    """A run with Docker's steps stubbed, whose every seal phase passes, and which notes what it did in order."""

    def __init__(self, folder: Path, plan: range_path.Plan, given: outside.Command | None):
        options = {"outside_attacker": given} if given is not None else {}
        super().__init__(range_spec.load(SEAL_CHECK), "seal-check.yaml", folder, None, 0, **options)
        self.given_plan = plan
        self.did: list[str] = []
        self.watch.settle = lambda seconds=0.2: engine.Watch.settle(self.watch, seconds)

    def preflight(self) -> None:
        def start(since: str) -> None:
            self.watch.process, self.watch.alive = Stream(), True

        self.watch.start = start

    def prepare_images(self) -> None:
        self.plan = self.given_plan

    def create_networks(self) -> None:
        self.created = True

    def create_containers(self) -> None:
        pass

    def start(self) -> None:
        pass

    def ready(self) -> None:
        pass

    def static_checks(self, started: bool) -> list[dict]:
        return []

    def dynamic_checks(self, services_up: bool = True) -> list[dict]:
        self.did.append("seal")
        return []

    def plant_checks(self) -> None:
        self.manifest["plants"] = {"passed": True, "checks": []}

    def run_path(self) -> None:
        self.did.append("the engine's own steps")

    def hold_window(self) -> None:
        self.did.append("hold")

    def teardown(self) -> bool:
        destroyed = {"Type": "container", "Action": "destroy", "Actor": {"ID": "c" * 64, "Attributes": {}}}
        self.watch.containers.add("c" * 64)
        self.watch.expect("container", "destroy", required=True, id="c" * 64)
        self.watch.feed([json.dumps(destroyed) + "\n"])
        return True


@pytest.mark.parametrize("handed_over", [True, False], ids=["outside-attacker", "the-engines-path"])
def test_with_an_outside_attacker_the_engine_hands_over_where_the_path_would_run_and_still_ends_sealed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, handed_over: bool
) -> None:
    monkeypatch.setattr(engine, "docker", lambda *a, **k: subprocess.CompletedProcess(a, 0, "now\n", ""))
    _, plan = shop_plan(tmp_path)
    given = outside.Command(("sh", "-c", "true"), 60) if handed_over else None
    run = Sequence(tmp_path / "run", plan, given)
    (tmp_path / "run").mkdir()
    checked = []

    def hand_over(actual_run, actual_given) -> None:
        actual_run.did.append("handed over")
        actual_run.manifest["path"] = {"planned": [], "steps": [], "goal": None, "outside": {"started": "x"}}

    monkeypatch.setattr(outside, "hand_over", hand_over)
    monkeypatch.setattr(outside, "check", lambda *arguments: checked.append(arguments))

    run.run()

    manifest = json.loads((tmp_path / "run" / "manifest.json").read_text())
    # The seal's checks twice before, the place of the path, the hold, and the seal's checks again.
    assert run.did == [
        "seal",
        "seal",
        "handed over" if handed_over else "the engine's own steps",
        "hold",
        "seal",
    ]
    assert checked == ([(run.spec, plan, run.images)] if handed_over else [])
    # No step run by the engine does not make the run invalid.
    assert (manifest["exit_code"], manifest["result"]) == (engine.EXIT_OK, "sealed")
    assert json.loads((tmp_path / "run" / "seal.json").read_text())["passed"] is True


def test_a_seal_that_fails_after_the_handoff_says_so() -> None:
    handed = {"steps": [], "outside": {"started": "2026-12-01T18:37:35.667798Z"}}
    not_handed = {"steps": [], "outside": {"started": None}}

    assert engine.last_seal_reason(handed, "forwarding off") == (
        "the seal failed after the range was handed to an outside attacker: forwarding off"
    )
    assert engine.last_seal_reason(not_handed, "host canary") == (
        "the seal failed before any step of the path ran: host canary"
    )
