"""CLI and engine wiring for the stock fail2ban sshd stopper."""

from __future__ import annotations

import json
import subprocess
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from bluefire_lab import __main__ as cli
from bluefire_lab.range import engine, fail2ban, seal
from bluefire_lab.range import spec as range_spec
from bluefire_lab.range.spec import Base, Host, Spec, Sshd

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
EFFECT_SCHEMA = "bluefire.fail2ban-effect/1"
ORDINARY_JOBS = (
    ("admin", "client", "web", "ops"),
    ("mistyped-admin", "client", "web", "siteadmin"),
    ("staff1-login", "client", "web", "staff1"),
    ("staff2-login", "client", "web", "staff2"),
    ("staff3-login", "client", "web", "staff3"),
    ("monitor", "build", "web", "monitor"),
)


def a_spec() -> Spec:
    return Spec(
        range="fail2ban-engine",
        version=1,
        prefix="bluefire-lab-fail2ban-engine",
        min_engine=28,
        networks=("edge",),
        hosts={
            "attacker": Host(
                name="attacker",
                kind="attacker",
                role="published test host",
                networks=("edge",),
                listens=(),
                image=None,
            ),
            "inet": Host(
                name="inet",
                kind="server",
                role="stand-in internet",
                networks=("edge",),
                listens=(80,),
                image=None,
            ),
            "web": Host(
                name="web",
                kind="server",
                role="shop",
                networks=("edge",),
                listens=(22,),
                image=None,
                services=("sshd",),
                sshd=Sshd(password_auth=True, permit_root=False),
            ),
        },
        base=Base("ubuntu:noble", "http://snapshot.example/ubuntu"),
    )


def test_cli_defaults_off_and_forwards_explicit_sshd_mode(monkeypatch, tmp_path: Path) -> None:
    calls = []
    monkeypatch.setattr(
        cli.range_engine,
        "run",
        lambda *args, **kwargs: calls.append((args, kwargs)) or 0,
    )

    assert cli.main(["range", "run", "range.yaml", "--out", str(tmp_path / "off")]) == 0
    assert "fail2ban_mode" not in calls[-1][1]

    assert (
        cli.main(
            [
                "range",
                "run",
                "range.yaml",
                "--out",
                str(tmp_path / "sshd"),
                "--fail2ban-mode",
                fail2ban.SSHD,
            ]
        )
        == 0
    )
    assert calls[-1][1]["fail2ban_mode"] == fail2ban.SSHD


def test_run_manifest_is_null_off_and_initialised_for_sshd(tmp_path: Path) -> None:
    off = engine.Run(a_spec(), "range.yaml", tmp_path / "off", None, 0)
    guarded = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path / "sshd",
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )

    assert off.manifest["fail2ban"] is None
    assert guarded.fail2ban_host == "web"
    assert guarded.manifest["fail2ban"] == fail2ban.initial(a_spec(), fail2ban.SSHD)


@pytest.mark.parametrize("mode", fail2ban.MODES)
def test_only_guarded_web_receives_net_admin(monkeypatch, tmp_path: Path, mode: str) -> None:
    run = engine.Run(a_spec(), "range.yaml", tmp_path, None, 0, fail2ban_mode=mode)
    run.images = {host: {"id": f"{host}-image"} for host in run.spec.hosts}
    run.networks = {"edge": "edge-network"}
    run.write = lambda: None
    creates = []

    def docker(*arguments: str, **_options) -> subprocess.CompletedProcess:
        if arguments[0] == "create":
            creates.append(arguments)
            name = arguments[arguments.index("--name") + 1]
            return subprocess.CompletedProcess(arguments, 0, f"{name}-id\n", "")
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(engine, "docker", docker)
    run.create_containers()

    assert len(creates) == len(run.spec.hosts)
    for arguments in creates:
        name = arguments[arguments.index("--name") + 1]
        capabilities = [
            arguments[index + 1] for index, argument in enumerate(arguments) if argument == "--cap-add"
        ]
        expected = [fail2ban.CAPABILITY] if mode == fail2ban.SSHD and name.endswith("-web") else []
        assert capabilities == expected


def test_guarded_build_receives_fail2ban_mode(monkeypatch, tmp_path: Path) -> None:
    run = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    received = {}

    class StopHere(RuntimeError):
        pass

    def render(*args, **kwargs):
        received.update(args=args, kwargs=kwargs)
        raise StopHere

    monkeypatch.setattr(engine.build, "render", render)

    with pytest.raises(StopHere):
        run.prepare_images()
    assert received["args"][0] is run.spec
    temporary = received["args"][1]
    assert temporary.is_dir()
    assert temporary.name.startswith("bluefire-range-build-")
    assert received["kwargs"] == {
        "ssh_response_mode": "off",
        "web_firewall_mode": "detection",
        "fail2ban_mode": fail2ban.SSHD,
    }
    run.discard_temporary_build()
    assert not temporary.exists()


def test_guarded_static_seal_receives_fail2ban_mode(monkeypatch, tmp_path: Path) -> None:
    run = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    run.containers = {"web": "web-id"}
    run.images = {"web": {"id": "web-image"}}
    run.networks = {}
    received = []

    monkeypatch.setattr(run, "labelled", lambda: ([], []))
    monkeypatch.setattr(run, "prefixed", lambda: [])
    monkeypatch.setattr(seal, "objects", lambda *args: [])
    monkeypatch.setattr(seal, "joiners", lambda *args: {})
    monkeypatch.setattr(engine, "inspect", lambda *args: [{}])
    monkeypatch.setattr(
        engine,
        "docker",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "", ""),
    )

    def container(*args, **kwargs):
        received.append((args, kwargs))
        return []

    monkeypatch.setattr(seal, "container", container)

    run.static_checks(started=False)
    assert len(received) == 1
    assert received[0][1] == {"fail2ban_mode": fail2ban.SSHD}


def test_stock_nftables_getter_escaped_braces_pass_action_readiness() -> None:
    actionstart = (
        "nft add table inet f2b-table; "
        "nft -- add chain inet f2b-table f2b-chain "
        "{ type filter hook input priority -1; }; "
        "nft add set inet f2b-table <addr_set> "
        "{ type ipv4_addr; flags interval; }; "
        "nft add rule inet f2b-table f2b-chain tcp dport { <port> } "
        "ip saddr @<addr_set> reject"
    )
    actionban = r"nft add element inet f2b-table <addr_set> \{ <ip> \}"
    actionunban = r"nft delete element inet f2b-table <addr_set> \{ <ip> \}"
    sections = {
        "actionstart": actionstart,
        "actionban": actionban,
        "actionunban": actionunban,
        "port": "ssh",
        "protocol": "tcp",
        "chain_hook": "input",
        "blocktype": "reject type icmp port-unreachable",
    }
    getter = "".join(
        f"__BLUEFIRE_FAIL2BAN__{name}\n{value}\n__BLUEFIRE_FAIL2BAN__end\n"
        for name, value in sections.items()
    )

    assert fail2ban.parse_action(getter, "nftables") == {
        "name": "nftables",
        "actionstart": actionstart,
        "actionban": actionban,
        "actionunban": actionunban,
        "port": 22,
    }


def test_runtime_verification_retains_raw_stock_config_action_and_clean_control(
    monkeypatch, tmp_path: Path
) -> None:
    run = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    run.containers = {"web": "web-id", "inet": "inet-id"}
    run.manifest["containers"] = {
        "web": {"addresses": {"edge": "10.0.0.3"}},
        "inet": {"addresses": {"edge": "10.0.0.4"}},
    }
    run.write = lambda: None
    runtime = {
        "package_version": fail2ban.PACKAGE_VERSION,
        "nftables_package_version": "1.0.9-1build1",
        "action": "nftables",
        "backend": "systemd",
        "maxretry": 5,
        "findtime_seconds": 600,
        "bantime_seconds": 600,
        "journalmatch": "_SYSTEMD_UNIT=sshd.service + _COMM=sshd",
        "stock_configuration": True,
    }
    action = {
        "name": "nftables",
        "actionstart": "nft add table inet f2b-table",
        "actionban": "nft add element inet f2b-table addr-set-sshd { <ip> }",
        "actionunban": "nft delete element inet f2b-table addr-set-sshd { <ip> }",
        "port": 22,
    }
    identity = {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": "10.0.0.4",
    }
    cursor = SimpleNamespace(before_status="Status for the jail: sshd", before_nft='{"nftables": []}')
    control = {
        **identity,
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {"connected": True, "returncode": 0, "banner_prefix": "SSH-2.0-"},
    }
    monkeypatch.setattr(fail2ban, "parse_runtime", lambda text: runtime if text == "runtime\n" else None)
    monkeypatch.setattr(
        fail2ban,
        "parse_action",
        lambda text, name: action if (text, name) == ("action\n", "nftables") else None,
    )
    monkeypatch.setattr(fail2ban, "control_identity", lambda spec, addresses: identity, raising=False)
    monkeypatch.setattr(fail2ban, "cursor_probe", lambda: "cursor probe", raising=False)
    monkeypatch.setattr(fail2ban, "tcp_probe", lambda target: f"tcp probe {target}", raising=False)
    monkeypatch.setattr(fail2ban, "parse_cursor", lambda text, **fields: cursor, raising=False)
    monkeypatch.setattr(
        fail2ban,
        "parse_tcp",
        lambda returncode, stdout, stderr="": {
            "connected": returncode == 0,
            "returncode": returncode,
            "banner_prefix": "SSH-2.0-" if stdout.startswith("SSH-2.0-") else None,
        },
        raising=False,
    )
    monkeypatch.setattr(
        fail2ban,
        "verify_control",
        lambda found, status, nft, tcp: (
            control
            if (found, status, nft, tcp["connected"])
            == (identity, cursor.before_status, cursor.before_nft, True)
            else None
        ),
        raising=False,
    )

    def execute(identifier: str, _script: str, _timeout: float, tag: str):
        responses = {
            "engine:fail2ban-runtime": ("web-id", 0, "runtime\n", ""),
            "engine:fail2ban-action": ("web-id", 0, "action\n", ""),
            "engine:fail2ban-control": ("web-id", 0, "cursor\n", ""),
            "engine:fail2ban-control-tcp": (
                "inet-id",
                0,
                "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n",
                "",
            ),
        }
        expected, returncode, stdout, stderr = responses[tag]
        assert identifier == expected
        return subprocess.CompletedProcess([], returncode, stdout, stderr)

    run.execute = execute
    run.verify_fail2ban()

    record = run.manifest["fail2ban"]
    assert record["verified"] is True
    assert record["stock_configuration"] is True
    assert record["package"]["observed_version"] == fail2ban.PACKAGE_VERSION
    assert record["nftables_package"]["observed_version"] == "1.0.9-1build1"
    assert record["jail"] == {
        "name": "sshd",
        "enabled": True,
        "backend": "systemd",
        "banaction": "nftables",
        "port": 22,
        "maxretry": 5,
        "findtime_seconds": 600,
        "bantime_seconds": 600,
        "journalmatch": "_SYSTEMD_UNIT=sshd.service + _COMM=sshd",
    }
    assert record["action"] == action
    assert record["control"] == control
    assert (tmp_path / record["raw"]["runtime"]).read_text() == "runtime\n"
    assert (tmp_path / record["raw"]["action"]).read_text() == "action\n"
    assert (tmp_path / record["raw"]["control"]["cursor"]).read_text() == "cursor\n"
    tcp_receipt = json.loads((tmp_path / record["raw"]["control"]["tcp"]).read_text())
    assert tcp_receipt == {
        "returncode": 0,
        "stdout": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n",
        "stderr": "",
    }
    assert run.fail2ban_completion_error(False) is None
    assert run.fail2ban_completion_error(True) == "the ordinary fail2ban cost did not measure"


def _closed_attempt(
    monkeypatch,
    tmp_path: Path,
    *,
    reason: str = "published-step-denial-absent",
    step_id: str = "s02",
):
    run = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    run.containers = {"web": "web-id", "attacker": "attacker-id", "inet": "inet-id"}
    record = run.manifest["fail2ban"]
    record["verified"] = True
    record["control"] = {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": "10.0.0.4",
        "clean": {"status_banned": False, "nft_banned": False},
        "tcp22": {"connected": True, "returncode": 0, "banner_prefix": "SSH-2.0-"},
    }
    run.write = lambda: None
    cursor = SimpleNamespace(
        step=step_id,
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
        journal_cursor="s=41",
        fail2ban_offset=120,
        before_status="before status",
        before_nft="before nft",
    )
    candidate = {
        "schema": EFFECT_SCHEMA,
        "response_id": fail2ban.RESPONSE_ID,
        "step": step_id,
        "source_host": "attacker",
        "target_host": "web",
        "source_ip": "10.0.0.2",
        "proved": False,
        "reason": reason,
        "ssh_denial": None,
        "jail": "sshd",
        "ticket": {
            "before_banned": False,
            "after_banned": reason == "published-step-denial-absent",
            "currently_banned": int(reason == "published-step-denial-absent"),
            "total_banned": int(reason == "published-step-denial-absent"),
        },
        "nftables": (
            {
                "family": "inet",
                "table": "f2b-table",
                "chain": "f2b-chain",
                "set": "addr-set-sshd",
                "source_ip": "10.0.0.2",
                "protocol": "tcp",
                "port": 22,
                "verdict": "reject",
            }
            if reason == "published-step-denial-absent"
            else None
        ),
        "effect": {
            "attacker_tcp22": ("denied" if reason == "published-step-denial-absent" else "connected"),
            "control_tcp22": "connected",
        },
        "journal": {"records": 1, "failed_records": 1, "transports": ["syslog"]},
        "fail2ban": {"ban_records": int(reason == "published-step-denial-absent")},
        "control": {"host": "inet", "source_ip": "10.0.0.4"},
    }
    monkeypatch.setattr(fail2ban, "cursor_probe", lambda: "cursor probe", raising=False)
    monkeypatch.setattr(fail2ban, "tcp_probe", lambda target: f"tcp probe {target}", raising=False)
    monkeypatch.setattr(fail2ban, "parse_cursor", lambda text, **identity: cursor, raising=False)
    monkeypatch.setattr(
        fail2ban,
        "finish_probe",
        lambda found: "finish probe" if found is cursor else "",
        raising=False,
    )
    monkeypatch.setattr(
        fail2ban,
        "parse_tcp",
        lambda returncode, stdout, stderr="": {"connected": not returncode},
        raising=False,
    )
    monkeypatch.setattr(fail2ban, "parse_attempt", lambda *args, **kwargs: dict(candidate), raising=False)

    def execute(identifier: str, _script: str, _timeout: float, tag: str):
        responses = {
            "engine:fail2ban-cursor": ("web-id", 0, "cursor markers\n", ""),
            "engine:fail2ban-finish": ("web-id", 0, "finish markers\n", ""),
            "engine:fail2ban-attacker-tcp": (
                "attacker-id",
                1,
                "",
                "bash: connect: Connection refused\nbash: line 1: /dev/tcp/web/22: Connection refused\n",
            ),
            "engine:fail2ban-step-control-tcp": (
                "inet-id",
                0,
                "SSH-2.0-OpenSSH_9.6p1\r\n",
                "",
            ),
        }
        expected, returncode, stdout, stderr = responses[tag]
        assert identifier == expected
        return subprocess.CompletedProcess([], returncode, stdout, stderr)

    run.execute = execute
    token = run.fail2ban_cursor(
        step_id=step_id,
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
    )
    run.fail2ban_finish(token)
    return run, token, candidate


def test_attempt_stays_unproved_until_exact_published_ssh_denial_rewrites_same_raw_record(
    monkeypatch, tmp_path: Path
) -> None:
    run, token, candidate = _closed_attempt(monkeypatch, tmp_path)
    step = run.manifest["fail2ban"]["raw"]["steps"]["s02"]
    effect_path = tmp_path / step["files"]["effect"]

    assert step["proved"] is False
    assert step["reason"] == "published-step-denial-absent"
    assert json.loads(effect_path.read_text()) == candidate
    assert run.manifest["fail2ban"]["effects"] == []
    assert (tmp_path / step["files"]["cursor"]).read_text() == "cursor markers\n"
    assert (tmp_path / step["files"]["finish"]).read_text() == "finish markers\n"
    attacker_tcp = json.loads((tmp_path / step["files"]["attacker_tcp"]).read_text())
    assert attacker_tcp == {
        "returncode": 1,
        "stdout": "",
        "stderr": ("bash: connect: Connection refused\nbash: line 1: /dev/tcp/web/22: Connection refused\n"),
    }
    assert json.loads((tmp_path / step["files"]["control_tcp"]).read_text())["returncode"] == 0

    calls = []

    def prove(attempt, **identity):
        calls.append((attempt, identity))
        denial = identity.pop("ssh_denial")
        assert identity == {
            "step": "s02",
            "source_host": "attacker",
            "target_host": "web",
            "source_ip": "10.0.0.2",
        }
        return {**attempt, "proved": True, "reason": None, "ssh_denial": dict(denial)}

    monkeypatch.setattr(fail2ban, "prove_attempt", prove, raising=False)
    denial = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    proof = run.fail2ban_proof(
        token,
        step_id="s02",
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
        ssh_denial=denial,
    )

    assert len(calls) == 1
    assert proof is not None and proof["ssh_denial"] == denial
    assert json.loads(effect_path.read_text()) == proof
    assert step["proved"] is True
    assert step["reason"] is None
    assert run.manifest["fail2ban"]["effects"] == [proof]


def test_prerequisite_and_published_command_keep_two_phase_scoped_windows(
    monkeypatch, tmp_path: Path
) -> None:
    run, prerequisite_token, prerequisite = _closed_attempt(
        monkeypatch,
        tmp_path,
        reason="source-not-banned",
        step_id="s09",
    )
    second_cursor = SimpleNamespace(
        step="s09",
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
        journal_cursor="s=42",
        fail2ban_offset=240,
        before_status="second before status",
        before_nft="second before nft",
    )
    command = deepcopy(prerequisite)
    command.update(
        {
            "reason": "published-step-denial-absent",
            "ticket": {
                "before_banned": False,
                "after_banned": True,
                "currently_banned": 1,
                "total_banned": 1,
            },
            "nftables": {
                "family": "inet",
                "table": "f2b-table",
                "chain": "f2b-chain",
                "set": "addr-set-sshd",
                "source_ip": "10.0.0.2",
                "protocol": "tcp",
                "port": 22,
                "verdict": "reject",
            },
            "effect": {"attacker_tcp22": "denied", "control_tcp22": "connected"},
            "fail2ban": {"ban_records": 1},
        }
    )
    monkeypatch.setattr(fail2ban, "parse_cursor", lambda *args, **kwargs: second_cursor)
    monkeypatch.setattr(fail2ban, "finish_probe", lambda cursor: "finish probe")
    monkeypatch.setattr(fail2ban, "parse_attempt", lambda *args, **kwargs: dict(command))

    command_token = run.fail2ban_cursor(
        step_id="s09",
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
    )
    run.fail2ban_finish(command_token)
    denial = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    monkeypatch.setattr(
        fail2ban,
        "prove_attempt",
        lambda attempt, **identity: {
            **attempt,
            "proved": True,
            "reason": None,
            "ssh_denial": dict(identity["ssh_denial"]),
        },
    )
    proof = run.fail2ban_proof(
        command_token,
        step_id="s09",
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
        ssh_denial=denial,
    )

    raw = run.manifest["fail2ban"]["raw"]
    assert set(raw["prerequisites"]) == {"s09"}
    assert set(raw["steps"]) == {"s09"}
    prereq_raw = raw["prerequisites"]["s09"]
    command_raw = raw["steps"]["s09"]
    assert prereq_raw["proved"] is False
    assert prereq_raw["reason"] == "source-not-banned"
    assert all("/steps/s09/prerequisite/" in path for path in prereq_raw["files"].values())
    assert json.loads((tmp_path / prereq_raw["files"]["effect"]).read_text()) == prerequisite
    assert command_raw["proved"] is True
    assert command_raw["reason"] is None
    assert all("/steps/s09/step/" in path for path in command_raw["files"].values())
    assert json.loads((tmp_path / command_raw["files"]["effect"]).read_text()) == proof
    assert run.manifest["fail2ban"]["effects"] == [proof]
    assert run._fail2ban_attempts[id(prerequisite_token)]["phase"] == "prerequisite"
    with pytest.raises(engine.EngineError, match="already opened twice"):
        run.fail2ban_cursor(
            step_id="s09",
            source_host="attacker",
            target_host="web",
            source_ip="10.0.0.2",
        )

    complete = _ordinary_run(monkeypatch, tmp_path)
    complete.manifest["fail2ban"]["raw"]["prerequisites"] = deepcopy(raw["prerequisites"])
    complete.manifest["fail2ban"]["raw"]["steps"] = deepcopy(raw["steps"])
    monkeypatch.setattr(fail2ban, "ordinary_record", lambda **values: {"measured": True})
    complete.measure_fail2ban_ordinary()
    assert complete.fail2ban_completion_error(True) is None


def test_denied_prerequisite_remains_the_canonical_step_attempt(monkeypatch, tmp_path: Path) -> None:
    run, token, _candidate = _closed_attempt(monkeypatch, tmp_path, step_id="t09")
    monkeypatch.setattr(
        fail2ban,
        "prove_attempt",
        lambda attempt, **identity: {
            **attempt,
            "proved": True,
            "reason": None,
            "ssh_denial": dict(identity["ssh_denial"]),
        },
    )
    denial = {
        "phase": "prerequisite",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }

    proof = run.fail2ban_proof(
        token,
        step_id="t09",
        source_host="attacker",
        target_host="web",
        source_ip="10.0.0.2",
        ssh_denial=denial,
    )

    raw = run.manifest["fail2ban"]["raw"]
    assert raw["prerequisites"] == {}
    assert raw["steps"]["t09"]["proved"] is True
    assert all("/steps/t09/prerequisite/" in path for path in raw["steps"]["t09"]["files"].values())
    assert proof is not None and proof["ssh_denial"] == denial


def test_engine_rejects_malformed_ssh_denial_before_runtime_proof(monkeypatch, tmp_path: Path) -> None:
    run, token, candidate = _closed_attempt(monkeypatch, tmp_path)
    monkeypatch.setattr(
        fail2ban,
        "prove_attempt",
        lambda *args, **kwargs: pytest.fail("malformed receipt reached the pure proof"),
        raising=False,
    )
    valid = {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }
    malformed = [
        {key: value for key, value in valid.items() if key != "phase"},
        {**valid, "extra": True},
        {**valid, "phase": "setup"},
        {**valid, "target_host": "build"},
        {**valid, "target_port": True},
        {**valid, "exit_code": 70},
        {**valid, "reason": "connection-timed-out"},
    ]

    for receipt in malformed:
        with pytest.raises(engine.EngineError, match="exact published-step SSH denial"):
            run.fail2ban_proof(
                token,
                step_id="s02",
                source_host="attacker",
                target_host="web",
                source_ip="10.0.0.2",
                ssh_denial=receipt,
            )

    step = run.manifest["fail2ban"]["raw"]["steps"]["s02"]
    assert step["proved"] is False
    assert json.loads((tmp_path / step["files"]["effect"]).read_text()) == candidate
    assert run.manifest["fail2ban"]["effects"] == []


def test_no_ban_attempt_keeps_canonical_negative_effect(monkeypatch, tmp_path: Path) -> None:
    run, token, candidate = _closed_attempt(monkeypatch, tmp_path, reason="source-not-banned")
    monkeypatch.setattr(fail2ban, "prove_attempt", lambda *args, **kwargs: None, raising=False)
    denial = {
        "phase": "prerequisite",
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }

    assert (
        run.fail2ban_proof(
            token,
            step_id="s02",
            source_host="attacker",
            target_host="web",
            source_ip="10.0.0.2",
            ssh_denial=denial,
        )
        is None
    )
    step = run.manifest["fail2ban"]["raw"]["steps"]["s02"]
    assert step["reason"] == "source-not-banned"
    assert run.manifest["fail2ban"]["raw"]["prerequisites"] == {}
    assert all("/steps/s02/prerequisite/" in path for path in step["files"].values())
    assert json.loads((tmp_path / step["files"]["effect"]).read_text()) == candidate
    assert run.manifest["fail2ban"]["effects"] == []


def test_probe_failure_retains_identity_bound_evidence_error_and_halts(monkeypatch, tmp_path: Path) -> None:
    run = engine.Run(
        a_spec(),
        "range.yaml",
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    run.containers = {"web": "web-id"}
    run.manifest["fail2ban"]["verified"] = True
    run.write = lambda: None
    run.execute = lambda *args, **kwargs: subprocess.CompletedProcess([], 0, "bad cursor\n", "")
    monkeypatch.setattr(fail2ban, "EFFECT_SCHEMA", EFFECT_SCHEMA, raising=False)
    monkeypatch.setattr(fail2ban, "cursor_probe", lambda: "cursor probe", raising=False)
    monkeypatch.setattr(
        fail2ban,
        "parse_cursor",
        lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("bad markers")),
        raising=False,
    )

    with pytest.raises(engine.EngineError, match="could not open"):
        run.fail2ban_cursor(
            step_id="s02",
            source_host="attacker",
            target_host="web",
            source_ip="10.0.0.2",
        )

    record = run.manifest["fail2ban"]
    step = record["raw"]["steps"]["s02"]
    effect = json.loads((tmp_path / step["files"]["effect"]).read_text())
    assert effect["proved"] is False
    assert effect["reason"] == "evidence-error"
    assert (effect["step"], effect["source_host"], effect["target_host"], effect["source_ip"]) == (
        "s02",
        "attacker",
        "web",
        "10.0.0.2",
    )
    assert effect["files"] == step["files"]
    assert record["effects"] == []
    assert "bad markers" in record["error"]


def _ordinary_run(
    monkeypatch,
    tmp_path: Path,
    *,
    ticket_banned: set[str] | None = None,
    nft_banned: set[str] | None = None,
):
    ticket_banned = set(ticket_banned or ())
    nft_banned = set(ticket_banned if nft_banned is None else nft_banned)
    monkeypatch.setattr(fail2ban, "ORDINARY_JOBS", ORDINARY_JOBS, raising=False)
    spec = range_spec.load(RANGE_ONE)
    run = engine.Run(
        spec,
        str(RANGE_ONE),
        tmp_path,
        None,
        0,
        fail2ban_mode=fail2ban.SSHD,
    )
    run.containers = {
        "attacker": "attacker-id",
        "inet": "inet-id",
        "client": "client-id",
        "web": "web-id",
        "build": "build-id",
    }
    run.manifest["containers"] = {
        "attacker": {"addresses": {"edge": "10.0.0.2"}},
        "inet": {"addresses": {"edge": "10.0.0.5"}},
        "web": {"addresses": {"edge": "10.0.0.3"}},
        "client": {"addresses": {"edge": "10.0.0.4"}},
        "build": {"addresses": {"inside": "10.0.1.4"}},
    }
    run.manifest["fail2ban"]["verified"] = True
    run.manifest["fail2ban"]["control"] = {
        "host": "inet",
        "target_host": "web",
        "network": "edge",
        "source_ip": "10.0.0.5",
    }
    run.manifest["activity"]["jobs"] = {}
    runtime_root = tmp_path / "raw/response/fail2ban"
    (runtime_root / "control").mkdir(parents=True, exist_ok=True)
    for relative in ("runtime.txt", "action.txt", "control/cursor.txt", "control/tcp.txt"):
        (runtime_root / relative).write_text(f"{relative}\n")
    run.manifest["fail2ban"]["raw"].update(
        {
            "runtime": "raw/response/fail2ban/runtime.txt",
            "action": "raw/response/fail2ban/action.txt",
            "control": {
                "cursor": "raw/response/fail2ban/control/cursor.txt",
                "tcp": "raw/response/fail2ban/control/tcp.txt",
            },
            "steps": {},
            "prerequisites": {},
        }
    )
    auth = tmp_path / "raw/hosts/web/var/log/auth.log"
    auth.parent.mkdir(parents=True, exist_ok=True)
    auth.write_text("accepted receipts\n")
    monitor = tmp_path / "raw/hosts/build/run/bluefire/job-monitor/output"
    monitor.parent.mkdir(parents=True, exist_ok=True)
    monitor.write_text("complete web and db port output\n")
    for index, (name, source_host, _target_host, _account) in enumerate(ORDINARY_JOBS, 1):
        if name == "monitor":
            relative = "raw/hosts/build/run/bluefire/job-monitor/state"
            text = f"{index} 493920\n"
        else:
            relative = f"raw/hosts/{source_host}/run/bluefire/job-{name}/runs"
            text = f"{index}\n"
        state = tmp_path / relative
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(text)
        run.manifest["activity"]["jobs"][name] = {"runs": index - 1}
    cursor = SimpleNamespace(before_status="Status for the jail: sshd", before_nft='{"nftables": []}')
    monkeypatch.setattr(fail2ban, "cursor_probe", lambda: "cursor probe", raising=False)
    monkeypatch.setattr(fail2ban, "tcp_probe", lambda target: f"tcp probe {target}", raising=False)
    monkeypatch.setattr(fail2ban, "parse_cursor", lambda *args, **kwargs: cursor, raising=False)
    monkeypatch.setattr(
        fail2ban,
        "parse_status",
        lambda _text, source_ip: {
            "banned": source_ip in ticket_banned,
            "currently_banned": len(ticket_banned),
            "total_banned": len(ticket_banned),
            "banned_ips": sorted(ticket_banned),
        },
        raising=False,
    )
    monkeypatch.setattr(
        fail2ban,
        "nft_ban",
        lambda _text, source_ip: (
            {"source_ip": source_ip, "protocol": "tcp", "port": 22, "verdict": "reject"}
            if source_ip in nft_banned
            else None
        ),
        raising=False,
    )
    monkeypatch.setattr(
        fail2ban,
        "parse_tcp",
        lambda returncode, stdout, stderr="": {
            "connected": True,
            "returncode": returncode,
            "banner_prefix": "SSH-2.0-",
        },
        raising=False,
    )

    def execute(identifier: str, _script: str, _timeout: float, tag: str):
        if tag == "engine:fail2ban-ordinary":
            assert identifier == "web-id"
            return subprocess.CompletedProcess([], 0, "ordinary cursor markers\n", "")
        assert (identifier, tag) == ("client-id", "engine:fail2ban-ordinary-tcp")
        return subprocess.CompletedProcess([], 0, "SSH-2.0-OpenSSH_9.6p1\r\n", "")

    run.execute = execute
    run.write = lambda: None
    return run


@pytest.mark.parametrize(
    ("banned", "expected"),
    [
        ({"10.0.0.4"}, {("client", "web", "edge", 22)}),
        (
            {"10.0.0.2", "10.0.0.4"},
            {("attacker", "web", "edge", 22), ("client", "web", "edge", 22)},
        ),
    ],
    ids=["client-only", "attacker-and-client"],
)
def test_live_ordinary_snapshot_names_only_exact_ticket_and_nft_reject_edges(
    monkeypatch,
    tmp_path: Path,
    banned: set[str],
    expected: set[tuple[str, str, str, int]],
) -> None:
    run = _ordinary_run(monkeypatch, tmp_path, ticket_banned=banned)

    checks, rejections = run.snapshot_fail2ban_ordinary()

    assert all(item["pass"] for item in checks)
    assert rejections == expected
    assert ("client", "web", "edge", 80) not in rejections
    assert ("client", "db", "inside", 3306) not in rejections
    raw = run.manifest["fail2ban"]["raw"]["ordinary"]
    assert set(raw) == {"cursor", "status", "nft", "tcp"}


def test_live_ordinary_snapshot_fails_closed_when_ticket_and_nft_disagree(
    monkeypatch, tmp_path: Path
) -> None:
    run = _ordinary_run(
        monkeypatch,
        tmp_path,
        ticket_banned={"10.0.0.4"},
        nft_banned=set(),
    )

    checks, rejections = run.snapshot_fail2ban_ordinary()

    client = next(item for item in checks if item["subject"] == "client -> web@edge:22")
    assert client["pass"] is False
    assert rejections == set()


def test_declared_fail2ban_control_is_never_relaxed_to_a_rejection(monkeypatch, tmp_path: Path) -> None:
    run = _ordinary_run(monkeypatch, tmp_path, ticket_banned={"10.0.0.5"})

    checks, rejections = run.snapshot_fail2ban_ordinary()

    control = next(item for item in checks if item["subject"] == "inet -> web@edge:22")
    assert control["check"] == "response: clean control state"
    assert control["pass"] is False
    assert ("inet", "web", "edge", 22) not in rejections


def test_response_off_takes_no_ordinary_snapshot(tmp_path: Path) -> None:
    run = engine.Run(a_spec(), "range.yaml", tmp_path, None, 0)

    assert run.snapshot_fail2ban_ordinary() == ([], set())
    assert run.manifest["fail2ban"] is None


def test_completed_snapshot_is_reused_without_overwriting_raw_evidence(monkeypatch, tmp_path: Path) -> None:
    run = _ordinary_run(monkeypatch, tmp_path, ticket_banned={"10.0.0.4"})
    first_checks, first_rejections = run.snapshot_fail2ban_ordinary()
    cursor = tmp_path / run.manifest["fail2ban"]["raw"]["ordinary"]["cursor"]
    first_text = cursor.read_text()
    run.execute = lambda *args, **kwargs: pytest.fail("a completed snapshot was executed twice")

    second_checks, second_rejections = run.snapshot_fail2ban_ordinary()

    assert [item["pass"] for item in second_checks] == [item["pass"] for item in first_checks]
    assert second_rejections == first_rejections
    assert cursor.read_text() == first_text


def test_ordinary_cost_uses_copied_launch_success_and_live_source_receipts(
    monkeypatch, tmp_path: Path
) -> None:
    run = _ordinary_run(monkeypatch, tmp_path)
    captured = {}

    def ordinary_record(**values):
        captured.update(values)
        return {
            "source_host": values["source_host"],
            "source_ip": values["source_ip"],
            "banned": False,
            "tcp22": values["tcp"],
            "jobs": [{**job, "refused": job["runs"] - job["successes"]} for job in values["jobs"]],
            "measured": True,
        }

    monkeypatch.setattr(fail2ban, "ordinary_record", ordinary_record, raising=False)
    checks, rejections = run.snapshot_fail2ban_ordinary()
    assert seal.passed(checks) and not rejections
    run.execute = lambda *args, **kwargs: pytest.fail("ordinary measurement repeated the live probe")
    run.measure_fail2ban_ordinary()

    record = run.manifest["fail2ban"]
    assert record["ordinary"]["measured"] is True
    assert (captured["source_host"], captured["source_ip"]) == ("client", "10.0.0.4")
    assert len(captured["jobs"]) == 6
    assert all(
        set(job) == {"name", "source_host", "target_host", "account", "runs", "successes"}
        for job in captured["jobs"]
    )
    raw = record["raw"]["ordinary"]
    receipts = json.loads((tmp_path / raw["counters"]).read_text())
    assert [item["name"] for item in receipts] == [item[0] for item in ORDINARY_JOBS]
    assert set(receipts[0]) == {
        "name",
        "source_host",
        "target_host",
        "account",
        "path",
        "format",
        "text",
    }
    monitor = next(item for item in receipts if item["name"] == "monitor")
    assert monitor["format"] == "launch-count-next-due-minute"
    assert len(monitor["text"].split()) == 2
    assert raw["activity"]["monitor"] == {
        "launched": "raw/hosts/build/run/bluefire/job-monitor/state",
        "successes": "raw/hosts/build/run/bluefire/job-monitor/output",
    }
    assert (tmp_path / raw["cursor"]).read_text() == "ordinary cursor markers\n"
    assert (tmp_path / raw["status"]).read_text() == "Status for the jail: sshd\n"
    assert (tmp_path / raw["nft"]).read_text() == '{"nftables": []}\n'
    assert json.loads((tmp_path / raw["tcp"]).read_text())["stdout"].startswith("SSH-2.0-")
    assert run.fail2ban_completion_error(True) is None


def test_missing_ordinary_success_receipt_is_inconclusive_and_fails_evidence(
    monkeypatch, tmp_path: Path
) -> None:
    run = _ordinary_run(monkeypatch, tmp_path)
    checks, rejections = run.snapshot_fail2ban_ordinary()
    assert seal.passed(checks) and not rejections
    (tmp_path / "raw/hosts/build/run/bluefire/job-monitor/output").unlink()
    monkeypatch.setattr(
        fail2ban,
        "ordinary_record",
        lambda **values: pytest.fail("missing raw success evidence reached the ordinary parser"),
        raising=False,
    )

    with pytest.raises(engine.EngineError, match="ordinary fail2ban evidence failed"):
        run.measure_fail2ban_ordinary()

    record = run.manifest["fail2ban"]
    assert record["ordinary"]["measured"] is False
    assert "no copied success evidence" in record["ordinary"]["error"]
    assert record["error"] == record["ordinary"]["error"]


def test_successful_run_becomes_invalid_when_fail2ban_evidence_failed() -> None:
    assert engine.outcome(
        (0, "sealed", None),
        True,
        True,
        {"passed": True},
        None,
        None,
        "ordinary evidence absent",
    ) == (
        engine.EXIT_INVALID,
        "invalid",
        "the fail2ban evidence failed: ordinary evidence absent",
    )
