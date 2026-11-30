"""CLI and engine wiring for the stock fail2ban sshd stopper."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from bluefire_lab import __main__ as cli
from bluefire_lab.range import engine, fail2ban, seal
from bluefire_lab.range.spec import Base, Host, Spec, Sshd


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
    assert received["args"] == (run.spec, tmp_path / "build")
    assert received["kwargs"] == {
        "ssh_response_mode": "off",
        "fail2ban_mode": fail2ban.SSHD,
    }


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
