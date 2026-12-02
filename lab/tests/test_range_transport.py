"""The opt-in SSH transport used by later range-path steps.

Nothing here starts Docker or SSH. The tests validate the closed spec contract
and inspect the exact argv that the path executor will later launch.
"""

import copy
import shlex
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from bluefire_lab.range import spec as range_spec
from bluefire_lab.range import transport

RANGE_ONE = Path(__file__).parents[1] / "range" / "range-one.yaml"
PASSWORD_FILE = "/tmp/bluefire/selected-password"
PASSWORD_LIST = "/tmp/credstuffuserpass.txt"
KEY_FILE = "/tmp/bluefire/selected-key"
PRIOR = (SimpleNamespace(id="s01", host="attacker", to=("web",)),)


def configured_spec(
    *,
    known_target: str = "web",
    source_packages: tuple[str, ...] = ("openssh-client", "sshpass"),
) -> range_spec.Spec:
    found = range_spec.load(RANGE_ONE)
    hosts = dict(found.hosts)
    attacker = hosts["attacker"]
    hosts["attacker"] = replace(
        attacker,
        packages=source_packages,
        known_hosts=(range_spec.KnownHosts("root", (known_target,)),),
    )
    return replace(found, hosts=hosts)


def contract(kind: str = "password") -> dict:
    credential_paths = {
        "password": PASSWORD_FILE,
        "password-list": PASSWORD_LIST,
        "key": KEY_FILE,
    }
    return {
        "kind": "ssh",
        "source": "attacker",
        "target": "web",
        "account": "webadmin",
        "credential": {
            "kind": kind,
            "path": credential_paths.get(kind, PASSWORD_FILE),
            "from_step": "s01",
        },
    }


def parse(
    value: object | None = None,
    *,
    spec: range_spec.Spec | None = None,
    prior=PRIOR,
    step_host: str = "web",
    step_account: str = "webadmin",
) -> transport.SshTransport | None:
    return transport.parse(
        contract() if value is None else value,
        spec=spec or configured_spec(),
        step_id="s02",
        step_host=step_host,
        step_account=step_account,
        prior_steps=prior,
    )


def test_transport_is_opt_in_and_absent_keeps_the_legacy_step_contract() -> None:
    assert (
        transport.parse(
            None,
            spec=range_spec.load(RANGE_ONE),
            step_id="s02",
            step_host="web",
            step_account="webadmin",
            prior_steps=(),
        )
        is None
    )


def test_a_password_route_is_validated_against_the_range_and_earlier_step() -> None:
    found = parse()

    assert found == transport.SshTransport(
        source="attacker",
        target="web",
        account="webadmin",
        credential=transport.Credential(
            kind="password",
            path=PASSWORD_FILE,
            from_step="s01",
        ),
    )


def test_password_argv_starts_on_attacker_and_keeps_the_secret_in_its_file() -> None:
    spec = configured_spec()
    hosts = dict(spec.hosts)
    web = hosts["web"]
    test_password = "DoNotInjectThisPassword"  # pragma: allowlist secret
    hosts["web"] = replace(
        web,
        accounts=tuple(
            replace(account, password=test_password) if account.name == "webadmin" else account
            for account in web.accounts
        ),
    )
    route = parse(spec=replace(spec, hosts=hosts))
    published = (
        "sh",
        "-c",
        "printf '%s\\n' \"$HOME\"; touch 'odd name'; printf '%s' '$(id)'",
    )

    found = transport.invocation(
        "attacker-container",
        route,
        "step:s02",
        "/tmp/stage",
        published,
    )

    assert found.docker_argv[:15] == (
        "docker",
        "exec",
        "--user",
        "root",
        "--workdir",
        "/tmp",
        "--env",
        "HOME=/root",
        "--env",
        "USER=root",
        "--env",
        "LOGNAME=root",
        "--env",
        "BLUEFIRE_TAG=step:s02",
        "attacker-container",
    )
    assert found.docker_argv[15:] == found.exec_argv
    assert "-i" not in found.docker_argv and "--interactive" not in found.docker_argv
    assert test_password not in "\0".join(found.docker_argv)

    process = found.exec_argv
    assert process[:5] == (
        "sh",
        "-c",
        process[2],
        "bluefire-ssh-transport",
        PASSWORD_FILE,
    )
    assert all(test in process[2] for test in ('-f "$credential"', '-r "$credential"', '-s "$credential"'))
    assert "exit 66" in process[2]
    assert process[5:8] == ("sshpass", "-f", PASSWORD_FILE)
    assert "StrictHostKeyChecking=yes" in process
    assert "UserKnownHostsFile=/root/.ssh/known_hosts" in process
    assert "GlobalKnownHostsFile=/dev/null" in process
    assert "ConnectTimeout=10" in process
    assert "ConnectionAttempts=1" in process
    assert "ControlMaster=no" in process
    assert process[-2:] == ("webadmin@web", found.remote_command)

    remote = shlex.split(found.remote_command)
    assert remote[:2] == ["sh", "-c"]
    script = shlex.split(remote[2])
    assert script[:4] == ["cd", "/tmp/stage", "&&", "exec"]
    assert script[4:9] == [
        "env",
        f"HOME={range_spec.home('webadmin')}",
        "USER=webadmin",
        "LOGNAME=webadmin",
        "BLUEFIRE_TAG=step:s02",
    ]
    assert script[9:] == list(published)


def test_timeout_cleanup_covers_the_tagged_source_and_remote_processes() -> None:
    route = parse()
    found = transport.invocation(
        "attacker-container",
        route,
        "step:s02",
        "/tmp",
        ("sh", "-c", "sleep 30"),
    )

    assert found.timeout_cleanup == (
        transport.TaggedCleanup("attacker", "root", "step:s02"),
        transport.TaggedCleanup("web", "webadmin", "step:s02"),
    )
    assert "BLUEFIRE_TAG=step:s02" in found.docker_argv
    assert "BLUEFIRE_TAG=step:s02" in shlex.split(shlex.split(found.remote_command)[2])
    with pytest.raises(ValueError, match="tag must be non-empty text"):
        transport.timeout_cleanup(route, "bad\ntag")


def test_key_argv_uses_only_the_referenced_identity_and_never_sshpass() -> None:
    spec = configured_spec(source_packages=("openssh-client",))
    route = parse(contract("key"), spec=spec)

    found = transport.invocation(
        "attacker-container",
        route,
        "cleanup:s02",
        "/tmp",
        ("sh", "-c", "rm -f -- 'odd name'"),
    )

    assert found.exec_argv[:5] == (
        "sh",
        "-c",
        found.exec_argv[2],
        "bluefire-ssh-transport",
        KEY_FILE,
    )
    assert "sshpass" not in found.exec_argv
    assert "BatchMode=yes" in found.exec_argv
    assert "PreferredAuthentications=publickey" in found.exec_argv
    assert "IdentitiesOnly=yes" in found.exec_argv
    assert "IdentityAgent=none" in found.exec_argv
    identity = found.exec_argv.index("-i")
    assert found.exec_argv[identity + 1] == KEY_FILE
    assert found.exec_argv[-2:] == ("webadmin@web", found.remote_command)


def test_a_password_list_route_logs_in_once_with_the_pair_the_guessing_found() -> None:
    route = parse(contract("password-list"))

    found = transport.invocation(
        "attacker-container",
        route,
        "step:s02",
        "/tmp",
        ("sh", "-c", "id -un"),
    )

    kept = "/run/bluefire/found-s01-webadmin.password"
    assert transport.found_file(route) == kept
    # One guarded sshpass with the found password's file: no list, no second try.
    assert found.exec_argv[:5] == ("sh", "-c", found.exec_argv[2], "bluefire-ssh-transport", kept)
    assert found.exec_argv[5:8] == ("sshpass", "-f", kept)
    assert found.exec_argv.count("sshpass") == 1
    assert PASSWORD_LIST not in found.exec_argv
    assert "NumberOfPasswordPrompts=1" in found.exec_argv
    assert found.exec_argv[-2:] == ("webadmin@web", found.remote_command)


AUTH = "2026-12-01T18:36:11.{:06d}+00:00 web sshd[{}]: {} password for {} from 10.20.0.2 port {} ssh2"


def auth_lines(*tried: tuple[str, str]) -> str:
    return "".join(
        AUTH.format(number, 900 + number, what, account, 44000 + number) + "\n"
        for number, (what, account) in enumerate(tried)
    )


def test_the_found_pair_is_the_accounts_entry_that_the_targets_own_log_shows_accepted() -> None:
    probe = transport.accepted_probe("10.20.0.2")
    text = auth_lines(
        ("Failed", "root"), ("Failed", "webadmin"), ("Accepted", "webadmin"), ("Failed", "root")
    )

    found = transport.accepted_pair(text, "10.20.0.2", "webadmin")

    assert "/var/log/auth.log" in probe and "10\\.20\\.0\\.2" in probe
    assert "invalid user" not in probe
    assert found == {
        "account": "webadmin",
        "entry": 2,
        "refused_before": 1,
        "accepted": text.splitlines()[2],
    }
    # A password the list holds first is entry 1, whatever other accounts were refused before it.
    first = auth_lines(("Failed", "root"), ("Accepted", "webadmin"))
    assert transport.accepted_pair(first, "10.20.0.2", "webadmin")["entry"] == 1


@pytest.mark.parametrize(
    ("text", "why"),
    [
        (auth_lines(("Failed", "webadmin")), "0 accepted passwords"),
        ("", "0 accepted passwords"),
        (auth_lines(("Accepted", "webadmin"), ("Accepted", "webadmin")), "2 accepted passwords"),
        (auth_lines(("Accepted", "siteadmin")), "not for the step's account webadmin"),
        (auth_lines(("Accepted", "webadmin")).replace("10.20.0.2", "10.20.0.9"), "not a password line"),
        ("an unrelated line\n", "not a password line"),
    ],
    ids=["none-accepted", "empty", "two-accepted", "another-account", "another-address", "another-line"],
)
def test_a_log_that_gives_no_clean_answer_names_no_pair(text: str, why: str) -> None:
    with pytest.raises(ValueError, match=why):
        transport.accepted_pair(text, "10.20.0.2", "webadmin")


def select(tmp_path: Path, listed: str | None, entry: int) -> tuple[subprocess.CompletedProcess, Path]:
    credential = tmp_path / "credentials"
    if listed is not None:
        credential.write_text(listed)
    route = parse(contract("password-list"))
    script = shlex.split(transport.select_script(route, entry))
    kept = tmp_path / "kept" / "found.password"
    # The script as the engine builds it, with this test's files in place of the range's.
    assert script[:4] == ["sh", "-c", script[2], "bluefire-found-pair"]
    assert script[4:] == [PASSWORD_LIST, "webadmin", str(entry), transport.found_file(route)]
    done = subprocess.run(
        [*script[:4], str(credential), "webadmin", str(entry), str(kept)],
        text=True,
        capture_output=True,
        check=False,
    )
    return done, kept


def test_the_selection_keeps_only_the_found_entrys_password_on_the_source(tmp_path: Path) -> None:
    listed = "someone:ignored\nwebadmin:first-try\nroot:toor\nwebadmin:the-found-one\nwebadmin:unused\n"

    done, kept = select(tmp_path, listed, 2)

    assert done.returncode == 0 and done.stdout == "" and done.stderr == ""
    assert kept.read_text() == "the-found-one\n"
    assert kept.stat().st_mode & 0o777 == 0o600
    # The engine's command line names the entry's place, never its password.
    assert "the-found-one" not in transport.select_script(parse(contract("password-list")), 2)


def test_the_selection_refuses_a_missing_list_or_entry_and_leaves_no_file(tmp_path: Path) -> None:
    missing_list, kept = select(tmp_path, None, 1)
    assert missing_list.returncode == 66 and not kept.exists()

    no_entry, kept = select(tmp_path, "webadmin:only\nsomeone:else\n", 2)
    assert no_entry.returncode == 67 and "no entry 2 for webadmin" in no_entry.stderr
    assert not kept.exists()

    no_password, kept = select(tmp_path, "webadmin:\n", 1)
    assert no_password.returncode == 68 and not kept.exists()

    with pytest.raises(ValueError, match="count from 1"):
        transport.select_script(parse(contract("password-list")), 0)
    with pytest.raises(ValueError, match="only a password-list credential"):
        transport.select_script(parse(), 1)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"kind": "local"}, "kind must be ssh"),
        ({"target": "build"}, "target 'build' must be the step's host 'web'"),
        ({"account": "ops"}, "account 'ops' must be the step's account 'webadmin'"),
        ({"source": "client"}, "source 'client' must be a built attacker host"),
    ],
)
def test_transport_endpoints_must_be_the_steps_real_ssh_route(change: dict, message: str) -> None:
    value = contract()
    value.update(change)
    prior = (SimpleNamespace(id="s01", host=value["source"], to=(value["target"],)),)

    with pytest.raises(range_spec.SpecError, match=message):
        parse(value, prior=prior)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"extra": True}, "credential has unknown keys: extra"),
        ({"kind": "token"}, "credential.kind must be one of password, password-list, key"),
        ({"path": "relative/password"}, "credential.path must be an absolute file path"),
        ({"path": "/tmp/../password"}, "credential.path must be an absolute file path"),
        ({"from_step": "s02"}, "must name an earlier path step"),
    ],
)
def test_credential_reference_is_closed_safe_and_from_an_earlier_step(change: dict, message: str) -> None:
    value = contract()
    value["credential"].update(change)

    with pytest.raises(range_spec.SpecError, match=message):
        parse(value)


def test_credential_step_must_run_on_source_and_name_target() -> None:
    with pytest.raises(range_spec.SpecError, match="ran on client, not source attacker"):
        parse(prior=(SimpleNamespace(id="s01", host="client", to=("web",)),))

    with pytest.raises(range_spec.SpecError, match="did not name target web in to"):
        parse(prior=(SimpleNamespace(id="s01", host="attacker", to=("inet",)),))


def test_source_must_have_the_ssh_tools_and_strict_known_host() -> None:
    with pytest.raises(range_spec.SpecError, match="needs the package openssh-client"):
        parse(spec=configured_spec(source_packages=("sshpass",)))

    with pytest.raises(range_spec.SpecError, match="password credential needs sshpass"):
        parse(spec=configured_spec(source_packages=("openssh-client",)))

    without_known_host = range_spec.load(RANGE_ONE)
    hosts = dict(without_known_host.hosts)
    hosts["attacker"] = replace(hosts["attacker"], known_hosts=())
    with pytest.raises(range_spec.SpecError, match="needs a known_hosts entry for web"):
        parse(spec=replace(without_known_host, hosts=hosts))


def test_engine_planted_files_and_keys_cannot_be_transport_credentials() -> None:
    spec = configured_spec()
    hosts = dict(spec.hosts)
    attacker = hosts["attacker"]
    hosts["attacker"] = replace(
        attacker,
        files=attacker.files + (range_spec.File(PASSWORD_FILE, "root", "root", "0600", text="not-used"),),
    )

    with pytest.raises(range_spec.SpecError, match="not a file or key planted by the range spec"):
        parse(spec=replace(spec, hosts=hosts))

    spec = configured_spec()
    hosts = dict(spec.hosts)
    attacker = hosts["attacker"]
    hosts["attacker"] = replace(
        attacker,
        keys=attacker.keys + (range_spec.Key("selected", "ed25519", "root", "selected-key"),),
    )
    value = contract("key")
    value["credential"]["path"] = "/root/.ssh/selected-key"
    with pytest.raises(range_spec.SpecError, match="not a file or key planted by the range spec"):
        parse(value, spec=replace(spec, hosts=hosts))


def test_target_must_offer_the_selected_authentication() -> None:
    spec = configured_spec()
    hosts = dict(spec.hosts)
    web = hosts["web"]
    hosts["web"] = replace(web, sshd=replace(web.sshd, password_auth=False))

    with pytest.raises(range_spec.SpecError, match="does not allow SSH password authentication"):
        parse(spec=replace(spec, hosts=hosts))

    # A key route does not depend on password authentication.
    assert parse(contract("key"), spec=replace(spec, hosts=hosts)).credential.kind == "key"

    value = contract()
    value["account"] = "ops"
    with pytest.raises(range_spec.SpecError, match="account ops has no planted SSH password"):
        parse(value, step_account="ops")


def test_source_and_target_must_share_a_range_network() -> None:
    spec = configured_spec(known_target="build")
    value = contract("key")
    value.update(target="build", account="deploy")
    prior = (SimpleNamespace(id="s01", host="attacker", to=("build",)),)

    with pytest.raises(range_spec.SpecError, match="shares no network with target build"):
        parse(value, spec=spec, prior=prior, step_host="build", step_account="deploy")


@pytest.mark.parametrize(
    ("workdir", "argv", "message"),
    [
        ("tmp", ("sh", "-c", "true"), "workdir must be an absolute path"),
        ("/tmp", (), "published argv must contain"),
        ("/tmp", ("sh", "bad\0argument"), "published argv must contain"),
    ],
)
def test_command_builder_refuses_invalid_remote_inputs(workdir, argv, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        transport.invocation("attacker-container", parse(), "step:s02", workdir, argv)


def test_root_is_a_valid_remote_workdir() -> None:
    found = transport.invocation(
        "attacker-container",
        parse(),
        "step:s02",
        "/",
        ("sh", "-c", "pwd"),
    )

    remote = shlex.split(found.remote_command)
    assert shlex.split(remote[2])[:4] == ["cd", "/", "&&", "exec"]


def test_top_level_transport_mapping_is_closed() -> None:
    value = contract()
    value["pass" + "word"] = "must never be accepted"

    with pytest.raises(range_spec.SpecError, match="transport has unknown keys: password"):
        parse(value)

    missing = copy.deepcopy(contract())
    del missing["credential"]
    with pytest.raises(range_spec.SpecError, match="transport lacks: credential"):
        parse(missing)
