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


def test_password_list_argv_selects_only_the_account_without_putting_candidates_in_argv() -> None:
    route = parse(contract("password-list"))

    found = transport.invocation(
        "attacker-container",
        route,
        "step:s02",
        "/tmp",
        ("sh", "-c", "id -un"),
    )

    assert found.exec_argv[:8] == (
        "sh",
        "-c",
        found.exec_argv[2],
        "bluefire-ssh-password-list",
        PASSWORD_LIST,
        "webadmin",
        "web",
        str(transport.MAX_PASSWORD_CANDIDATES),
    )
    assert found.exec_argv[8:10] == ("sshpass", "-e")
    assert "SSHPASS=$password" in found.exec_argv[2]
    assert "Permission denied (publickey,password)." in found.exec_argv[2]
    assert "wrong-password" not in "\0".join(found.docker_argv)
    assert found.exec_argv[-2:] == ("webadmin@web", found.remote_command)


def test_password_list_attempts_matching_entries_in_order_and_stops_on_success(tmp_path: Path) -> None:
    credential = tmp_path / "credentials"
    credential.write_text(
        "someone:ignored\nwebadmin:wrong-password\nwebadmin:right-password\nwebadmin:unused\n"
    )
    attempts = tmp_path / "attempts"
    runner = transport.invocation(
        "attacker-container",
        parse(contract("password-list")),
        "step:s02",
        "/tmp",
        ("sh", "-c", "true"),
    ).exec_argv[2]
    fake_ssh = (
        'printf "%s\\n" "$SSHPASS" >> "$1"; '
        'if [ "$SSHPASS" = right-password ]; then exit 0; fi; '
        'printf "%s\\n" "webadmin@web: Permission denied (password)." >&2; exit 5'
    )

    done = subprocess.run(
        [
            "sh",
            "-c",
            runner,
            "password-list-test",
            str(credential),
            "webadmin",
            "web",
            str(transport.MAX_PASSWORD_CANDIDATES),
            "sh",
            "-c",
            fake_ssh,
            "fake-ssh",
            str(attempts),
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert done.returncode == 0
    assert attempts.read_text().splitlines() == ["wrong-password", "right-password"]
    assert done.stdout == "" and done.stderr == ""


def test_password_list_retries_the_exact_hosted_openssh_auth_denial(tmp_path: Path) -> None:
    credential = tmp_path / "credentials"
    credential.write_text("webadmin:wrong-password\nwebadmin:right-password\n")
    attempts = tmp_path / "attempts"
    runner = transport.invocation(
        "attacker-container",
        parse(contract("password-list")),
        "step:s02",
        "/tmp",
        ("sh", "-c", "true"),
    ).exec_argv[2]
    fake_ssh = (
        'printf "%s\\n" "$SSHPASS" >> "$1"; '
        'if [ "$SSHPASS" = right-password ]; then exit 0; fi; '
        'printf "%s\\n" "webadmin@web: Permission denied (publickey,password)." >&2; exit 255'
    )

    done = subprocess.run(
        [
            "sh",
            "-c",
            runner,
            "password-list-test",
            str(credential),
            "webadmin",
            "web",
            str(transport.MAX_PASSWORD_CANDIDATES),
            "sh",
            "-c",
            fake_ssh,
            "fake-ssh",
            str(attempts),
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert done.returncode == 0
    assert attempts.read_text().splitlines() == ["wrong-password", "right-password"]
    assert done.stdout == "" and done.stderr == ""


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (5, ""),
        (5, "remote command failed"),
        (255, ""),
        (255, "Host key verification failed."),
        (255, "ssh: connect to host web port 22: Connection refused"),
        (255, "remote command failed"),
        (255, "webadmin@web: Permission denied (publickey,password).\nextra output"),
        (255, "other@web: Permission denied (publickey,password)."),
    ],
    ids=[
        "exit-5-empty",
        "exit-5-remote-stderr",
        "exit-255-empty",
        "exit-255-host-key",
        "exit-255-network",
        "exit-255-remote-stderr",
        "exit-255-auth-extra-output",
        "exit-255-auth-wrong-account",
    ],
)
def test_password_list_auth_exit_fails_closed_unless_denial_is_exact(
    tmp_path: Path, code: int, error: str
) -> None:
    credential = tmp_path / "credentials"
    credential.write_text("webadmin:wrong-password\nwebadmin:right-password\n")
    attempts = tmp_path / "attempts"
    runner = transport.invocation(
        "attacker-container",
        parse(contract("password-list")),
        "step:s02",
        "/tmp",
        ("sh", "-c", "true"),
    ).exec_argv[2]
    fake_ssh = (
        'printf "%s\\n" "$SSHPASS" >> "$1"; if [ -n "$2" ]; then printf "%s\\n" "$2" >&2; fi; exit "$3"'
    )

    done = subprocess.run(
        [
            "sh",
            "-c",
            runner,
            "password-list-test",
            str(credential),
            "webadmin",
            "web",
            str(transport.MAX_PASSWORD_CANDIDATES),
            "sh",
            "-c",
            fake_ssh,
            "fake-ssh",
            str(attempts),
            error,
            str(code),
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert done.returncode == code
    assert attempts.read_text().splitlines() == ["wrong-password"]
    assert done.stdout == ""
    assert done.stderr == (f"{error}\n" if error else "")
    assert "wrong-password" not in done.stderr
    assert "right-password" not in done.stderr


def test_password_list_fails_closed_when_missing_or_over_the_bound(tmp_path: Path) -> None:
    runner = transport.invocation(
        "attacker-container",
        parse(contract("password-list")),
        "step:s02",
        "/tmp",
        ("sh", "-c", "true"),
    ).exec_argv[2]
    credential = tmp_path / "credentials"
    credential.write_text("someone:password\n")

    missing = subprocess.run(
        [
            "sh",
            "-c",
            runner,
            "password-list-test",
            str(credential),
            "webadmin",
            "web",
            str(transport.MAX_PASSWORD_CANDIDATES),
            "sh",
            "-c",
            "exit 0",
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    credential.write_text(
        "".join(f"webadmin:synthetic-{number}\n" for number in range(transport.MAX_PASSWORD_CANDIDATES + 1))
    )
    too_many = subprocess.run(
        [
            "sh",
            "-c",
            runner,
            "password-list-test",
            str(credential),
            "webadmin",
            "web",
            str(transport.MAX_PASSWORD_CANDIDATES),
            "sh",
            "-c",
            'printf "%s\\n" "webadmin@web: Permission denied (password)." >&2; exit 5',
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert missing.returncode == 67 and "no entry for webadmin" in missing.stderr
    assert too_many.returncode == 69 and "too many entries for webadmin" in too_many.stderr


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
