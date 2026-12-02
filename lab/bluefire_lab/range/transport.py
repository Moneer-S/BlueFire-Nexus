"""Validated SSH transport for published path commands.

A path step opts in by declaring an SSH source, target, remote account and a
credential file produced or selected by an earlier published step. The
credential's value is never read from the range spec or put in the engine's
command line. At runtime the file is required to exist, be readable and be
non-empty inside the source attacker container.

The command built here starts with docker exec on the attacker container.
That process opens one non-interactive SSH connection and runs the published
argument vector on the target. Prerequisites and cleanup can use the same
builder; effect checks remain engine checks and do not use this transport.

A `password-list` credential names the list an earlier guessing step tried.
The later steps do not guess again. After the guessing step took effect, the
engine reads from the target's own sshd log which entry of the list was
accepted (`accepted_probe`, `accepted_pair`), keeps that entry's password in a
file on the source (`select_script`), and every later step logs in once with
it.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from .spec import Spec, SpecError, home

TRANSPORT_KEYS = {"kind", "source", "target", "account", "credential"}
CREDENTIAL_KEYS = {"kind", "path", "from_step"}
CREDENTIAL_KINDS = ("password", "password-list", "key")
SOURCE_ACCOUNT = "root"
SOURCE_WORKDIR = "/tmp"
CONNECT_SECONDS = 10
# Where the source keeps the password of the pair a guessing step found.
FOUND_FOLDER = "/run/bluefire"
AUTH_LOG = "/var/log/auth.log"
MAX_ACCEPTED_OUTPUT = 64 * 1024

STEP_ID = re.compile(r"[a-z][a-z0-9]{0,15}\Z")
FILE_PATH = re.compile(r"/[A-Za-z0-9._/-]+\Z")
WORKDIR = re.compile(r"/[A-Za-z0-9._/-]*\Z")

# Secrets stay in the source container. A password file is given directly to
# sshpass. A key is given to ssh by its path.
_FILE_CHECK = (
    'if [ ! -f "$credential" ] || [ ! -r "$credential" ] || [ ! -s "$credential" ]; then '
    'printf "%s\\n" "SSH credential file is missing, unreadable, or empty: $credential" >&2; '
    "exit 66; fi; "
)
_CREDENTIAL_GUARD = "credential=$1; shift; " + _FILE_CHECK + 'exec "$@"'
# The published guessing test takes each word of the list as one pair, and cuts the user name and
# the password out of it. This selection reads the list the same way.
_SELECT = (
    "set -eu; set -f; umask 077; credential=$1; wanted=$2; entry=$3; found=$4; "
    + _FILE_CHECK
    + 'rm -f -- "$found"; seen=0; '
    'for pair in $(cat "$credential"); do '
    '[ "$(printf "%s\\n" "$pair" | cut -d: -f1)" = "$wanted" ] || continue; '
    "seen=$((seen + 1)); "
    '[ "$seen" -eq "$entry" ] || continue; '
    'password=$(printf "%s\\n" "$pair" | cut -d: -f2); '
    'if [ -z "$password" ]; then '
    'printf "%s\\n" "entry $entry for $wanted in the password list has no password" >&2; exit 68; fi; '
    'mkdir -p -- "$(dirname -- "$found")"; '
    'printf "%s\\n" "$password" > "$found"; chmod 600 -- "$found"; exit 0; '
    "done; "
    'printf "%s\\n" "the password list has no entry $entry for $wanted" >&2; exit 67'
)
_PASSWORD_LINE = re.compile(
    r"(?P<time>\S+) \S+ sshd\[[0-9]+\]: (?P<what>Accepted|Failed) password for (?P<account>\S+) "
    r"from (?P<source>\S+) port [0-9]+ ssh2\Z"
)


class PriorStep(Protocol):
    """The part of a preceding path step needed to validate provenance."""

    id: str
    host: str
    to: tuple[str, ...]


@dataclass(frozen=True)
class Credential:
    """A credential file available on the attacker after from_step.

    A password file contains only the selected password on its first line. A
    password-list file contains the account:password pairs that from_step
    tried; the pair it found is read once, and its password kept in
    `found_file`. A key file contains the private identity. No value is
    supplied by the engine.
    """

    kind: str
    path: str
    from_step: str


@dataclass(frozen=True)
class SshTransport:
    """One step's validated SSH route."""

    source: str
    target: str
    account: str
    credential: Credential


@dataclass(frozen=True)
class TaggedCleanup:
    """One sealed-container account whose tagged process must be killed on timeout."""

    host: str
    account: str
    tag: str


@dataclass(frozen=True)
class Invocation:
    """The launch argv, Docker's inner argv and required timeout cleanup."""

    docker_argv: tuple[str, ...]
    exec_argv: tuple[str, ...]
    remote_command: str
    timeout_cleanup: tuple[TaggedCleanup, ...]


def _mapping(value: object, where: str, keys: set[str]) -> dict:
    if not isinstance(value, dict):
        raise SpecError(f"{where} must be a mapping with {', '.join(sorted(keys))}")
    unknown = sorted(str(key) for key in value if key not in keys)
    if unknown:
        raise SpecError(f"{where} has unknown keys: {', '.join(unknown)}")
    missing = sorted(keys - set(value))
    if missing:
        raise SpecError(f"{where} lacks: {', '.join(missing)}")
    return value


def _file(value: object, where: str) -> str:
    if (
        not isinstance(value, str)
        or not FILE_PATH.fullmatch(value)
        or value == "/"
        or value.endswith("/")
        or "/../" in value + "/"
        or "/./" in value + "/"
    ):
        raise SpecError(
            f"{where} must be an absolute file path of letters, digits and . _ - /, without . or .."
        )
    return value


def parse(
    value: object,
    *,
    spec: Spec,
    step_id: str,
    step_host: str,
    step_account: str,
    prior_steps: Sequence[PriorStep],
) -> SshTransport | None:
    """Validate an optional per-step SSH transport.

    prior_steps contains only steps before this one. The credential must cite
    one of them, and that step must have run on the source and named the target
    in to. Runtime existence is deliberately checked only inside the source
    container.
    """

    if value is None:
        return None

    where = f"step {step_id}: transport"
    entry = _mapping(value, where, TRANSPORT_KEYS)
    if entry["kind"] != "ssh":
        raise SpecError(f"{where}: kind must be ssh")

    source, target, account = entry["source"], entry["target"], entry["account"]
    if not isinstance(source, str) or source not in spec.hosts:
        raise SpecError(f"{where}: source must name an attacker host of the spec")
    source_settings = spec.hosts[source]
    if source_settings.kind != "attacker" or not source_settings.built:
        raise SpecError(f"{where}: source {source!r} must be a built attacker host")

    if target != step_host:
        raise SpecError(f"{where}: target {target!r} must be the step's host {step_host!r}")
    if not isinstance(target, str) or target not in spec.hosts:
        raise SpecError(f"{where}: target must name a host of the spec")
    target_settings = spec.hosts[target]
    if target_settings.kind == "defense":
        raise SpecError(f"{where}: target cannot be the defense host")
    if target_settings.sshd is None or "sshd" not in target_settings.services:
        raise SpecError(f"{where}: target {target} must run sshd")

    if account != step_account:
        raise SpecError(f"{where}: account {account!r} must be the step's account {step_account!r}")
    if not isinstance(account, str) or account not in target_settings.account_names:
        raise SpecError(f"{where}: account must name an account of {target}")
    if account == "root" and not target_settings.sshd.permit_root:
        raise SpecError(f"{where}: {target}'s sshd does not permit root login")

    if not spec.shared(source, target):
        raise SpecError(f"{where}: source {source} shares no network with target {target}")
    if "openssh-client" not in source_settings.packages:
        raise SpecError(f"{where}: source {source} needs the package openssh-client")
    if not any(
        known.account == SOURCE_ACCOUNT and target in known.hosts for known in source_settings.known_hosts
    ):
        raise SpecError(
            f"{where}: {SOURCE_ACCOUNT} on source {source} needs a known_hosts entry for {target}"
        )

    credential_entry = _mapping(entry["credential"], f"{where}: credential", CREDENTIAL_KEYS)
    credential_kind = credential_entry["kind"]
    if credential_kind not in CREDENTIAL_KINDS:
        raise SpecError(f"{where}: credential.kind must be one of {', '.join(CREDENTIAL_KINDS)}")
    credential_path = _file(credential_entry["path"], f"{where}: credential.path")
    planted = {file.path for file in source_settings.files}
    planted.update(
        f"{home(key.private)}/.ssh/{key.file_name}" for key in source_settings.keys if key.private is not None
    )
    if credential_path in planted:
        raise SpecError(
            f"{where}: credential.path must come from the prior step, not a file or key planted by the range spec"
        )
    from_step = credential_entry["from_step"]
    if not isinstance(from_step, str) or not STEP_ID.fullmatch(from_step):
        raise SpecError(f"{where}: credential.from_step must name an earlier path step")

    prior = next((step for step in prior_steps if step.id == from_step), None)
    if prior is None:
        raise SpecError(f"{where}: credential.from_step {from_step!r} must name an earlier path step")
    if prior.host != source:
        raise SpecError(f"{where}: credential.from_step {from_step} ran on {prior.host}, not source {source}")
    if target not in prior.to:
        raise SpecError(f"{where}: credential.from_step {from_step} did not name target {target} in to")

    if credential_kind in ("password", "password-list"):
        if "sshpass" not in source_settings.packages:
            raise SpecError(f"{where}: a password credential needs sshpass on source {source}")
        if not target_settings.sshd.password_auth:
            raise SpecError(f"{where}: target {target} does not allow SSH password authentication")
        target_account = target_settings.account(account)
        if target_account is None or target_account.password is None:
            raise SpecError(f"{where}: account {account} has no planted SSH password on target {target}")

    return SshTransport(
        source=source,
        target=target,
        account=account,
        credential=Credential(credential_kind, credential_path, from_step),
    )


def _safe_text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\n" in value or "\r" in value:
        raise ValueError(f"{what} must be non-empty text without control line breaks")
    return value


def found_file(route: SshTransport) -> str:
    """The file on the source that holds the password of the pair a guessing step found."""

    return f"{FOUND_FOLDER}/found-{route.credential.from_step}-{route.account}.password"


def credential_file(route: SshTransport) -> str:
    """The file the route's SSH client reads its password or key from."""

    return found_file(route) if route.credential.kind == "password-list" else route.credential.path


def accepted_probe(source_ip: str) -> str:
    """Read the target's own sshd lines about passwords of real accounts tried from one address."""

    address = re.escape(str(ipaddress.ip_address(source_ip)))
    pattern = f" sshd\\[[0-9]+\\]: (Accepted|Failed) password for [^ ]+ from {address} port [0-9]+ ssh2$"
    return f"grep -E -- {shlex.quote(pattern)} {AUTH_LOG} | tail -c {MAX_ACCEPTED_OUTPUT}; exit 0"


def accepted_pair(text: str, source_ip: str, account: str) -> dict:
    """Which entry of the list the target accepted, from the lines `accepted_probe` printed.

    The target's log names the account of each password it refused or
    accepted, in the order they were tried. One accepted login of `account`
    from the address, after n refused passwords for that account, is the
    account's entry n + 1 of the list. Anything else is not a clean answer and
    is refused: no pair is guessed.
    """

    source_ip = str(ipaddress.ip_address(source_ip))
    if len(text.encode()) >= MAX_ACCEPTED_OUTPUT:
        raise ValueError("the target's log holds more password lines from the address than one list gives")
    tried = []
    for line in text.splitlines():
        found = _PASSWORD_LINE.fullmatch(line)
        if found is None or found.group("source") != source_ip:
            raise ValueError("the target's log returned a line that is not a password line of the address")
        tried.append(found)
    accepted = [number for number, found in enumerate(tried) if found.group("what") == "Accepted"]
    if len(accepted) != 1:
        raise ValueError(
            f"the target's log holds {len(accepted)} accepted passwords from the address, not exactly one"
        )
    winner = tried[accepted[0]]
    if winner.group("account") != account:
        raise ValueError(
            f"the target accepted a password for {winner.group('account')}, not for the step's account {account}"
        )
    refused = sum(1 for found in tried[: accepted[0]] if found.group("account") == account)
    return {
        "account": account,
        "entry": refused + 1,
        "refused_before": refused,
        "accepted": winner.group(0),
    }


def select_script(route: SshTransport, entry: int) -> str:
    """Keep the password of one entry of the list in `found_file`, inside the source container."""

    if route.credential.kind != "password-list":
        raise ValueError("only a password-list credential has a found pair to select")
    if type(entry) is not int or not 1 <= entry <= 1000:
        raise ValueError("the entry of the found pair must be a count from 1")
    arguments = (
        "bluefire-found-pair",
        route.credential.path,
        _safe_text(route.account, "account"),
        str(entry),
        found_file(route),
    )
    return shlex.join(("sh", "-c", _SELECT, *arguments))


def timeout_cleanup(route: SshTransport, tag: str) -> tuple[TaggedCleanup, ...]:
    """Where engine instrumentation must kill the tag after a timeout or stop.

    The source SSH process and the remote published process both carry the
    same tag. The executor runs its existing direct tagged-kill instrumentation
    in these two sealed containers; this cleanup is not a published command.
    """

    _safe_text(tag, "tag")
    return (
        TaggedCleanup(route.source, SOURCE_ACCOUNT, tag),
        TaggedCleanup(route.target, route.account, tag),
    )


def _remote_command(route: SshTransport, tag: str, workdir: str, argv: Sequence[str]) -> str:
    _safe_text(tag, "tag")
    if (
        not isinstance(workdir, str)
        or not WORKDIR.fullmatch(workdir)
        or "/../" in workdir + "/"
        or "/./" in workdir + "/"
    ):
        raise ValueError("workdir must be an absolute path without . or ..")
    if not argv or any(not isinstance(argument, str) or "\x00" in argument for argument in argv):
        raise ValueError("the published argv must contain non-NUL text arguments")

    environment = " ".join(
        f"{name}={shlex.quote(value)}"
        for name, value in (
            ("HOME", home(route.account)),
            ("USER", route.account),
            ("LOGNAME", route.account),
            ("BLUEFIRE_TAG", tag),
        )
    )
    script = f"cd {shlex.quote(workdir)} && exec env {environment} {shlex.join(list(argv))}"
    # OpenSSH concatenates the remote arguments with spaces. A single,
    # fully-quoted shell command reconstructs exactly one sh -c script.
    return f"sh -c {shlex.quote(script)}"


def invocation(
    container: str,
    route: SshTransport,
    tag: str,
    workdir: str,
    argv: Sequence[str],
) -> Invocation:
    """Build the real docker-exec-on-source and SSH argv for a published command."""

    _safe_text(container, "container")
    remote = _remote_command(route, tag, workdir, argv)
    known_hosts = f"{home(SOURCE_ACCOUNT)}/.ssh/known_hosts"
    ssh = (
        "ssh",
        "-T",
        "-F",
        "/dev/null",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        f"ConnectTimeout={CONNECT_SECONDS}",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ControlMaster=no",
    )

    path = credential_file(route)
    if route.credential.kind in ("password", "password-list"):
        launcher = (
            "sshpass",
            "-f",
            path,
            *ssh,
            "-o",
            "BatchMode=no",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PasswordAuthentication=yes",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
            f"{route.account}@{route.target}",
            remote,
        )
    else:
        launcher = (
            *ssh,
            "-o",
            "BatchMode=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-i",
            path,
            f"{route.account}@{route.target}",
            remote,
        )

    process = ("sh", "-c", _CREDENTIAL_GUARD, "bluefire-ssh-transport", path, *launcher)
    command = (
        "docker",
        "exec",
        "--user",
        SOURCE_ACCOUNT,
        "--workdir",
        SOURCE_WORKDIR,
        "--env",
        f"HOME={home(SOURCE_ACCOUNT)}",
        "--env",
        f"USER={SOURCE_ACCOUNT}",
        "--env",
        f"LOGNAME={SOURCE_ACCOUNT}",
        "--env",
        f"BLUEFIRE_TAG={tag}",
        container,
        *process,
    )
    return Invocation(command, process, remote, timeout_cleanup(route, tag))
