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
"""

from __future__ import annotations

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
MAX_PASSWORD_CANDIDATES = 8

STEP_ID = re.compile(r"[a-z][a-z0-9]{0,15}\Z")
FILE_PATH = re.compile(r"/[A-Za-z0-9._/-]+\Z")
WORKDIR = re.compile(r"/[A-Za-z0-9._/-]*\Z")

# Secrets stay in the source container. A raw password file is given directly
# to sshpass, while a password-list candidate exists only in the child
# process's environment. A key is given to ssh by its path.
_FILE_CHECK = (
    'if [ ! -f "$credential" ] || [ ! -r "$credential" ] || [ ! -s "$credential" ]; then '
    'printf "%s\\n" "SSH credential file is missing, unreadable, or empty: $credential" >&2; '
    "exit 66; fi; "
)
_CREDENTIAL_GUARD = "credential=$1; shift; " + _FILE_CHECK + 'exec "$@"'
_PASSWORD_LIST_RUNNER = (
    "credential=$1; wanted=$2; target=$3; limit=$4; shift 4; " + _FILE_CHECK + "umask 077; "
    "attempt_stderr=$(mktemp /tmp/bluefire-ssh-password-list.XXXXXX) || exit 70; "
    "trap 'rm -f -- \"$attempt_stderr\"' EXIT HUP INT TERM; "
    "carriage_return=$(printf '\\r'); "
    'auth_denied_password="$wanted@$target: Permission denied (password)."; '
    'auth_denied_publickey_password="$wanted@$target: Permission denied (publickey,password)."; '
    "is_auth_denied() { "
    'stderr_bytes=$(wc -c < "$attempt_stderr"); '
    'for expected in "$auth_denied_password" "$auth_denied_publickey_password"; do '
    '[ "$stderr_bytes" -eq "$((${#expected} + 1))" ] '
    '&& grep -Fqx -- "$expected" "$attempt_stderr" && return 0; '
    '[ "$stderr_bytes" -eq "$((${#expected} + 2))" ] '
    '&& grep -Fqx -- "${expected}${carriage_return}" "$attempt_stderr" && return 0; '
    "done; return 1; }; "
    "matches=0; "
    'while IFS=: read -r username password extra || [ -n "$username$password$extra" ]; do '
    '[ "$username" = "$wanted" ] || continue; '
    'if [ -z "$password" ] || [ -n "$extra" ]; then '
    'printf "%s\\n" "SSH password list has a malformed entry for $wanted" >&2; exit 68; fi; '
    "matches=$((matches + 1)); "
    'if [ "$matches" -gt "$limit" ]; then '
    'printf "%s\\n" "SSH password list has too many entries for $wanted" >&2; exit 69; fi; '
    'SSHPASS=$password "$@" 2>"$attempt_stderr"; code=$?; '
    'if [ "$code" -eq 0 ]; then cat "$attempt_stderr" >&2; exit 0; fi; '
    'if [ "$code" -eq 5 ] || [ "$code" -eq 255 ]; then '
    "if is_auth_denied; then continue; fi; fi; "
    'cat "$attempt_stderr" >&2; exit "$code"; '
    'done < "$credential"; '
    'if [ "$matches" -eq 0 ]; then '
    'printf "%s\\n" "SSH password list has no entry for $wanted" >&2; exit 67; fi; '
    "exit 5"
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
    password-list file contains account:password entries in published order.
    A key file contains the private identity. No value is supplied by the
    engine.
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

    path = route.credential.path
    if route.credential.kind in ("password", "password-list"):
        password_ssh = (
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
        launcher = (
            ("sshpass", "-f", path, *password_ssh)
            if route.credential.kind == "password"
            else ("sshpass", "-e", *password_ssh)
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

    if route.credential.kind == "password-list":
        process = (
            "sh",
            "-c",
            _PASSWORD_LIST_RUNNER,
            "bluefire-ssh-password-list",
            path,
            route.account,
            route.target,
            str(MAX_PASSWORD_CANDIDATES),
            *launcher,
        )
    else:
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
