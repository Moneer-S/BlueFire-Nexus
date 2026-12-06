"""The path of a range: its published tests, run one after another inside the sealed range, and what each did.

`load` is the path part of the spec loader. It reads each step's test from the
pinned technique YAML and checks it as the upstream executor would run it. It
then refuses a host outside the spec, or one that shares no network with the
step's host, where it recognises a host: the step's `to`, a Url-typed
argument, a `user@host` argument, and in the merged command, prerequisite
check and cleanup a URL with a scheme, an `@host` and `/dev/tcp/<host>` or
`/dev/udp/<host>`. It refuses any word that Python's `ipaddress` reads as an
address. It does not recognise a bare host name, nor an address in a short,
integer or hex form. It refuses a step on a host that runs a pinned image, and
a step with a `to` that reaches a host, recognised so, that its `to` does not
name, since the score ties a step's events by `to`. These rules are an early,
plain refusal of mistakes; the seal is what keeps a step inside the range. They
run before any container is created.

`Executor` runs the path in a sealed range and only there: in the range's own
containers, once the seal's phases before the path have passed. For each
step: the published prerequisite check, the test with exactly the argument
vector of `atomic`, a grace of a few seconds, the step's effect check from the
spec, run as root, and the published cleanup when the spec asks for it. A
legacy step runs directly through `docker exec`; an opted-in step uses that
one exec only on its attacker launcher and runs the published vector over its
validated SSH transport. A step's start and end are the Docker daemon's times
of that outer exec's `exec_start` and `exec_die` events, and the engine's clock, labelled,
only where those were not matched or the end came before the start. What happened is one of `took effect`,
`attempted without effect`, `not attempted` and `inconclusive`. Then the goal
check, on files copied out of the range. An event on the range that the engine
did not cause stops the path, and so does an event watch that no longer runs or
that has not reported the start and end of a step's own command within
`EVENT_SECONDS` and `WATCH_SECONDS`, the watch's time to settle, after the
command returned; the engine then makes the run invalid.

Tags, in BLUEFIRE_TAG: `engine:prereq:<id>`, `step:<id>`, `engine:check:<id>`,
`engine:found:<id>`, `cleanup:<id>` and `engine:kill`.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import shlex
import subprocess
import tarfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .. import atomic
from ..report import count
from . import arrived, block_proof, build
from . import transport as step_transport
from .spec import (
    BLOCK_RESPONSES,
    FAIL2BAN_RESPONSE,
    WEB_FIREWALL_RESPONSE,
    PathEdge,
    RouteStep,
    Spec,
    SpecError,
    ToolRouteStep,
    block_candidates,
    home,
    read,
)

STEP_KEYS = {
    "id",
    "technique",
    "guid",
    "name",
    "host",
    "to",
    "account",
    "workdir",
    "args",
    "timeout",
    "cleanup",
    "check",
    "expect",
    "plain",
    "transport",
    "blocked_by",
}
STEP_REQUIRED = {"id", "technique", "guid", "name", "host", "account", "workdir", "args", "cleanup", "check"}
PATH_KEYS = {"start", "hand_off", "goal", "steps", "default_route", "routes"}
NAMED_PATH_KEYS = {"start", "hand_off", "default_route", "routes", "edges"}
# A route's title and plain sentence are for a recording's stages; the path does not use them.
ROUTE_KEYS = {"name", "title", "plain", "steps", "goal"}
DEFAULT_TIMEOUT = 120
LONGEST_TIMEOUT = 3600
GRACE_SECONDS = 5
PREREQ_SECONDS = 120
CHECK_SECONDS = 120
CLEANUP_SECONDS = 120
KILL_SECONDS = 60
SSH_CONNECTION_REFUSED = "ssh: connect to host web port 22: Connection refused"


def ssh_denial_receipt(
    exit_code: object,
    stderr: object,
    *,
    phase: str,
) -> dict[str, object] | None:
    """Describe only the exact OpenSSH refusal produced by stock web:22 reject."""

    if (
        type(exit_code) is not int
        or exit_code != 255
        or phase not in ("step", "prerequisite")
        or stderr not in (f"{SSH_CONNECTION_REFUSED}\n", f"{SSH_CONNECTION_REFUSED}\r\n")
    ):
        return None
    return {
        "phase": phase,
        "target_host": "web",
        "target_port": 22,
        "exit_code": 255,
        "reason": "connection-refused",
    }


def guessing_receipt(stderr: object, timed_out: bool = False) -> dict[str, object] | None:
    """What a guessing test's own run shows of web no longer answering it.

    A published test that tries many logins prints one line for each try, so
    its output is never the single refusal of `ssh_denial_receipt`. A ban
    that begins between two of its connections refuses every later one, and
    the receipt counts those lines. A ban that begins while a connection is
    open leaves that connection without an answer: the test waits in it, and
    the lab's time limit ends the test. None when the output holds no refused
    connection and the test ended by itself.
    """

    if not isinstance(stderr, str):
        return None
    refused = sum(1 for line in stderr.splitlines() if line.rstrip("\r") == SSH_CONNECTION_REFUSED)
    if not refused and not timed_out:
        return None
    return {
        "phase": "step",
        "target_host": "web",
        "target_port": 22,
        "reason": "connection-refused" if refused else block_proof.GUESSING_TIME_LIMIT,
        "refused_connections": refused,
    }


# How long the engine waits for the daemon's events of an exec after the command returned.
EVENT_SECONDS = 15
# How much longer it waits when they are late: the time the event watch is given to settle. A command
# whose start and end the watch has not reported by then stops the path.
WATCH_SECONDS = 15
POLL_SECONDS = 0.2
# The largest member of an uploaded archive that the goal check reads.
LARGEST_MEMBER = 64 * 1024 * 1024

TOOK_EFFECT = "took effect"
NO_EFFECT = "attempted without effect"
NOT_ATTEMPTED = "not attempted"
INCONCLUSIVE = "inconclusive"
BLOCKED = "blocked"
HAPPENED = (TOOK_EFFECT, NO_EFFECT, BLOCKED, NOT_ATTEMPTED, INCONCLUSIVE)

STEP_ID = re.compile(r"[a-z][a-z0-9]{0,15}\Z")
ROUTE_NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
WORKDIR = re.compile(r"/[A-Za-z0-9._/-]*\Z")
IP_FILL = re.compile(r"\{ip:([^@}]*)@([^}]*)\}")
HOST_PATH = re.compile(r"([a-z][a-z0-9-]*):(/[A-Za-z0-9._/-]+)\Z")
USER_AT_HOST = re.compile(r"[A-Za-z0-9._-]+@([A-Za-z0-9._-]+)\Z")
# Where a merged command names a host: in a URL, after an @, and in bash's /dev/tcp and /dev/udp.
URL_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/\s\"'`@]*@)?(\[[^\]\s]*\]|[^/\s\"'`:?#\[\]]+)")
AT_HOST = re.compile(r"@([A-Za-z0-9][A-Za-z0-9.-]*)")
DEV_HOST = re.compile(r"/dev/(?:tcp|udp)/([^/\s\"'`]+)")
# Words that could be an IPv4 or IPv6 address, checked one by one with the ipaddress module.
ADDRESS_WORD = re.compile(r"[0-9A-Za-z:.%]+")
# What the Docker CLI or the container runtime prints when it could not start a command at all.
DOCKER_ERRORS = ("Error response from daemon", "OCI runtime", "unable to start container process")


@dataclass(frozen=True)
class Check:
    """A step's effect check, as the spec writes it.

    `run`: a command run as root on `host`, which shows the effect when it exits
    0. `output`: the attack's standard output holds `text`. `all`: every part
    shows the effect. `upload`: one upload the stand-in internet stored came
    from `source` and has the SHA-256 of the file `of` (host, path).
    """

    kind: str
    host: str | None = None
    run: str | None = None
    text: str | None = None
    parts: tuple[Check, ...] = ()
    source: str | None = None
    of: tuple[str, str] | None = None
    selection: str | None = None


@dataclass(frozen=True)
class Step:
    id: str
    technique: str | None
    guid: str | None
    name: str
    host: str
    to: tuple[str, ...]
    account: str
    workdir: str
    args: dict
    timeout: int
    cleanup: str
    check: Check
    expect: tuple[int, ...]
    attack: tuple[str, ...]
    prereqs: tuple[tuple[str, ...], ...]
    # The published cleanup's vector, or None when the step runs no cleanup (cleanup: none).
    undo: tuple[str, ...] | None
    # What the step does, in one plain sentence, for the recording.
    plain: str = ""
    # None keeps the legacy direct exec; otherwise every published command uses this SSH route.
    transport: step_transport.SshTransport | None = None
    # A closed published-tool adapter. Atomic steps leave these values empty.
    tool: str | None = None
    published_argv: tuple[str, ...] = ()
    setup_argv: tuple[str, ...] = ()
    post_argv: tuple[str, ...] = ()
    credential_path: str | None = None
    # Response ids opt the step into positive proof. A tuple preserves a YAML candidate list.
    blocked_by: str | tuple[str, ...] | None = None


@dataclass(frozen=True)
class Goal:
    plain: str
    after: str
    source: str
    contains: str
    inner: str
    equals: tuple[str, str]
    selection: str = "first"
    of: tuple[str, str] | None = None


@dataclass(frozen=True)
class RoutePlan:
    name: str
    steps: tuple[Step, ...]
    goal: Goal | None


@dataclass(frozen=True)
class Plan:
    steps: tuple[Step, ...]
    goal: Goal | None
    upload_host: str | None
    # None for the legacy single unnamed path.
    route: str | None = None
    routes: tuple[RoutePlan, ...] = ()
    edges: tuple[PathEdge, ...] = ()


@dataclass(frozen=True)
class _BlockCursor:
    """One prepared response candidate and its opaque runtime cursor."""

    response_id: str
    cursor: object


def _raw_section(spec: Spec) -> dict | None:
    """The `path` section exactly as written, or None."""

    found = read(spec.text).get("path") if spec.text else None
    return found if isinstance(found, dict) else found


def section(spec: Spec, route: str | None = None) -> dict | None:
    """The legacy path, or one selected named route in the same legacy-shaped mapping."""

    found = _raw_section(spec)
    if found is None:
        if route is not None:
            raise SpecError(f"route {route!r} was selected, but the spec has no path")
        return None
    if not spec.routes:
        if route is not None:
            raise SpecError(
                f"route {route!r} was selected, but the spec has one unnamed path; leave --route out"
            )
        return found

    selected = route or spec.default_route
    names = [item.name for item in spec.routes]
    if selected not in names:
        raise SpecError(f"unknown route {selected!r}; choose one of: {', '.join(names)}")
    entries = found.get("routes") if isinstance(found, dict) else None
    entry = next(
        (item for item in entries or [] if isinstance(item, dict) and item.get("name") == selected),
        None,
    )
    if entry is None:
        raise SpecError(f"route {selected!r} is not present in the spec text")
    selected_path = {key: found[key] for key in ("start", "hand_off") if key in found}
    selected_path["steps"] = entry["steps"]
    if "goal" in entry:
        selected_path["goal"] = entry["goal"]
    return selected_path


def upload_host(spec: Spec) -> str | None:
    """The one host that runs the stand-in internet's server, if there is exactly one."""

    found = [host.name for host in spec.hosts.values() if "inet-server" in host.services]
    return found[0] if len(found) == 1 else None


def addresses_in(text: str) -> list[str]:
    """The words of a text that Python's `ipaddress` reads as an IPv4 or IPv6 address.

    A short, integer or hex form of an address (127.1, 2130706433, 0x7f000001) is not one of them.
    """

    found = []
    for word in ADDRESS_WORD.findall(text):
        for candidate in {word, word.strip("."), word.strip(":")}:
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            found.append(candidate)
            break
    return found


def hosts_in(text: str) -> list[str]:
    """The host names a command writes in a URL with a scheme, after an @, or in /dev/tcp and /dev/udp.

    A bare host name, as in `ping build`, is not found.
    """

    found = [match.strip("[]") for match in URL_HOST.findall(text)]
    found += AT_HOST.findall(text) + DEV_HOST.findall(text)
    return list(dict.fromkeys(found))


def _fills(text: str, where: str, spec: Spec) -> None:
    for host, network in IP_FILL.findall(text):
        if host not in spec.hosts or network not in spec.hosts[host].networks:
            raise SpecError(
                f"{where}: {{ip:{host}@{network}}} must name a host of the spec and one of its networks, "
                "as in {ip:web@edge}"
            )
    if "{ip:" in IP_FILL.sub("", text):
        raise SpecError(f"{where}: write an address to fill in as {{ip:<host>@<network>}}")


def _host_path(value: object, where: str, spec: Spec) -> tuple[str, str]:
    found = HOST_PATH.match(value) if isinstance(value, str) else None
    if not found or found.group(1) not in spec.hosts:
        raise SpecError(
            f"{where} must be <host>:<absolute path> on a host of the spec, as in web:/tmp/loot.tar.gz"
        )
    return found.group(1), found.group(2)


def _check(value: object, where: str, spec: Spec) -> Check:
    if not isinstance(value, dict) or not value:
        raise SpecError(f"{where} must be one of {{host, run}}, {{output_contains}}, {{all}} or {{upload}}")
    keys = set(value)
    if "all" in keys:
        if keys != {"all"} or not isinstance(value["all"], list) or not value["all"]:
            raise SpecError(f"{where}: all takes a list of checks and nothing beside it")
        return Check("all", parts=tuple(_check(part, where, spec) for part in value["all"]))
    if "output_contains" in keys:
        if (
            keys != {"output_contains"}
            or not isinstance(value["output_contains"], str)
            or not value["output_contains"]
        ):
            raise SpecError(f"{where}: output_contains takes a text and nothing beside it")
        if "{ip:" in value["output_contains"]:
            raise SpecError(f"{where}: output_contains is compared as written, without addresses filled in")
        return Check("output", text=value["output_contains"])
    if "upload" in keys:
        if keys != {"upload", "from", "sha256_equals"} or value["upload"] not in (
            "first",
            "matching",
        ):
            raise SpecError(
                f"{where}: an upload check is "
                "{upload: first|matching, from: <address>, sha256_equals: <host:path>}"
            )
        if upload_host(spec) is None:
            raise SpecError(f"{where}: an upload check needs exactly one host that runs inet-server")
        source = value["from"]
        if not isinstance(source, str) or not IP_FILL.fullmatch(source):
            raise SpecError(f"{where}: from must be one address to fill in, as in {{ip:web@edge}}")
        _fills(source, where, spec)
        return Check(
            "upload",
            source=source,
            of=_host_path(value["sha256_equals"], f"{where}: sha256_equals", spec),
            selection=value["upload"],
        )
    if keys == {"host", "run"}:
        if value["host"] not in spec.hosts or spec.hosts[value["host"]].kind == "defense":
            raise SpecError(
                f"{where}: host {value['host']!r} must be a host of the spec other than the manager"
            )
        if not isinstance(value["run"], str) or not value["run"].strip():
            raise SpecError(f"{where}: run must be a command")
        _fills(value["run"], where, spec)
        return Check("run", host=value["host"], run=value["run"])
    raise SpecError(f"{where} must be one of {{host, run}}, {{output_contains}}, {{all}} or {{upload}}")


def _reached(step_id: str, host: str, text: str, what: str, spec: Spec) -> None:
    """Refuse a merged command that holds an address, or names a host outside the spec or off the step's networks.

    Only the forms of `addresses_in` and `hosts_in` are recognised; a bare host
    name, for one, is not.
    """

    for address in addresses_in(text):
        raise SpecError(
            f"step {step_id}: the {what} holds the IP address {address}: give the input argument a host name "
            "of the range instead (the engine fills in addresses only in checks, as {ip:<host>@<network>})"
        )
    for name in hosts_in(text):
        if name not in spec.hosts:
            raise SpecError(
                f"step {step_id}: the {what} names {name} (in a URL, after an @, or in /dev/tcp or /dev/udp), "
                "which is not a host of the spec: give the input argument a host of the range"
            )
        if name != host and not spec.shared(host, name):
            raise SpecError(
                f"step {step_id}: the {what} names {name} (in a URL, after an @, or in /dev/tcp or /dev/udp), "
                f"which shares no network with {host}: run the step on a host that shares a network with "
                f"{name}, or name another host"
            )


def _blocked_by(value: object, where: str) -> str | tuple[str, ...] | None:
    """Closed scalar-or-list response ids. Their presence never proves a block."""

    if value is None:
        return None
    if isinstance(value, str):
        candidates = (value,)
        retained: str | tuple[str, ...] = value
    elif isinstance(value, list):
        if not 2 <= len(value) <= len(BLOCK_RESPONSES):
            raise SpecError(f"{where}: blocked_by lists two or three response candidates")
        if not all(isinstance(candidate, str) for candidate in value) or len(set(value)) != len(value):
            raise SpecError(f"{where}: blocked_by response candidates must be unique strings")
        candidates = tuple(value)
        retained = candidates
    else:
        raise SpecError(f"{where}: blocked_by must be one response id or a list of response ids")
    if any(candidate not in BLOCK_RESPONSES for candidate in candidates):
        raise SpecError(f"{where}: blocked_by must use only {', '.join(BLOCK_RESPONSES)}")
    return retained


def _tool_step(
    value: object,
    number: int,
    spec: Spec,
    seen: set[str],
    declared: ToolRouteStep,
) -> Step:
    """Turn the spec loader's closed tool step into one executable path step."""

    if not isinstance(value, dict):
        raise SpecError(f"step {number} of the path must be a mapping")
    step_id = value.get("id")
    if step_id != declared.id or value.get("tool") != declared.tool:
        raise SpecError(f"step {number} of the path is not the typed published-tool step of the spec")
    if step_id in seen:
        raise SpecError(f"step {step_id}: another step has the same id; give each step its own")
    seen.add(step_id)

    targets = value.get("to")
    targets = [targets] if isinstance(targets, str) else targets
    blocked_by = _blocked_by(value.get("blocked_by"), f"step {step_id}")
    matches = (
        value.get("name") == declared.name
        and value.get("host") == declared.host
        and tuple(targets or ()) == declared.to
        and value.get("account") == declared.account
        and value.get("workdir") == declared.workdir
        and value.get("args") == declared.args
        and value.get("timeout", 120) == declared.timeout
        and value.get("cleanup") == declared.cleanup
        and value.get("check") == declared.check
        and tuple(value.get("expect", ())) == declared.expect
        and str(value.get("plain", "")).strip() == declared.plain
        and blocked_by == declared.blocked_by
    )
    if not matches:
        raise SpecError(f"step {step_id}: the published-tool declaration differs from the typed spec")

    invocation = declared.invocation
    return Step(
        id=declared.id,
        technique=None,
        guid=None,
        name=declared.name,
        host=declared.host,
        to=declared.to,
        account=declared.account,
        workdir=declared.workdir,
        args=dict(declared.args),
        timeout=declared.timeout,
        cleanup=declared.cleanup,
        check=_check(declared.check, f"step {step_id}: check", spec),
        expect=declared.expect,
        attack=invocation.launch_argv,
        prereqs=(),
        undo=None,
        plain=declared.plain,
        tool=declared.tool,
        published_argv=invocation.published_argv,
        setup_argv=invocation.setup_argv,
        post_argv=invocation.post_argv,
        credential_path=invocation.password_file,
        blocked_by=declared.blocked_by,
    )


def _step(
    value: object,
    number: int,
    spec: Spec,
    atomics: Path,
    seen: set[str],
    prior_steps: list[Step],
) -> Step:
    if not isinstance(value, dict):
        raise SpecError(f"step {number} of the path must be a mapping")
    step_id = value.get("id")
    if not isinstance(step_id, str) or not STEP_ID.match(step_id):
        raise SpecError(
            f"step {number} of the path: id must be short, lower-case letters and digits, as in s01"
        )
    if step_id in seen:
        raise SpecError(f"step {step_id}: another step has the same id; give each step its own")
    seen.add(step_id)
    where = f"step {step_id}"
    unknown = sorted(str(key) for key in value if key not in STEP_KEYS)
    if unknown:
        raise SpecError(f"{where} has unknown keys: {', '.join(unknown)}")
    missing = sorted(STEP_REQUIRED - set(value))
    if missing:
        raise SpecError(f"{where} lacks: {', '.join(missing)}")
    host = value["host"]
    if host not in spec.hosts or spec.hosts[host].kind == "defense":
        raise SpecError(f"{where} runs on {host!r}: name a host of the spec other than the manager")
    if not spec.hosts[host].built:
        raise SpecError(
            f"{where} runs on {host}, which runs a pinned image: the path's published files are fetched and "
            f"carried only by hosts built from base, so build {host} from base or run the step on another host"
        )
    to = value.get("to", [])
    to = [to] if isinstance(to, str) else to
    if not isinstance(to, list):
        raise SpecError(f"{where}: to must name a host of the spec, or list several")
    for target in to:
        if target not in spec.hosts:
            raise SpecError(
                f"{where} goes to {target!r}, which is not a host of the spec: name one of its hosts"
            )
        if not spec.shared(host, target):
            raise SpecError(f"{where} goes to {target}, which shares no network with {host}")
    account = value["account"]
    if account not in spec.hosts[host].account_names:
        raise SpecError(
            f"{where} runs as {account!r}, which is not an account of {host}; it has "
            f"{', '.join(spec.hosts[host].account_names)}"
        )
    workdir = value["workdir"]
    if not isinstance(workdir, str) or not WORKDIR.match(workdir) or "/../" in workdir + "/":
        raise SpecError(f"{where}: workdir must be an absolute path, as in /tmp")
    timeout = value.get("timeout", DEFAULT_TIMEOUT)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 0 < timeout <= LONGEST_TIMEOUT:
        raise SpecError(f"{where}: timeout must be a number of seconds from 1 to {LONGEST_TIMEOUT}")
    expect = value.get("expect", [])
    if not isinstance(expect, list) or not all(
        isinstance(r, int) and not isinstance(r, bool) for r in expect
    ):
        raise SpecError(f"{where}: expect must list Wazuh rule ids, as in [5715, 5501]")
    plain = value.get("plain", "")
    if not isinstance(plain, str) or "\n" in plain:
        raise SpecError(f"{where}: plain must be one sentence that says what the step does")
    args = value["args"]
    if not isinstance(args, dict):
        raise SpecError(f"{where}: args must map each input argument of the test to its value")
    for name, argument in args.items():
        if isinstance(argument, str) and "{ip:" in argument:
            raise SpecError(
                f"{where}: the input argument {name} holds {{ip:...}}, which is filled in only in checks: "
                "give the host's name"
            )

    technique, guid = value["technique"], value["guid"]
    try:
        document = atomic.load_technique(atomics / technique / f"{technique}.yaml")
        test = atomic.find_test(document, str(guid))
        atomic.check_step(value, document, test)
        vectors = atomic.argvs(test, args)
    except FileNotFoundError as error:
        raise SpecError(f"{where}: the technique YAML of {technique} was not fetched: {error}") from error
    except (OSError, ValueError, KeyError) as error:
        message = str(error).removeprefix(f"{where}: ")
        raise SpecError(f"{where} ({technique} {guid}): {message}") from error

    published = test.get("input_arguments") or {}
    reaches: list[str] = []
    for name, argument in args.items():
        kind = (
            str((published.get(name) or {}).get("type", "")).lower()
            if isinstance(published.get(name), dict)
            else ""
        )
        named = []
        if kind == "url":
            parsed = urlsplit(argument) if "://" in argument else None
            named.append(
                parsed.hostname if parsed else argument.rpartition("@")[2].split(":")[0].split("/")[0]
            )
        at = USER_AT_HOST.match(argument)
        if at:
            named.append(at.group(1))
        for name_found in named:
            if name_found not in spec.hosts:
                raise SpecError(
                    f"{where}: the input argument {name} names {name_found!r}, which is not a host of the spec: "
                    "name a host of the range"
                )
        reaches += named

    _reached(step_id, host, vectors["attack"][2], "command", spec)
    reaches += hosts_in(vectors["attack"][2])
    for prereq in vectors["prereqs"]:
        _reached(step_id, host, prereq[2], "prerequisite check", spec)
        reaches += hosts_in(prereq[2])
    if vectors["cleanup_published"]:
        _reached(step_id, host, vectors["cleanup"][2], "cleanup", spec)
        reaches += hosts_in(vectors["cleanup"][2])
    # The score ties a step's events on the hosts of its `to`: a `to` must name every other host the step reaches.
    for name_found in dict.fromkeys(reaches) if to else ():
        if name_found != host and name_found not in to:
            raise SpecError(
                f"{where} reaches {name_found}, which its to does not name: add {name_found} to the step's to, "
                "since the score ties a step's events on the hosts in to"
            )

    route = step_transport.parse(
        value.get("transport"),
        spec=spec,
        step_id=step_id,
        step_host=host,
        step_account=account,
        prior_steps=prior_steps,
    )
    if route is not None and route.credential.kind not in ("password", "password-list"):
        raise SpecError(f"{where}: transport: credential.kind must be password or password-list")
    if route is not None:
        source = next((prior for prior in prior_steps if prior.id == route.credential.from_step), None)
        if source is not None and source.tool is not None:
            if route.credential.kind != "password" or route.credential.path != source.credential_path:
                raise SpecError(
                    f"{where}: transport credential from {source.id} must be password at "
                    f"{source.credential_path}"
                )

    return Step(
        step_id,
        technique,
        str(guid),
        value["name"],
        host,
        tuple(to),
        account,
        workdir,
        dict(args),
        timeout,
        value["cleanup"],
        _check(value["check"], f"{where}: check", spec),
        tuple(expect),
        tuple(vectors["attack"]),
        tuple(tuple(prereq) for prereq in vectors["prereqs"]),
        None if value["cleanup"] == "none" else tuple(vectors["cleanup"]),
        plain.strip(),
        route,
        blocked_by=_blocked_by(value.get("blocked_by"), where),
    )


def _steps(
    values: list,
    spec: Spec,
    atomics: Path,
    seen: set[str],
    declared: tuple[RouteStep, ...] = (),
) -> tuple[Step, ...]:
    """Load one route in order, so transport provenance can cite only its own earlier steps."""

    loaded: list[Step] = []
    typed = {step.id: step for step in declared}
    for number, value in enumerate(values, start=1):
        step_id = value.get("id") if isinstance(value, dict) else None
        retained = typed.get(step_id)
        if isinstance(retained, ToolRouteStep) or (isinstance(value, dict) and "tool" in value):
            if not isinstance(retained, ToolRouteStep):
                raise SpecError(
                    f"step {step_id or number}: published-tool execution needs the typed named-route adapter"
                )
            loaded.append(_tool_step(value, number, spec, seen, retained))
        else:
            loaded.append(_step(value, number, spec, atomics, seen, loaded))
    # The closed route is a credential-producing tool followed only by consumers of that
    # credential. This keeps an execution prefix truthful if production fails: the whole
    # remaining suffix can stay unattempted, with no independent step hidden behind it.
    for position, source in enumerate(loaded):
        if source.tool is None:
            continue
        for successor in loaded[position + 1 :]:
            route = successor.transport
            if route is None or route.credential.from_step != source.id:
                raise SpecError(
                    f"step {successor.id}: every step after published tool {source.id} must use its "
                    "declared credential transport"
                )
    return tuple(loaded)


def _goal(value: object, spec: Spec, steps: tuple[Step, ...]) -> Goal | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"plain", "after", "check"}:
        raise SpecError("path.goal must be {plain, after, check}")
    if value["after"] not in {step.id for step in steps}:
        raise SpecError(f"path.goal: after names {value['after']!r}, which is not a step of the path")
    check = value["check"]
    if not isinstance(check, dict):
        raise SpecError("path.goal.check must describe an upload")
    selection = check.get("upload")
    keys = {"upload", "from", "contains", "inner", "equals"}
    if selection == "matching":
        keys.add("sha256_equals")
    if set(check) != keys or selection not in ("first", "matching"):
        raise SpecError(
            "path.goal.check must be {upload: first, from: <address>, contains: <member>, "
            "inner: <member>, equals: <host:path>} or {upload: matching, from: <address>, "
            "sha256_equals: <host:path>, contains: <member>, inner: <member>, equals: <host:path>}"
        )
    if upload_host(spec) is None:
        raise SpecError("path.goal.check reads an upload, and needs exactly one host that runs inet-server")
    if not isinstance(check["from"], str) or not IP_FILL.fullmatch(check["from"]):
        raise SpecError("path.goal.check: from must be one address to fill in, as in {ip:web@edge}")
    _fills(check["from"], "path.goal.check", spec)
    for key in ("contains", "inner"):
        if not isinstance(check[key], str) or not check[key] or check[key].startswith("/"):
            raise SpecError(
                f"path.goal.check: {key} must be the name of a member of an archive, as tar lists it"
            )
    return Goal(
        plain=str(value["plain"]),
        after=value["after"],
        source=check["from"],
        contains=check["contains"],
        inner=check["inner"],
        equals=_host_path(check["equals"], "path.goal.check: equals", spec),
        selection=selection,
        of=(
            _host_path(check["sha256_equals"], "path.goal.check: sha256_equals", spec)
            if selection == "matching"
            else None
        ),
    )


def _named_entries(path: dict) -> tuple[list[tuple[str, dict]], str]:
    """Validate the closed named-route wrapper before any route's steps are loaded."""

    unknown = sorted(str(key) for key in path if key not in NAMED_PATH_KEYS)
    if unknown:
        raise SpecError(
            "a path with named routes has unknown keys: "
            + ", ".join(unknown)
            + "; put steps and goal inside each route"
        )
    if "default_route" not in path or "routes" not in path:
        raise SpecError("a path with named routes must have default_route and routes")
    listed = path["routes"]
    if not isinstance(listed, list) or not listed:
        raise SpecError("path.routes must be a non-empty list of named routes")
    found: list[tuple[str, dict]] = []
    names: set[str] = set()
    for number, value in enumerate(listed, start=1):
        if not isinstance(value, dict):
            raise SpecError(f"path.routes item {number} must be a mapping")
        unknown = sorted(str(key) for key in value if key not in ROUTE_KEYS)
        if unknown:
            raise SpecError(f"path.routes item {number} has unknown keys: {', '.join(unknown)}")
        missing = sorted({"name", "steps"} - set(value))
        if missing:
            raise SpecError(f"path.routes item {number} lacks: {', '.join(missing)}")
        name = value["name"]
        if not isinstance(name, str) or not ROUTE_NAME.match(name):
            raise SpecError(
                f"path.routes item {number}: name must be lower-case letters, digits and single hyphens"
            )
        if name in names:
            raise SpecError(f"path.routes lists route {name!r} twice")
        names.add(name)
        if not isinstance(value["steps"], list) or not value["steps"]:
            raise SpecError(f"route {name} must have steps, a non-empty list")
        found.append((name, value))
    default = path["default_route"]
    if not isinstance(default, str) or default not in names:
        raise SpecError(
            f"path.default_route must name one of the routes: {', '.join(name for name, _ in found)}"
        )
    return found, default


def load(spec: Spec, path: object, atomics: Path, route: str | None = None) -> Plan:
    """Every route checked against `atomics`, then the requested route selected for execution."""

    if path is None:
        if route is not None:
            raise SpecError(f"route {route!r} was selected, but the spec has no path")
        return Plan((), None, upload_host(spec))
    if not isinstance(path, dict):
        raise SpecError("path must be a mapping with steps or named routes")
    named = "routes" in path or "default_route" in path
    if not named:
        if route is not None:
            raise SpecError(
                f"route {route!r} was selected, but the spec has one unnamed path; leave --route out"
            )
        unknown = sorted(str(key) for key in path if key not in PATH_KEYS)
        if unknown:
            raise SpecError(f"path has unknown keys: {', '.join(unknown)}")
        if not isinstance(path.get("steps"), list) or not path["steps"]:
            raise SpecError("path must have steps, a list")
        seen: set[str] = set()
        steps = _steps(path["steps"], spec, atomics, seen)
        return Plan(steps, _goal(path.get("goal"), spec, steps), upload_host(spec))

    entries, default = _named_entries(path)
    selected = route or default
    names = [name for name, _ in entries]
    if selected not in names:
        raise SpecError(f"unknown route {selected!r}; choose one of: {', '.join(names)}")
    same_typed_routes = [
        (name, tuple(item.get("id") for item in entry["steps"] if isinstance(item, dict)))
        for name, entry in entries
    ] == [(candidate.name, candidate.step_ids) for candidate in spec.routes]
    raw_edges = path.get("edges", [])
    expected_edges = [
        {"from_step": edge.from_step, "outcome": edge.outcome, "to_step": edge.to_step}
        for edge in spec.path_edges
    ]
    if same_typed_routes and raw_edges != expected_edges:
        raise SpecError("path.edges differs from the typed blocked-edge contract of the spec")
    if not same_typed_routes and raw_edges:
        raise SpecError("path.edges requires the routes retained by the typed spec")
    retained_edges = spec.path_edges if same_typed_routes else ()

    seen: set[str] = set()
    route_plans: list[RoutePlan] = []
    for name, entry in entries:
        retained = next((candidate for candidate in spec.routes if candidate.name == name), None)
        raw_ids = tuple(item.get("id") for item in entry["steps"] if isinstance(item, dict))
        declared = retained.steps if retained is not None and retained.step_ids == raw_ids else ()
        steps = _steps(entry["steps"], spec, atomics, seen, declared)
        route_plans.append(RoutePlan(name, steps, _goal(entry.get("goal"), spec, steps)))
    chosen = next(candidate for candidate in route_plans if candidate.name == selected)
    return Plan(
        chosen.steps,
        chosen.goal,
        upload_host(spec),
        selected,
        tuple(route_plans),
        retained_edges,
    )


def plan(spec: Spec, rendered: Path | None, route: str | None = None) -> Plan:
    """The spec's path, read against the technique YAMLs of the rendered build folder.

    `rendered` is None when no host is built from the spec. A spec with a path
    is refused then, since the technique YAMLs are fetched for the build.
    """

    found = _raw_section(spec)
    if found is None:
        if route is not None:
            raise SpecError(f"route {route!r} was selected, but the spec has no path")
        return Plan((), None, upload_host(spec))
    if rendered is None:
        raise SpecError(
            "the spec has a path, and every host runs a pinned image: the path's published files are "
            "fetched and carried only by hosts built from base, so build the path's hosts from base "
            "or leave the path out"
        )
    return load(spec, found, rendered / "atomics", route)


# The executor


def exec_argv(container: str, step: Step, tag: str, argv: tuple[str, ...]) -> list[str]:
    """The docker exec command line of a step's test: its account, folder and environment, then the vector as is."""

    return [
        "docker",
        "exec",
        "--user",
        step.account,
        "--workdir",
        step.workdir,
        "--env",
        f"HOME={home(step.account)}",
        "--env",
        f"USER={step.account}",
        "--env",
        f"LOGNAME={step.account}",
        "--env",
        f"BLUEFIRE_TAG={tag}",
        container,
        *argv,
    ]


def kill_script(tag: str) -> str:
    """Bash that kills every process whose environment holds BLUEFIRE_TAG=<tag>, until none is left.

    It uses bash builtins, so that it starts no program besides sleep between rounds.
    """

    return (
        f"want={shlex.quote('BLUEFIRE_TAG=' + tag)}; total=0; "
        "for round in 1 2 3 4 5 6 7 8 9 10; do found=0; "
        'for d in /proc/[0-9]*; do pid=${d#/proc/}; [ "$pid" = "$$" ] && continue; '
        'while IFS= read -r -d "" v; do if [ "$v" = "$want" ]; then '
        'kill -9 "$pid" 2>/dev/null && found=$((found+1)); break; fi; done 2>/dev/null < "$d/environ"; done; '
        "total=$((total+found)); [ $found -eq 0 ] && break; sleep 0.2; done; "
        'echo "killed $total"'
    )


def docker_error(code: int | None, stderr: str) -> bool:
    """True when Docker or the container runtime could not start the command (exit 125 to 127 with its error)."""

    return code in (125, 126, 127) and any(marker in stderr for marker in DOCKER_ERRORS)


def happened(
    prereq_passed: bool,
    exit_code: int | None,
    stderr: str,
    check: str | None,
    stopped: bool,
    proof: block_proof.BlockProof | None = None,
) -> tuple[str, str]:
    """What happened in a step, and why, by the design's words.

    `check` is the effect check's result: "pass", "fail", "error", or None when
    it did not run. A block is a failed effect check plus a separate positive
    response proof; command exits and response modes are never enough.
    """

    if stopped:
        return INCONCLUSIVE, "the run was stopped during the step"
    if not prereq_passed:
        return NOT_ATTEMPTED, "the published prerequisite check did not pass"
    if docker_error(exit_code, stderr):
        return NOT_ATTEMPTED, "Docker could not start the test"
    if check == "pass":
        return TOOK_EFFECT, "the effect check passed"
    if check == "fail" and proof is not None and proof.result == "pass":
        return BLOCKED, proof.basis
    if proof is not None and proof.result == "error":
        return INCONCLUSIVE, proof.basis
    if check == "fail":
        return NO_EFFECT, "the test ran and the effect check failed"
    return INCONCLUSIVE, "the effect check itself could not be run"


def _unproved_response_prerequisite(step: Step, record: dict) -> bool:
    """A real fail2ban-windowed SSH prerequisite failed without a proved block."""

    return (
        FAIL2BAN_RESPONSE in block_candidates(getattr(step, "blocked_by", None))
        and record.get("prereq_passed") is False
        and record.get("exit_code") is not None
        and record.get("happened") == INCONCLUSIVE
    )


def fill(text: str, addresses: dict[str, dict[str, str]]) -> str:
    """Put each host's address in each {ip:<host>@<network>}."""

    def one(match: re.Match) -> str:
        found = (addresses.get(match.group(1)) or {}).get(match.group(2))
        if not found:
            raise KeyError(f"no address of {match.group(1)} on {match.group(2)}")
        return found

    return IP_FILL.sub(one, text)


def iso(nanoseconds: int | None) -> str | None:
    if nanoseconds is None:
        return None
    seconds, rest = divmod(int(nanoseconds), 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{rest // 1000:06d}Z"


def out_of_order(record: dict | None) -> bool:
    """True when the daemon stamped an exec's exec_die before its exec_start, as a loaded daemon can."""

    if not record or record.get("start") is None or record.get("die") is None:
        return False
    return record["die"] < record["start"]


def daemon_times(record: dict | None) -> dict:
    """A step's start and end from the daemon's exec_start and exec_die of its exec, as recorded by the watch.

    They are used only when they are in order: with an end before the start
    there are none, and the step is timed by the engine's clock.
    """

    if not record or record.get("start") is None or record.get("die") is None or out_of_order(record):
        return {}
    code = record.get("exit_code")
    return {
        "started_ns": record["start"],
        "ended_ns": record["die"],
        "seconds": round((record["die"] - record["start"]) / 1e9, 3),
        "daemon_exit_code": int(code) if code not in (None, "") else None,
        "exec_id": record.get("exec_id"),
        "time_source": "daemon",
    }


def _member(archive: bytes, name: str) -> bytes | None:
    """A regular file of a gzip tar archive, by its name as tar lists it."""

    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as opened:
        for member in opened.getmembers():
            if (
                member.name.rstrip("/") == name.rstrip("/")
                and member.isreg()
                and member.size <= LARGEST_MEMBER
            ):
                return opened.extractfile(member).read()
    return None


def matching_upload(uploads: Path, source: str, digest: str) -> tuple[bytes | None, dict, str]:
    """Return the stored upload whose index row has exactly `source` and `digest`.

    The index is evidence, not authority: the numbered file must also have the
    row's SHA-256 and size. An earlier unrelated upload is ignored.
    """

    observed: dict = {"from": source, "sha256": digest}
    index = uploads / "index.tsv"
    if not index.is_file():
        return None, observed, "the stand-in internet stored no upload"
    matched = []
    for line_number, line in enumerate(
        index.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        fields = line.split()
        if len(fields) != 4:
            return (
                None,
                observed,
                f"line {line_number} of index.tsv is not '<n> <peer> <sha256> <size>'",
            )
        number, peer, indexed_digest, size = fields
        if (
            not number.isdecimal()
            or re.fullmatch(r"[0-9a-f]{64}", indexed_digest) is None
            or not size.isdecimal()
        ):
            return (
                None,
                observed,
                f"line {line_number} of index.tsv has an invalid number, SHA-256 or size",
            )
        if peer == source and indexed_digest == digest:
            matched.append((number, indexed_digest, size))
    if not matched:
        return None, observed, f"no upload from {source} has SHA-256 {digest}"
    failures = []
    for number, indexed_digest, size in matched:
        candidate = uploads / f"{number}.bin"
        if not candidate.is_file():
            failures.append(f"{number}.bin is missing")
            continue
        body = candidate.read_bytes()
        actual_digest = hashlib.sha256(body).hexdigest()
        if actual_digest != indexed_digest:
            failures.append(f"{number}.bin does not have the SHA-256 recorded in index.tsv")
            continue
        if len(body) != int(size):
            failures.append(f"{number}.bin has {len(body)} bytes, not {size} recorded in index.tsv")
            continue
        observed.update({"upload": number, "stored_sha256": actual_digest, "size": size})
        return body, observed, "the matching upload agrees with its index row"
    return None, observed, f"the matching upload is invalid: {'; '.join(failures)}"


def matching_goal_check(
    uploads: Path,
    source: str,
    digest: str | None,
    contains: str,
    inner: str,
    expected: bytes | None,
) -> dict:
    """The matching upload holds `contains`, whose `inner` is byte for byte `expected`."""

    observed: dict = {}

    def result(passed: bool, why: str) -> dict:
        return {"passed": passed, "why": why, "observed": observed}

    if digest is None:
        return result(False, "the file whose upload should match was not copied out")
    stored, matched, why = matching_upload(uploads, source, digest)
    observed.update(matched)
    if stored is None:
        return result(False, why)
    if expected is None:
        return result(False, "the file to compare with was not copied out")
    try:
        outer = _member(stored, contains)
        observed["contains"] = outer is not None
        if outer is None:
            return result(False, f"the upload holds no {contains}")
        found = _member(outer, inner)
    except (tarfile.TarError, OSError, EOFError) as error:
        return result(False, f"an archive could not be read: {error}"[:300])
    observed["inner"] = found is not None
    if found is None:
        return result(False, f"{contains} holds no {inner}")
    observed["inner_sha256"] = hashlib.sha256(found).hexdigest()
    if found != expected:
        return result(False, f"{inner} in the upload differs from the file on the host")
    return result(True, f"{inner} in the matching upload is byte for byte the file on the host")


def goal_check(uploads: Path, source: str, contains: str, inner: str, expected: bytes | None) -> dict:
    """The first upload holds `contains`, whose `inner` is byte for byte `expected`."""

    observed: dict = {}

    def result(passed: bool, why: str) -> dict:
        return {"passed": passed, "why": why, "observed": observed}

    index = uploads / "index.tsv"
    if not index.is_file():
        return result(False, "the stand-in internet stored no upload")
    lines = index.read_text(encoding="utf-8", errors="replace").splitlines()
    fields = lines[0].split() if lines else []
    if len(fields) != 4:
        return result(False, "the first line of index.tsv is not '<n> <peer> <sha256> <size>'")
    number, peer, digest, size = fields
    observed.update({"upload": number, "from": peer, "sha256": digest, "size": size})
    if peer != source:
        return result(False, f"the first upload came from {peer}, not {source}")
    stored = uploads / f"{number}.bin"
    if not stored.is_file() or hashlib.sha256(stored.read_bytes()).hexdigest() != digest:
        return result(False, f"{number}.bin is missing or does not have the SHA-256 in index.tsv")
    if expected is None:
        return result(False, "the file to compare with was not copied out")
    try:
        outer = _member(stored.read_bytes(), contains)
        observed["contains"] = outer is not None
        if outer is None:
            return result(False, f"the upload holds no {contains}")
        found = _member(outer, inner)
    except (tarfile.TarError, OSError, EOFError) as error:
        return result(False, f"an archive could not be read: {error}"[:300])
    observed["inner"] = found is not None
    if found is None:
        return result(False, f"{contains} holds no {inner}")
    observed["inner_sha256"] = hashlib.sha256(found).hexdigest()
    if found != expected:
        return result(False, f"{inner} in the upload differs from the file on the host")
    return result(True, f"{inner} in the first upload is byte for byte the file on the host")


def summary(manifest: dict) -> str:
    """The path as Markdown, for a CI job's summary."""

    found = manifest.get("path") or {}
    steps = found.get("steps") or []
    lines = [f"### Path of {manifest.get('range')}", ""]
    if found.get("skipped"):
        lines += [f"Not run: {found['skipped']}", ""]
    if found.get("stopped"):
        lines += [f"Stopped: {found['stopped']}", ""]
    if steps:
        lines += [
            "| Step | Host | Technique / tool | Test | Seconds | Exit code | What happened | The check |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for step in steps:
            seconds = step.get("seconds")
            if seconds is not None and step.get("time_source") != "daemon":
                seconds = f"{seconds} (engine clock)"
            check = (step.get("check") or {}).get("result") or "not run"
            timeout = " (stopped by its timeout)" if step.get("stopped_by_timeout") else ""
            lines.append(
                f"| {step['id']} | {step['host']} | {step.get('technique') or step.get('tool')} | "
                f"{step['name']} | "
                f"{'' if seconds is None else seconds} | {'' if step.get('exit_code') is None else step['exit_code']} | "
                f"{step['happened']}{timeout} | {check} |"
            )
        tests = {step["guid"] for step in steps if step.get("guid")}
        tools = {step["tool"] for step in steps if step.get("tool")}
        ran = [count(len(tests), "published test")] if tests else []
        ran += [count(len(tools), "published tool")] if tools else []
        lines += ["", f"{count(len(steps), 'step')}, which ran {' and '.join(ran)}.", ""]
    goal = found.get("goal")
    if goal:
        state = (
            "passed" if goal.get("passed") else ("not checked" if goal.get("passed") is None else "failed")
        )
        lines += [f"Goal, {goal.get('plain')}: {state}. {goal.get('why') or ''}".rstrip(), ""]
    first = next((step for step in steps if step.get("seconds") is not None), None)
    if first:
        lines += [f"The first step, {first['id']}, took {first['seconds']} s.", ""]
    lines += [
        "Times are the Docker daemon's times of each test's exec_start and exec_die; a time marked "
        "(engine clock) is the engine's own, used only when those events were not matched or the end came "
        "before the start. "
        "A step is blocked only when its effect is absent and fresh evidence positively ties the real attempt "
        "to a response that took effect.",
        "",
    ]
    return "\n".join(lines)


class Executor:
    """Runs a plan's steps in a sealed range through the engine `run` (an `engine.Run`), and records them.

    It uses the engine's sealed containers, its event watch, its own commands
    (`execute`) for checks and kills, and `copy_out` for the goal's files.
    """

    def __init__(self, run, plan: Plan, addresses: dict[str, dict[str, str]]):
        self.run = run
        self.plan = plan
        self.addresses = addresses
        self.claimed: set[str] = set()
        # Why the watch is taken to be blind: it did not report a step's own exec in time.
        self.blind: str | None = None
        self.record = run.manifest["path"]
        self.folder = run.out / "raw" / "steps"
        self.block_proofs = block_proof.for_run(run)

    # Helpers

    def container(self, host: str) -> str:
        identifier = self.run.containers.get(host)
        if identifier is None or identifier not in self.run.watch.containers:
            raise RuntimeError(f"{host} is not a container of the sealed range: the path runs only there")
        return identifier

    def stop_reason(self) -> str | None:
        """Why the path must stop now: a finding of the event watch, a watch that no longer runs, or one
        that did not report the start and end of a step's own command in time."""

        watch = self.run.watch
        with watch.lock:
            if watch.findings:
                return "an event on the range that the engine did not cause: see seal.json"
            if not watch.alive:
                return "the event watch on the range stopped, so nothing watched the seal: see seal.json"
        return self.blind

    def stopped(self) -> bool:
        return self.stop_reason() is not None

    def proof_view(self, step: Step, record: dict) -> dict:
        """The non-secret step facts a response adapter may bind to its fresh evidence."""

        found = dict(record)
        source = step.transport.source if step.transport is not None else step.host
        target = (
            step.transport.target if step.transport is not None else (step.to[0] if step.to else step.host)
        )
        found["_source_host"] = source
        found["_target_host"] = target
        shared = sorted(set(self.addresses.get(source, {})) & set(self.addresses.get(target, {})))
        if len(shared) == 1:
            found["_source_ip"] = self.addresses[source][shared[0]]
        if WEB_FIREWALL_RESPONSE in block_candidates(step.blocked_by) and step.tool == "sqlmap":
            target_url = urlsplit(str(step.args.get("url", "")))
            found["_request"] = {
                "uri_path": target_url.path,
                "request_method": "GET",
                "user_agent_prefix": "sqlmap/",
            }
        return found

    def prepare_block(
        self,
        step: Step,
        record: dict,
        only: tuple[str, ...] | None = None,
    ) -> tuple[_BlockCursor, ...]:
        """Snapshot each requested active candidate immediately before a real attempt."""

        if step.blocked_by is None or self.block_proofs is None:
            return ()
        view = self.proof_view(step, record)
        prepared = []
        for response_id in block_candidates(step.blocked_by):
            if only is not None and response_id not in only:
                continue
            cursor = self.block_proofs.before(response_id, view)
            if cursor is not None:
                prepared.append(_BlockCursor(response_id, cursor))
        return tuple(prepared)

    def finish_block(
        self,
        step: Step,
        record: dict,
        cursors: tuple[_BlockCursor, ...],
    ) -> tuple[_BlockCursor, ...]:
        """Close every prepared evidence window immediately after the command returns."""

        if step.blocked_by is None or self.block_proofs is None or not cursors:
            return cursors
        view = self.proof_view(step, record)
        return tuple(
            _BlockCursor(
                prepared.response_id,
                self.block_proofs.finish(prepared.response_id, view, prepared.cursor),
            )
            for prepared in cursors
        )

    def prove_block(
        self,
        step: Step,
        record: dict,
        cursors: tuple[_BlockCursor, ...],
        ssh_denial: dict[str, object] | None = None,
    ) -> block_proof.BlockProof | None:
        """Use any positive candidate proof; otherwise fail closed on uncertain evidence."""

        if step.blocked_by is None or self.block_proofs is None or not cursors:
            return None
        view = self.proof_view(step, record)
        results = []
        for prepared in cursors:
            candidate_view = view
            if prepared.response_id == FAIL2BAN_RESPONSE and ssh_denial is not None:
                candidate_view = {**view, "_ssh_denial": dict(ssh_denial)}
            proof = self.block_proofs.after(prepared.response_id, candidate_view, prepared.cursor)
            if proof is not None:
                results.append((prepared.response_id, proof))
        if not results:
            return None
        response_id, proof = next(
            (candidate for candidate in results if candidate[1].result == "pass"),
            next(
                (candidate for candidate in results if candidate[1].result == "error"),
                results[0],
            ),
        )
        if proof is not None:
            record["block"] = {
                # The guard's id, as in the manifest's `guards`.
                "response": response_id,
                # The host that refused the connection or the request. A step that runs "on build from
                # web" and is refused at web's SSH door was stopped at web, not at build.
                "at": view["_target_host"],
                "result": proof.result,
                "basis": proof.basis,
                "evidence": [dict(item) for item in proof.evidence],
            }
        return proof

    def announce(self, identifier: str, argv: list[str] | tuple[str, ...]) -> None:
        action = " ".join(argv)
        self.run.watch.expect("container", f"exec_create: {action}", id=identifier)
        self.run.watch.expect("container", f"exec_start: {action}", id=identifier)
        self.run.watch.expect("container", "exec_die", id=identifier)

    def events_of(self, identifier: str, argv: tuple[str, ...]) -> dict | None:
        """The daemon's exec_start and exec_die of the command, waited for a little after it returned,
        and for the watch's time to settle more when they are late."""

        command = " ".join(argv)
        deadline = time.monotonic() + EVENT_SECONDS + WATCH_SECONDS
        while True:
            found = self.run.watch.exec_of(identifier, command, self.claimed)
            if found and found.get("die") is not None:
                self.claimed.add(found["exec_id"])
                return found
            if time.monotonic() > deadline:
                if found:
                    self.claimed.add(found["exec_id"])
                return found
            time.sleep(POLL_SECONDS)

    def launch(
        self, step: Step, tag: str, argv: tuple[str, ...]
    ) -> tuple[
        str,
        str,
        str,
        list[str],
        tuple[str, ...],
        tuple[step_transport.TaggedCleanup, ...],
    ]:
        """Build one outer Docker exec and the tagged endpoints it can leave running."""

        route = step.transport
        if route is None:
            host, account = step.host, step.account
            identifier = self.container(host)
            return (
                host,
                account,
                identifier,
                exec_argv(identifier, step, tag, argv),
                argv,
                (step_transport.TaggedCleanup(host, account, tag),),
            )

        identifier = self.container(route.source)
        made = step_transport.invocation(identifier, route, tag, step.workdir, argv)
        launcher = made.timeout_cleanup[0]
        return (
            launcher.host,
            launcher.account,
            identifier,
            list(made.docker_argv),
            made.exec_argv,
            made.timeout_cleanup,
        )

    def exec(
        self, step: Step, tag: str, argv: tuple[str, ...], timeout: float, folder: Path, name: str
    ) -> dict:
        """Run one published vector directly or over its SSH transport; write stdout and stderr to files."""

        launcher_host, _launcher_account, identifier, command, event_argv, timeout_cleanup = self.launch(
            step, tag, argv
        )
        out_path, err_path = folder / f"{name}.stdout", folder / f"{name}.stderr"
        self.announce(identifier, event_argv)
        engine_start = time.time_ns()
        timed_out = stopped = False
        with out_path.open("wb") as out, err_path.open("wb") as err:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            deadline = time.monotonic() + timeout
            try:
                while process.poll() is None:
                    if self.stopped():
                        stopped = True
                        break
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
                    time.sleep(POLL_SECONDS)
            except BaseException:
                self.kill(timeout_cleanup, process)
                raise
            if timed_out or stopped:
                self.kill(timeout_cleanup, process)
        engine_end = time.time_ns()
        stderr = err_path.read_text(encoding="utf-8", errors="replace")
        found = {
            "command": command,
            "exit_code": process.returncode,
            "timed_out": timed_out,
            "stopped": stopped,
            "stdout_file": out_path.name,
            "stderr_file": err_path.name,
            "stderr": stderr,
            "engine_started_ns": engine_start,
            "engine_ended_ns": engine_end,
        }
        events = self.events_of(identifier, event_argv)
        # The watch must report the command's own start and end: that shows it still reads Docker's events.
        if (events is None or events.get("die") is None) and self.blind is None:
            self.blind = (
                f"the event watch did not report the {'end' if events else 'start'} of the exec of {name} on "
                f"{launcher_host} within {EVENT_SECONDS + WATCH_SECONDS} s, so nothing watched the seal during "
                "that step"
            )
        found["stopped"] = stopped or self.stopped()
        found.update(daemon_times(events))
        if "started_ns" not in found:
            why = (
                "the daemon's exec_die came before its exec_start"
                if out_of_order(events)
                else "the daemon's exec events were not matched"
            )
            found.update(
                {
                    "started_ns": engine_start,
                    "ended_ns": engine_end,
                    "seconds": round((engine_end - engine_start) / 1e9, 3),
                    "time_source": f"engine clock ({why})",
                }
            )
        return found

    @staticmethod
    def observed(found: dict) -> dict:
        """One command's observed exit and timing, without its output or arguments."""

        kept = {
            key: found.get(key)
            for key in (
                "exit_code",
                "daemon_exit_code",
                "timed_out",
                "time_source",
                "started_ns",
                "ended_ns",
                "seconds",
            )
            if found.get(key) is not None
        }
        kept["started"] = iso(found.get("started_ns"))
        kept["ended"] = iso(found.get("ended_ns"))
        return kept

    def kill(
        self,
        cleanups: tuple[step_transport.TaggedCleanup, ...],
        process: subprocess.Popen,
    ) -> None:
        """Kill the tag on every declared endpoint, then the outer Docker client if need be.

        Each kill uses the tagged process's account: container root cannot read
        another account's environment without CAP_SYS_PTRACE.
        """

        entries = []
        for cleanup in cleanups:
            entry: dict = {"tag": cleanup.tag, "account": cleanup.account}
            # Keep legacy direct-exec kill records unchanged; transported kills need their two hosts.
            if len(cleanups) > 1:
                entry["host"] = cleanup.host
            entries.append(entry)
            self.record.setdefault("kills", []).append(entry)
            try:
                identifier = self.container(cleanup.host)
                done = self.run.execute(
                    identifier, kill_script(cleanup.tag), KILL_SECONDS, "engine:kill", cleanup.account
                )
                entry["output"] = done.stdout.strip()[-200:]
            except RuntimeError as error:
                entry["error"] = str(error)[:300]
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            if entries:
                entries[0]["docker client killed"] = True
            process.kill()
            process.wait()

    def evaluate(self, check: Check, step: Step, stdout: str) -> tuple[str, list[dict]]:
        """Run the effect check: ("pass" | "fail" | "error", what each part ran and saw)."""

        tag = f"engine:check:{step.id}"
        if check.kind == "output":
            return ("pass" if check.text in stdout else "fail"), [
                {
                    "kind": "output_contains",
                    "text": check.text,
                    "result": "pass" if check.text in stdout else "fail",
                }
            ]
        if check.kind == "all":
            results, parts = [], []
            for part in check.parts:
                result, seen = self.evaluate(part, step, stdout)
                results.append(result)
                parts += seen
            overall = "fail" if "fail" in results else ("error" if "error" in results else "pass")
            return overall, parts
        if check.kind == "run":
            return self.root(check.host, check.run, tag)
        # upload
        assert check.of is not None
        if check.selection != "matching":
            first, seen = self.root(
                self.plan.upload_host, f"head -n 1 {build.INET_UPLOADS}/index.tsv", tag, raw=True
            )
            host, path = check.of
            digest, more = self.root(host, f"sha256sum {shlex.quote(path)}", tag, raw=True)
            seen += more
            if "error" in (first, digest):
                return "error", seen
            try:
                source = fill(check.source, self.addresses)
            except KeyError as error:
                seen.append({"kind": "upload", "error": str(error)})
                return "error", seen
            fields = seen[0]["stdout"].split()
            wanted = seen[1]["stdout"].split()[:1]
            good = len(fields) == 4 and fields[1] == source and wanted == [fields[2]]
            seen.append(
                {
                    "kind": "upload",
                    "first upload": fields,
                    "from": source,
                    "sha256 on the host": wanted,
                    "result": "pass" if good else "fail",
                }
            )
            return ("pass" if good else "fail"), seen

        host, path = check.of
        digest_result, seen = self.root(host, f"sha256sum {shlex.quote(path)}", tag, raw=True)
        if digest_result == "error":
            return "error", seen
        wanted = seen[0]["stdout"].split()[:1]
        if len(wanted) != 1 or re.fullmatch(r"[0-9a-f]{64}", wanted[0]) is None:
            seen.append({"kind": "upload", "error": "sha256sum returned no SHA-256"})
            return "error", seen
        try:
            source = fill(check.source, self.addresses)
        except KeyError as error:
            seen.append({"kind": "upload", "error": str(error)})
            return "error", seen
        copied = self.run.copy_out(self.plan.upload_host, build.INET_UPLOADS)
        copied_entry = {
            "kind": "copy",
            "host": self.plan.upload_host,
            "path": build.INET_UPLOADS,
            **copied,
        }
        seen.append(copied_entry)
        if not copied.get("copied") or copied.get("refused"):
            copied_entry["result"] = "error"
            return "error", seen
        folder = self.run.out / "raw" / "hosts" / self.plan.upload_host / build.INET_UPLOADS.lstrip("/")
        _, observed, why = matching_upload(folder, source, wanted[0])
        good = "upload" in observed
        seen.append(
            {
                "kind": "upload",
                "from": source,
                "sha256 on the host": wanted[0],
                "matching upload": observed,
                "why": why,
                "result": "pass" if good else "fail",
            }
        )
        return ("pass" if good else "fail"), seen

    def root(self, host: str, script: str, tag: str, raw: bool = False) -> tuple[str, list[dict]]:
        """A command of the check, as root. Exit 0 passes, another exit fails; a command that could not run errs.

        With `raw`, any exit that is not an error counts as "pass": the caller judges the output.
        """

        entry: dict = {"kind": "run", "host": host}
        try:
            command = fill(script, self.addresses)
        except KeyError as error:
            entry["error"] = str(error)
            return "error", [entry]
        entry["command"] = command
        try:
            done = self.run.execute(self.container(host), command, CHECK_SECONDS, tag)
        except RuntimeError as error:
            entry["error"] = str(error)[:300]
            entry["result"] = "error"
            return "error", [entry]
        entry.update(
            {"exit_code": done.returncode, "stdout": done.stdout[-4000:], "stderr": done.stderr[-2000:]}
        )
        if docker_error(done.returncode, done.stderr):
            entry["result"] = "error"
        elif raw:
            entry["result"] = "pass"
        else:
            entry["result"] = "pass" if done.returncode == 0 else "fail"
        return entry["result"], [entry]

    def undo(self, step: Step, record: dict) -> None:
        """The published cleanup, with tag cleanup:<id>, as the step's account."""

        folder = self.folder / step.id
        assert step.undo is not None
        found = self.exec(step, f"cleanup:{step.id}", step.undo, CLEANUP_SECONDS, folder, "cleanup")
        record["cleanup_run"] = {
            key: found.get(key) for key in ("exit_code", "timed_out", "time_source", "started_ns", "ended_ns")
        }
        record["cleanup_run"]["started"] = iso(found.get("started_ns"))
        record["cleanup_run"]["ended"] = iso(found.get("ended_ns"))
        text = [
            f"command: {shlex.join(found['command'])}",
            f"exit code: {found['exit_code']}",
            f"time source: {found.get('time_source')}",
            "stdout:",
            (folder / "cleanup.stdout").read_text(encoding="utf-8", errors="replace"),
            "stderr:",
            found["stderr"],
        ]
        (folder / "cleanup.txt").write_text("\n".join(text), encoding="utf-8")
        (folder / "cleanup.stdout").unlink(missing_ok=True)
        (folder / "cleanup.stderr").unlink(missing_ok=True)
        self.run.write()

    def find_pair(self, step: Step, record: dict, route: step_transport.SshTransport) -> bool:
        """Read which pair of its list a guessing step found, and keep its password on the source.

        The published test does not say which pair got in. The target's own
        sshd log does: `transport.accepted_pair` reads it, and the selection
        runs inside the source container, so the password itself never reaches
        the engine. False when the log gives no clean answer: the later steps
        are then not attempted, since nothing is guessed.
        """

        tag = f"engine:found:{step.id}"
        found: dict = {
            "list": route.credential.path,
            "read_from": f"{route.target}:{step_transport.AUTH_LOG}",
        }
        record["found"] = found
        try:
            shared = sorted(
                set(self.addresses.get(route.source, {})) & set(self.addresses.get(route.target, {}))
            )
            if len(shared) != 1:
                raise ValueError(f"{route.source} has no single address toward {route.target}")
            source_ip = self.addresses[route.source][shared[0]]
            read = self.run.execute(
                self.container(route.target), step_transport.accepted_probe(source_ip), CHECK_SECONDS, tag
            )
            if read.returncode != 0:
                raise ValueError(f"reading {route.target}'s log exited {read.returncode}")
            found.update(step_transport.accepted_pair(read.stdout, source_ip, route.account))
            kept = self.run.execute(
                self.container(route.source),
                step_transport.select_script(route, found["entry"]),
                CHECK_SECONDS,
                tag,
            )
            if kept.returncode != 0:
                raise ValueError(kept.stderr.strip()[-300:] or f"the selection exited {kept.returncode}")
        except (RuntimeError, ValueError) as error:
            found["error"] = str(error)[:300]
            self.run.write()
            return False
        found["password_file"] = step_transport.found_file(route)
        self.run.write()
        return True

    # The path

    def step(self, step: Step) -> dict:
        folder = self.folder / step.id
        folder.mkdir(parents=True, exist_ok=True)
        launcher_host, launcher_account, _identifier, attack_command, _event_argv, _cleanup = self.launch(
            step, f"step:{step.id}", step.attack
        )
        semantic_argv = step.published_argv if step.tool is not None else step.attack
        record: dict = {
            "id": step.id,
            "host": step.host,
            "to": list(step.to),
            "account": step.account,
            "workdir": step.workdir,
            "name": step.name,
            "plain": step.plain,
            "args": step.args,
            "timeout": step.timeout,
            "cleanup": step.cleanup,
            "expect": list(step.expect),
            "argv": list(semantic_argv),
            "handled": iso(time.time_ns()),
            "happened": INCONCLUSIVE,
            "why": "the step had not ended",
        }
        if step.tool is not None:
            record["tool"] = step.tool
            record["launch_argv"] = list(step.attack)
            record["launcher"] = {"host": launcher_host, "account": launcher_account}
        else:
            record["technique"] = step.technique
            record["guid"] = step.guid
        if step.transport is not None:
            route = step.transport
            record["launcher"] = {"host": launcher_host, "account": launcher_account}
            record["transport"] = {
                "kind": "ssh",
                "hops": [{"source": route.source, "target": route.target, "account": route.account}],
                "credential": {
                    "kind": route.credential.kind,
                    "path": route.credential.path,
                    "from_step": route.credential.from_step,
                },
            }
        self.record["steps"].append(record)
        (folder / "command").write_text(shlex.join(attack_command) + "\n")
        stopped = False
        try:
            prereq_passed, notes = True, []
            prereq_denial: dict | None = None
            prereq_stdout = ""
            block_cursors: tuple[_BlockCursor, ...] = ()
            if step.tool is not None:
                setup = self.exec(
                    step,
                    f"engine:setup:{step.id}",
                    step.setup_argv,
                    PREREQ_SECONDS,
                    folder,
                    "setup",
                )
                record["setup_run"] = self.observed(setup)
                (folder / "setup.txt").write_text(
                    json.dumps(record["setup_run"], indent=2) + "\n", encoding="utf-8"
                )
                (folder / "setup.stdout").unlink(missing_ok=True)
                (folder / "setup.stderr").unlink(missing_ok=True)
                stopped |= setup["stopped"]
                prereq_passed = not (setup["exit_code"] != 0 or setup["timed_out"] or setup["stopped"])
                record["setup_passed"] = prereq_passed
            else:
                for number, argv in enumerate(step.prereqs, start=1):
                    prereq_cursors = ()
                    if step.transport is not None and FAIL2BAN_RESPONSE in block_candidates(step.blocked_by):
                        prereq_cursors = self.prepare_block(
                            step,
                            record,
                            only=(FAIL2BAN_RESPONSE,),
                        )
                    try:
                        found = self.exec(
                            step,
                            f"engine:prereq:{step.id}",
                            argv,
                            PREREQ_SECONDS,
                            folder,
                            "prereq",
                        )
                    finally:
                        prereq_cursors = self.finish_block(step, record, prereq_cursors)
                    stdout = (folder / "prereq.stdout").read_text(encoding="utf-8", errors="replace")
                    notes += [
                        f"prerequisite {number}: {shlex.join(found['command'])}",
                        f"exit code: {found['exit_code']}",
                        "stdout:",
                        stdout,
                        "stderr:",
                        found["stderr"],
                    ]
                    stopped |= found["stopped"]
                    if found["exit_code"] != 0 or found["timed_out"] or found["stopped"]:
                        prereq_passed = False
                        if prereq_cursors:
                            prereq_denial = found
                            prereq_stdout = stdout
                            block_cursors = prereq_cursors
                        break
            (folder / "prereq.txt").write_text(
                "\n".join(notes)
                if notes
                else (
                    "The published tool has no prerequisite check; its fixed setup is in setup.txt.\n"
                    if step.tool is not None
                    else "The published test has no prerequisite check.\n"
                ),
                encoding="utf-8",
            )
            (folder / "prereq.stdout").unlink(missing_ok=True)
            (folder / "prereq.stderr").unlink(missing_ok=True)
            record["prereq_passed"] = prereq_passed
            check_result = None
            stdout_text, stderr_text, code = "", "", None
            attempt_found: dict | None = prereq_denial
            if prereq_passed and not stopped:
                block_cursors = self.prepare_block(step, record)
                try:
                    found = self.exec(step, f"step:{step.id}", step.attack, step.timeout, folder, "attack")
                finally:
                    block_cursors = self.finish_block(step, record, block_cursors)
                attempt_found = found
                (folder / "attack.stdout").replace(folder / "stdout")
                (folder / "attack.stderr").replace(folder / "stderr")
                stdout_text = (folder / "stdout").read_text(encoding="utf-8", errors="replace")
                stderr_text, code = found["stderr"], found["exit_code"]
                stopped = found["stopped"]
                record.update(
                    {
                        "exit_code": code,
                        "stopped_by_timeout": found["timed_out"],
                        "started_ns": found["started_ns"],
                        "ended_ns": found["ended_ns"],
                        "started": iso(found["started_ns"]),
                        "ended": iso(found["ended_ns"]),
                        "seconds": found["seconds"],
                        "time_source": found["time_source"],
                    }
                )
                if found.get("daemon_exit_code") is not None:
                    record["daemon_exit_code"] = found["daemon_exit_code"]
                can_check = not stopped and not docker_error(code, stderr_text)
                if step.tool is not None and found["timed_out"]:
                    can_check = False
                if step.tool is not None and can_check and code == 0:
                    post = self.exec(
                        step,
                        f"engine:post:{step.id}",
                        step.post_argv,
                        CHECK_SECONDS,
                        folder,
                        "post",
                    )
                    record["post_run"] = self.observed(post)
                    (folder / "post.txt").write_text(
                        json.dumps(record["post_run"], indent=2) + "\n", encoding="utf-8"
                    )
                    (folder / "post.stdout").unlink(missing_ok=True)
                    (folder / "post.stderr").unlink(missing_ok=True)
                    stopped |= post["stopped"]
                    failed = post["exit_code"] != 0 or post["timed_out"]
                    if not stopped and failed:
                        check_result = (
                            "error"
                            if post["timed_out"] or docker_error(post["exit_code"], post["stderr"])
                            else "fail"
                        )
                        record["check"] = {
                            "result": check_result,
                            "parts": [{"kind": "tool_post", "result": check_result}],
                        }
                        (folder / "check.txt").write_text(
                            json.dumps(record["check"], indent=2) + "\n", encoding="utf-8"
                        )
                    else:
                        can_check = not stopped
                elif step.tool is not None:
                    # A block-capable tool whose process was refused can still conclusively show
                    # that its freshly cleared credential effect is absent. Other tool failures
                    # retain the established inconclusive result.
                    can_check = step.blocked_by is not None and bool(block_cursors) and can_check
                if can_check and "check" not in record:
                    time.sleep(GRACE_SECONDS)
                    if self.stopped():
                        stopped = True
                    else:
                        check_result, seen = self.evaluate(step.check, step, stdout_text)
                        record["check"] = {"result": check_result, "parts": seen}
                        (folder / "check.txt").write_text(json.dumps(record["check"], indent=2) + "\n")
            elif prereq_denial is not None:
                found = prereq_denial
                stdout_text = prereq_stdout
                stderr_text, code = found["stderr"], found["exit_code"]
                record.update(
                    {
                        "exit_code": code,
                        "stopped_by_timeout": found["timed_out"],
                        "started_ns": found["started_ns"],
                        "ended_ns": found["ended_ns"],
                        "started": iso(found["started_ns"]),
                        "ended": iso(found["ended_ns"]),
                        "seconds": found["seconds"],
                        "time_source": found["time_source"],
                    }
                )
                if found.get("daemon_exit_code") is not None:
                    record["daemon_exit_code"] = found["daemon_exit_code"]
                (folder / "stdout").write_text(stdout_text, encoding="utf-8")
                (folder / "stderr").write_text(stderr_text, encoding="utf-8")
                can_check = not stopped and not found["timed_out"] and not docker_error(code, stderr_text)
                if can_check:
                    time.sleep(GRACE_SECONDS)
                    if self.stopped():
                        stopped = True
                    else:
                        check_result, seen = self.evaluate(step.check, step, stdout_text)
                        record["check"] = {"result": check_result, "parts": seen}
                        (folder / "check.txt").write_text(json.dumps(record["check"], indent=2) + "\n")
            else:
                (folder / "stdout").write_text("")
                (folder / "stderr").write_text("")
            proof = None
            # A guessing test opens its own SSH connections, many of them. The lab's time limit only ends
            # a test whose connections web already refuses, so it does not stand in the way of the proof.
            guessing = step.transport is None and step.tool is None
            if (
                check_result == "fail"
                and attempt_found is not None
                and (guessing or not attempt_found["timed_out"])
                and not stopped
                and not docker_error(code, stderr_text)
            ):
                denial = (
                    guessing_receipt(stderr_text, attempt_found["timed_out"])
                    if guessing
                    else ssh_denial_receipt(
                        code,
                        stderr_text,
                        phase="prerequisite" if prereq_denial is not None else "step",
                    )
                )
                proof = self.prove_block(step, record, block_cursors, denial)
            if prereq_denial is not None:
                if not stopped and check_result == "fail" and proof is not None and proof.result == "pass":
                    record["happened"], record["why"] = BLOCKED, proof.basis
                else:
                    record["happened"] = INCONCLUSIVE
                    if stopped:
                        record["why"] = "the run was stopped during the transported prerequisite"
                    elif check_result != "fail":
                        record["why"] = (
                            "the transported prerequisite failed, and the step's absent effect was not proved"
                        )
                    elif proof is not None:
                        record["why"] = proof.basis
                    else:
                        record["why"] = "the transported prerequisite failed without positive response proof"
            else:
                record["happened"], record["why"] = happened(
                    prereq_passed, code, stderr_text, check_result, stopped, proof
                )
            if step.tool is not None and not prereq_passed and not stopped:
                record["happened"] = NOT_ATTEMPTED
                record["why"] = "the fixed published-tool setup did not pass"
            if "check" not in record:
                (folder / "check.txt").write_text("The check did not run: " + record["why"] + "\n")
            self.run.write()
            attempted = prereq_denial is None and (
                record["happened"] in (TOOK_EFFECT, NO_EFFECT)
                or (record["happened"] == INCONCLUSIVE and code is not None)
            )
            if step.cleanup == "after_check" and attempted and not stopped:
                self.undo(step, record)
            elif step.cleanup == "none":
                (folder / "cleanup.txt").write_text(
                    "cleanup: none. The published step has none, or the spec runs none.\n"
                )
        except BaseException:
            record["happened"], record["why"] = INCONCLUSIVE, "the run was stopped during the step"
            self.run.write()
            raise
        if stopped:
            self.record["stopped"] = self.stop_reason() or "the run was stopped during the step"
        self.run.write()
        return record

    def goal(self, selected: Goal | None = None) -> dict:
        """The goal check, on files copied out of the range: the route's own check for a path the engine
        runs, and for a range handed to an outside attacker, what arrived (`arrival`)."""

        goal = selected if selected is not None else self.plan.goal
        assert goal is not None
        result: dict = {"plain": goal.plain, "after": goal.after, "passed": None}
        self.record["goal"] = result
        if self.record.get("outside"):
            return self.arrival(goal, result)
        try:
            source = fill(goal.source, self.addresses)
        except KeyError as error:
            result.update({"passed": False, "why": str(error)})
            return result
        uploads = self.run.copy_out(self.plan.upload_host, build.INET_UPLOADS)
        host, path = goal.equals
        copied = self.run.copy_out(host, path)
        result["copied"] = {
            f"{self.plan.upload_host}:{build.INET_UPLOADS}": uploads,
            f"{host}:{path}": copied,
        }
        raw = self.run.out / "raw" / "hosts"
        expected_file = raw / host / path.lstrip("/")
        expected = expected_file.read_bytes() if copied.get("copied") and expected_file.is_file() else None
        uploads_folder = raw / self.plan.upload_host / build.INET_UPLOADS.lstrip("/")
        if goal.selection == "matching":
            assert goal.of is not None
            match_host, match_path = goal.of
            match_copied = self.run.copy_out(match_host, match_path)
            result["copied"][f"{match_host}:{match_path}"] = match_copied
            match_file = raw / match_host / match_path.lstrip("/")
            digest = (
                hashlib.sha256(match_file.read_bytes()).hexdigest()
                if match_copied.get("copied") and match_file.is_file()
                else None
            )
            found = matching_goal_check(
                uploads_folder,
                source,
                digest,
                goal.contains,
                goal.inner,
                expected,
            )
        else:
            found = goal_check(
                uploads_folder,
                source,
                goal.contains,
                goal.inner,
                expected,
            )
        result.update(found)
        result["check"] = {
            "from": source,
            "contains": goal.contains,
            "inner": goal.inner,
            "equals": f"{host}:{path}",
        }
        if goal.of is not None:
            result["check"]["upload"] = "matching"
            result["check"]["sha256_equals"] = f"{goal.of[0]}:{goal.of[1]}"
        self.run.write()
        return result

    def arrival(self, goal: Goal, result: dict) -> dict:
        """The goal of a range handed to an outside attacker, which need not go the route's way: reached
        when the file that the goal names is found in what the stand-in internet kept, its uploads and its
        access log, whoever sent it and in any of the wrappings that `arrived` reads. The route's own check,
        which asks for the route's archive from the route's sender, is not made."""

        inet = self.plan.upload_host
        kept = (build.INET_UPLOADS, build.INET_LOG)
        result["copied"] = {f"{inet}:{where}": self.run.copy_out(inet, where) for where in kept}
        host, path = goal.equals
        copied = self.run.copy_out(host, path)
        result["copied"][f"{host}:{path}"] = copied
        raw = self.run.out / "raw" / "hosts"
        expected_file = raw / host / path.lstrip("/")
        expected = expected_file.read_bytes() if copied.get("copied") and expected_file.is_file() else None
        uploads, log = (raw / inet / where.lstrip("/") for where in kept)
        result.update(arrived.judge(uploads, log, expected, inet))
        missing = [where for where in kept if not result["copied"][f"{inet}:{where}"].get("copied")]
        if missing and not result["passed"]:
            result["why"] += f"; {' and '.join(missing)} could not be copied out of {inet}"
        result["check"] = {"arrived_at": inet, "read": list(kept), "equals": f"{host}:{path}"}
        self.run.write()
        return result

    def run_path(self) -> None:
        if not sealed(self.run.phases):
            raise RuntimeError("the path runs only once the seal's phases before it have passed")
        self.folder.mkdir(parents=True, exist_ok=True)
        routes = {route.name: route for route in self.plan.routes}
        current = routes.get(self.plan.route) if self.plan.route is not None else None
        if current is None:
            current = RoutePlan(self.plan.route or "", self.plan.steps, self.plan.goal)
        # The steps whose credential the later steps log in with, and that did not give one: what each is.
        failed_sources: dict[str, str] = {}
        executed: list[Step] = []
        active_goal = current.goal
        goal_blocker: str | None = None
        stopped_step: Step | None = None
        uncertain_step: Step | None = None
        while current is not None:
            switched = False
            for step in current.steps:
                reason = self.stop_reason()
                if reason:
                    self.record["stopped"] = reason
                    current = None
                    break
                route = step.transport
                dependency = route.credential.from_step if route is not None else None
                if dependency in failed_sources:
                    goal_blocker = dependency
                    self.record.setdefault("notes", []).append(
                        f"Step {step.id} and the remaining path were not attempted because "
                        f"{failed_sources[dependency]} {dependency} did not produce its declared credential."
                    )
                    current = None
                    break
                record = self.step(step)
                executed.append(step)
                if self.record.get("stopped"):
                    current = None
                    break
                if record["happened"] == BLOCKED:
                    edge = next(
                        (
                            candidate
                            for candidate in self.plan.edges
                            if candidate.from_step == step.id and candidate.outcome == BLOCKED
                        ),
                        None,
                    )
                    if edge is None:
                        stopped_step = step
                        current = None
                        break
                    target = routes[edge.to_route]
                    turn = {
                        "from_step": edge.from_step,
                        "outcome": edge.outcome,
                        "to_step": edge.to_step,
                        "from_route": edge.from_route,
                        "to_route": edge.to_route,
                    }
                    record["turn"] = {"outcome": edge.outcome, "to_step": edge.to_step}
                    self.record.setdefault("turns", []).append(turn)
                    # `planned` remains the exact resolved traversal: its already executed prefix,
                    # followed by the declared destination route whose first step is the edge target.
                    self.record["planned"] = [item["id"] for item in self.record["steps"]] + [
                        item.id for item in target.steps
                    ]
                    current = target
                    active_goal = target.goal
                    switched = True
                    self.run.write()
                    break
                if _unproved_response_prerequisite(step, record):
                    uncertain_step = step
                    current = None
                    break
                # The later steps log in with what this step found, and never guess: without it they
                # are not attempted.
                found_by = next(
                    (
                        later.transport
                        for later in current.steps
                        if later.transport is not None
                        and later.transport.credential.kind == "password-list"
                        and later.transport.credential.from_step == step.id
                    ),
                    None,
                )
                if step.tool is not None and record["happened"] != TOOK_EFFECT:
                    failed_sources[step.id] = "published tool step"
                elif found_by is not None and (
                    record["happened"] != TOOK_EFFECT or not self.find_pair(step, record, found_by)
                ):
                    failed_sources[step.id] = "guessing step"
            if self.record.get("stopped") or current is None:
                break
            if switched:
                continue
            active_goal = current.goal
            current = None

        if active_goal is not None and not self.record.get("stopped"):
            if stopped_step is not None:
                self.record["goal"] = {
                    "plain": active_goal.plain,
                    "after": active_goal.after,
                    "passed": None,
                    "why": f"not checked because step {stopped_step.id} was blocked by a proved response",
                }
            elif uncertain_step is not None:
                self.record["goal"] = {
                    "plain": active_goal.plain,
                    "after": active_goal.after,
                    "passed": None,
                    "why": (
                        f"not checked because step {uncertain_step.id}'s SSH prerequisite failed without a "
                        "proved response block"
                    ),
                }
            else:
                if active_goal.after in failed_sources:
                    goal_blocker = active_goal.after
                if goal_blocker is None:
                    self.goal(active_goal)
                else:
                    self.record["goal"] = {
                        "plain": active_goal.plain,
                        "after": active_goal.after,
                        "passed": None,
                        "why": (
                            f"not checked because {failed_sources[goal_blocker]} {goal_blocker} did not "
                            "produce its credential"
                        ),
                    }
        for step in executed:
            if step.cleanup != "after_path" or self.stopped():
                continue
            record = next((r for r in self.record["steps"] if r["id"] == step.id), None)
            if (
                record
                and record.get("exit_code") is not None
                and record["happened"] not in (NOT_ATTEMPTED, BLOCKED)
                and not _unproved_response_prerequisite(step, record)
            ):
                self.undo(step, record)
        self.run.write()


NOTES = [
    "Each test has one docker exec launcher. A legacy step launches directly as the step's account; an "
    "opted-in step launches on its attacker source and runs the published command over its recorded SSH hop "
    "as the semantic step account.",
    "A step's start and end are the Docker daemon's times of its exec_start and exec_die events, when they are "
    "in order; otherwise the engine's, and the step's time_source says so.",
    "A step that follows a guessing step logs in once, with the pair that step found: the engine reads from "
    "the target's own log which entry of the list was accepted, and no step guesses again.",
    "A blocked step needs both an absent effect and fresh positive response evidence; a mode or exit code alone "
    "does not count. Its block names the guard (response) and the host that refused the connection or the "
    "request (at).",
    "An effect check that exits nonzero counts as no effect, also when it could not find the file it reads; "
    "only a check that could not be run at all makes a step inconclusive.",
]
# The seal's phases that must have passed before the first step starts.
BEFORE_PATH = ("static", "no way out", "segmentation")


def sealed(phases: list[dict]) -> bool:
    """True when each phase of the seal before the path was judged and passed, and none failed."""

    names = {phase["phase"] for phase in phases}
    return all(name in names for name in BEFORE_PATH) and all(phase["passed"] for phase in phases)
