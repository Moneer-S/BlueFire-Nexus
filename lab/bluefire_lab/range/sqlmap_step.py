"""A closed adapter for the published sqlmap step in range one.

The accepted tool and arguments describe only the planted shop search. The
published argv is fixed to Ubuntu's pinned sqlmap package with unattended,
offline-safe options. sqlmap prints dumped values to its console, so the
launch argv runs that exact command with its output discarded inside the
attacker. A fixed setup creates its private output folder first. A second
fixed argv reads sqlmap's real CSV there and writes only the selected password
to a mode-0600 file for the later SSH transport.

This module constructs and checks the step. Only a hosted sealed run can prove
that the published tool produced the expected CSV.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .spec import SpecError

TOOL = "sqlmap"
TARGET_URL = "http://web/search.php?q=Blue%20mug"
TABLE = "staff"
OUTPUT_DIR = "/run/bluefire/sqlmap"
# sqlmap 1.8.4 writes <output>/<host>/dump/<database>/<table>.csv.
DUMP_FILE = f"{OUTPUT_DIR}/web/dump/shop/staff.csv"
PASSWORD_FILE = "/run/bluefire/release-manager.password"
TARGET_ACCOUNT = "release-manager"
# The declared effect check proves that the extractor made a usable private
# credential without printing or otherwise copying its contents.
EFFECT_CHECK_RUN = (
    f'test -f {PASSWORD_FILE} && test -s {PASSWORD_FILE} && test "$(stat -c %a -- {PASSWORD_FILE})" = 600'
)

ARG_KEYS = frozenset({"url", "table"})
MAX_CSV_BYTES = 64 * 1024
MAX_ROWS = 32
MAX_FIELD_LENGTH = 256
MAX_PASSWORD_LENGTH = 128

_PUBLISHED_ARGV = (
    TOOL,
    "-u",
    TARGET_URL,
    "--batch",
    "--non-interactive",
    "--ignore-stdin",
    "--ignore-proxy",
    "--output-dir",
    OUTPUT_DIR,
    "--dump",
    "-T",
    TABLE,
)
_QUIET_RUNNER = 'exec "$@" >/dev/null 2>&1'
_SETUP_RUNNER = 'set -eu; rm -f -- "$1"; rm -rf -- "$2"; install -d -m 0700 -- "$2"'

_EXTRACTOR_TEMPLATE = """\
import csv
import io
import os
import re
import stat
import sys

MAX_BYTES = __MAX_BYTES__
MAX_ROWS = __MAX_ROWS__
MAX_FIELD = __MAX_FIELD__
MAX_PASSWORD = __MAX_PASSWORD__
FIELDS = {"username", "job_title", "password"}
TARGET = __TARGET__
USERNAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
JOB_TITLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}")
PASSWORD = re.compile(r"[A-Za-z0-9._-]{1," + str(MAX_PASSWORD) + r"}")


def reject():
    raise ValueError("invalid sqlmap staff dump")


input_fd = None
output_fd = None
created = False
try:
    if len(sys.argv) != 3:
        reject()
    source, destination = sys.argv[1:]

    input_fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    info = os.fstat(input_fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        reject()
    input_file = os.fdopen(input_fd, "rb")
    input_fd = None
    with input_file:
        content = input_file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        reject()

    text = content.decode("utf-8")
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    headers = reader.fieldnames
    if headers is None or len(headers) != len(FIELDS) or set(headers) != FIELDS:
        reject()

    matches = []
    for number, row in enumerate(reader, start=1):
        if number > MAX_ROWS or set(row) != FIELDS:
            reject()
        if any(not isinstance(row.get(name), str) for name in FIELDS):
            reject()
        username = row["username"]
        job_title = row["job_title"]
        password = row["password"]
        if max(len(username), len(job_title), len(password)) > MAX_FIELD:
            reject()
        if (
            USERNAME.fullmatch(username) is None
            or JOB_TITLE.fullmatch(job_title) is None
            or PASSWORD.fullmatch(password) is None
        ):
            reject()
        if username == TARGET:
            matches.append(password)

    if len(matches) != 1:
        reject()
    selected = matches[0].encode("ascii")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    output_fd = os.open(destination, flags, 0o600)
    created = True
    os.fchmod(output_fd, 0o600)
    output_file = os.fdopen(output_fd, "wb")
    output_fd = None
    with output_file:
        output_file.write(selected)
        output_file.flush()
        os.fsync(output_file.fileno())
except Exception:
    for descriptor in (input_fd, output_fd):
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
    if created:
        try:
            os.unlink(sys.argv[2])
        except OSError:
            pass
    print("sqlmap staff dump is missing or invalid", file=sys.stderr)
    raise SystemExit(1)
"""
_EXTRACTOR = (
    _EXTRACTOR_TEMPLATE.replace("__MAX_BYTES__", str(MAX_CSV_BYTES))
    .replace("__MAX_ROWS__", str(MAX_ROWS))
    .replace("__MAX_FIELD__", str(MAX_FIELD_LENGTH))
    .replace("__MAX_PASSWORD__", str(MAX_PASSWORD_LENGTH))
    .replace("__TARGET__", repr(TARGET_ACCOUNT))
)


class SqlmapStepError(SpecError):
    """A published-tool step differs from the one closed sqlmap contract."""


@dataclass(frozen=True)
class SqlmapInvocation:
    """The published command, its safe launch, and its bounded post-tool check."""

    setup_argv: tuple[str, ...]
    published_argv: tuple[str, ...]
    launch_argv: tuple[str, ...]
    post_argv: tuple[str, ...]
    output_dir: str
    dump_file: str
    password_file: str


def parse(tool: object, args: object) -> SqlmapInvocation:
    """Accept only range one's exact sqlmap target and table."""

    if not isinstance(tool, str) or tool != TOOL:
        raise SqlmapStepError("published tool step supports only sqlmap")
    if not isinstance(args, Mapping) or not all(isinstance(key, str) for key in args):
        raise SqlmapStepError("sqlmap args must map exactly url and table")
    if set(args) != ARG_KEYS:
        raise SqlmapStepError("sqlmap args must map exactly url and table")
    if not all(isinstance(args[key], str) for key in ARG_KEYS):
        raise SqlmapStepError("sqlmap args url and table must be strings")
    if args["url"] != TARGET_URL or args["table"] != TABLE:
        raise SqlmapStepError("sqlmap args must name the sealed shop search and staff table")

    # A path can run only once in a sealed container, but the fixed setup also
    # makes retries fail closed: no password or sqlmap dump from an earlier
    # attempt can authorize the later SSH steps.
    setup = ("sh", "-c", _SETUP_RUNNER, "bluefire-sqlmap-setup", PASSWORD_FILE, OUTPUT_DIR)
    published = _PUBLISHED_ARGV
    launch = ("sh", "-c", _QUIET_RUNNER, "bluefire-sqlmap", *published)
    post = ("python3", "-c", _EXTRACTOR, DUMP_FILE, PASSWORD_FILE)
    return SqlmapInvocation(setup, published, launch, post, OUTPUT_DIR, DUMP_FILE, PASSWORD_FILE)
