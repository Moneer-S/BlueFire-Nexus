"""The closed stock-sqlmap command and its attacker-side credential extractor."""

import csv
import json
import stat
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from bluefire_lab.range import sqlmap_step

ARGS = {"url": sqlmap_step.TARGET_URL, "table": sqlmap_step.TABLE}
VALUE = "selected-from-real-csv"


def invocation() -> sqlmap_step.SqlmapInvocation:
    return sqlmap_step.parse("sqlmap", ARGS)


def run_extractor(source: Path, destination: Path) -> subprocess.CompletedProcess:
    command = list(invocation().post_argv)
    command[0] = sys.executable
    command[-2:] = [str(source), str(destination)]
    return subprocess.run(command, capture_output=True, check=False)


def write_csv(path: Path, header: list[str], rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(header)
        writer.writerows(rows)


def assert_generic_failure(done: subprocess.CompletedProcess, destination: Path) -> None:
    assert done.returncode == 1
    assert done.stdout == b""
    assert done.stderr == b"sqlmap staff dump is missing or invalid\n"
    assert not destination.exists()
    retained = json.dumps({"argv": done.args, "stderr": done.stderr.decode()})
    assert VALUE not in retained


def test_exact_contract_builds_only_the_stock_unattended_command() -> None:
    found = invocation()

    assert found.setup_argv == (
        "sh",
        "-c",
        'set -eu; rm -f -- "$1"; rm -rf -- "$2"; install -d -m 0700 -- "$2"',
        "bluefire-sqlmap-setup",
        "/run/bluefire/release-manager.password",
        "/run/bluefire/sqlmap",
    )
    assert found.published_argv == (
        "sqlmap",
        "-u",
        "http://web/search.php?q=Blue%20mug",
        "--batch",
        "--non-interactive",
        "--ignore-stdin",
        "--ignore-proxy",
        "--output-dir",
        "/run/bluefire/sqlmap",
        "--dump",
        "-T",
        "staff",
    )
    assert found.output_dir == sqlmap_step.OUTPUT_DIR
    assert found.dump_file == "/run/bluefire/sqlmap/web/dump/shop/staff.csv"
    assert found.password_file == "/run/bluefire/release-manager.password"
    assert found.post_argv[-2:] == (found.dump_file, found.password_file)
    forbidden = {
        "--update",
        "--tamper",
        "--os-shell",
        "--os-cmd",
        "--file-read",
        "--file-write",
        "--sql-query",
        "--eval",
    }
    assert forbidden.isdisjoint(found.published_argv)


def test_fixed_setup_clears_stale_credential_and_dump_then_makes_a_private_directory(
    tmp_path: Path,
) -> None:
    output = tmp_path / "sqlmap"
    output.mkdir()
    (output / "stale.csv").write_text(VALUE, encoding="utf-8")
    password = tmp_path / "selected-password"
    password.write_text(VALUE, encoding="utf-8")
    command = list(invocation().setup_argv)
    command[-2:] = [str(password), str(output)]

    done = subprocess.run(command, capture_output=True, check=False)

    assert done.returncode == 0
    assert done.stdout == b"" and done.stderr == b""
    assert not password.exists()
    assert output.is_dir()
    assert list(output.iterdir()) == []
    assert stat.S_IMODE(output.stat().st_mode) == 0o700


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("other", ARGS),
        ("sqlmap", None),
        ("sqlmap", {}),
        ("sqlmap", {"url": sqlmap_step.TARGET_URL}),
        ("sqlmap", {**ARGS, "command": "id"}),
        ("sqlmap", {**ARGS, "payload": "custom"}),
        ("sqlmap", {**ARGS, "tamper": "space2comment"}),
        ("sqlmap", {**ARGS, "update": True}),
        ("sqlmap", {**ARGS, "url": "http://web/search.php?q=Fire%20poker"}),
        ("sqlmap", {**ARGS, "table": "users"}),
        ("sqlmap", {"url": 1, "table": sqlmap_step.TABLE}),
    ],
)
def test_every_tool_or_argument_contract_change_is_refused(tool: object, args: object) -> None:
    with pytest.raises(sqlmap_step.SqlmapStepError):
        sqlmap_step.parse(tool, args)


def test_launch_discards_the_dump_that_stock_sqlmap_writes_to_its_console() -> None:
    found = invocation()

    assert found.launch_argv[:4] == (
        "sh",
        "-c",
        'exec "$@" >/dev/null 2>&1',
        "bluefire-sqlmap",
    )
    assert found.launch_argv[4:] == found.published_argv

    probe = subprocess.run(
        [
            "sh",
            "-c",
            found.launch_argv[2],
            found.launch_argv[3],
            "sh",
            "-c",
            f"printf %s {VALUE}; printf %s {VALUE} >&2",
        ],
        capture_output=True,
        check=False,
    )

    assert probe.returncode == 0
    assert probe.stdout == b"" and probe.stderr == b""

    failed = subprocess.run(
        [
            "sh",
            "-c",
            found.launch_argv[2],
            found.launch_argv[3],
            "sh",
            "-c",
            f"printf %s {VALUE}; printf %s {VALUE} >&2; exit 23",
        ],
        capture_output=True,
        check=False,
    )
    assert failed.returncode == 23
    assert failed.stdout == b"" and failed.stderr == b""


def test_real_csv_quoting_and_header_order_write_one_raw_mode_0600_password(tmp_path: Path) -> None:
    source = tmp_path / "staff.csv"
    destination = tmp_path / "selected-password"
    write_csv(
        source,
        ["password", "username", "job_title"],
        [
            ["other-password", "support", "support analyst"],
            [VALUE, "release-manager", "release manager"],
        ],
    )
    with source.open("a", encoding="utf-8", newline="") as output:
        output.write("\r\n")

    done = run_extractor(source, destination)

    assert done.returncode == 0
    assert done.stdout == b"" and done.stderr == b""
    assert destination.read_bytes() == VALUE.encode()
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    retained = json.dumps(asdict(invocation()))
    assert VALUE not in retained


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"username,job_title,password\nother,support,other-password\n",
        (
            b"username,job_title,password\n"
            b"release-manager,release manager,selected-from-real-csv\n"
            b"release-manager,release manager,second-value\n"
        ),
        b"username,password\nrelease-manager,selected-from-real-csv\n",
        b"username,job_title,password\nrelease-manager,release manager,bad:value\n",
        b"username,job_title,password\nrelease-manager,release manager,selected-from-real-csv,extra\n",
        b'username,job_title,password\nrelease-manager,"unterminated,selected-from-real-csv\n',
        b"username,job_title,password\nrelease-manager,release manager,\xff\n",
    ],
)
def test_missing_ambiguous_or_invalid_csv_fails_without_a_credential(tmp_path: Path, content: bytes) -> None:
    source = tmp_path / "staff.csv"
    destination = tmp_path / "selected-password"
    source.write_bytes(content)

    assert_generic_failure(run_extractor(source, destination), destination)


def test_input_size_and_row_count_are_bounded(tmp_path: Path) -> None:
    destination = tmp_path / "selected-password"
    oversized = tmp_path / "oversized.csv"
    oversized.write_bytes(b"x" * (sqlmap_step.MAX_CSV_BYTES + 1))

    assert_generic_failure(run_extractor(oversized, destination), destination)

    too_many = tmp_path / "too-many.csv"
    write_csv(
        too_many,
        ["username", "job_title", "password"],
        [[f"staff-{number}", "support", "other-password"] for number in range(sqlmap_step.MAX_ROWS + 1)],
    )
    assert_generic_failure(run_extractor(too_many, destination), destination)


def test_missing_symlinked_or_non_regular_input_is_refused(tmp_path: Path) -> None:
    destination = tmp_path / "selected-password"
    missing = tmp_path / "missing.csv"
    assert_generic_failure(run_extractor(missing, destination), destination)

    real = tmp_path / "real.csv"
    write_csv(
        real,
        ["username", "job_title", "password"],
        [["release-manager", "release manager", VALUE]],
    )
    linked = tmp_path / "linked.csv"
    linked.symlink_to(real)
    assert_generic_failure(run_extractor(linked, destination), destination)

    folder = tmp_path / "folder.csv"
    folder.mkdir()
    assert_generic_failure(run_extractor(folder, destination), destination)


def test_an_existing_output_file_or_symlink_is_never_replaced(tmp_path: Path) -> None:
    source = tmp_path / "staff.csv"
    write_csv(
        source,
        ["username", "job_title", "password"],
        [["release-manager", "release manager", VALUE]],
    )
    existing = tmp_path / "selected-password"
    existing.write_bytes(b"keep-this")

    file_result = run_extractor(source, existing)

    assert file_result.returncode == 1
    assert file_result.stdout == b""
    assert file_result.stderr == b"sqlmap staff dump is missing or invalid\n"
    assert existing.read_bytes() == b"keep-this"

    target = tmp_path / "target"
    target.write_bytes(b"keep-target")
    linked = tmp_path / "linked-password"
    linked.symlink_to(target)

    link_result = run_extractor(source, linked)

    assert link_result.returncode == 1
    assert link_result.stdout == b""
    assert link_result.stderr == b"sqlmap staff dump is missing or invalid\n"
    assert linked.is_symlink()
    assert target.read_bytes() == b"keep-target"
