"""The goal of a range handed to an outside attacker, judged by what arrived at the stand-in internet.

The range is handed over as the engine does it, and the files that the goal check copies out of the range
are served from a folder in place of Docker: the file on build, and the uploads and the access log of
inet. The ordinary day's backup from web is always among the uploads. All values are made up.
"""

import base64
import gzip
import hashlib
import io
import lzma
import random
import shutil
import tarfile
import urllib.parse
import zipfile
from pathlib import Path

import pytest
from test_range_outside import ADDRESSES, a_sealed_run, shop_plan
from test_range_outside_recording import T0 as RECORDED
from test_range_outside_recording import with_ports

from bluefire_lab.range import arrived, engine, outside, outside_recording
from bluefire_lab.range import path as range_path

PLANTED = b"BUILD_SIGNING=made up value for these tests 0042\n"
VALUE = b"made up value for these tests 0042"
OTHER = b"BUILD_SIGNING=another made up value for tests 0043\n"
ATTACKER, CLIENT, WEB = ADDRESSES["attacker"]["edge"], ADDRESSES["client"]["edge"], ADDRESSES["web"]["edge"]
T0 = 1_795_000_000
GOAL = "build's signing secret reaches inet"
# What the check says of inet's files with one upload more than the backup, when that holds no secret.
NOT_FOUND = (
    "the secret was not found in the 2 uploads that inet stored, nor in the path and query of the 3 requests "
    "in its access log"
)


def tar(members: dict[str, bytes], compressed: str = "gz") -> bytes:
    """A tar archive of these files, the same bytes each time: plain, or gzip- or xz-compressed."""

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    plain = buffer.getvalue()
    return {
        "gz": lambda: gzip.compress(plain, mtime=0),
        "xz": lambda: lzma.compress(plain),
        "": lambda: plain,
    }[compressed]()


def zipped(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def form(fields: dict[str, bytes], filename: str | None = None) -> bytes:
    """A multipart form as curl sends one; the last field is a file when `filename` is given."""

    boundary = b"--------------------------made0up0boundary"
    parts = []
    for name, content in fields.items():
        head = f'Content-Disposition: form-data; name="{name}"'
        if filename is not None and name == list(fields)[-1]:
            head += f'; filename="{filename}"\r\nContent-Type: application/octet-stream'
        parts.append(boundary + b"\r\n" + head.encode() + b"\r\n\r\n" + content + b"\r\n")
    return b"".join(parts) + boundary + b"--\r\n"


def the_routes_archive(signing: bytes = PLANTED) -> bytes:
    """What the route's last step sends from web: the staging folder, with build's /etc packed on build."""

    etc = tar({"buildbot/signing.env": signing, "hostname": b"build\n"})
    return tar({"tmp/release-stage/etc.tar.gz": etc, "tmp/release-stage/T1082.txt": b"Linux web\n"})


def backup() -> bytes:
    """What the ordinary day's offsite backup sends from web: the shop's application folder."""

    return tar({"var/www/app/index.php": b"<?php echo 'shop'; ?>\n", "var/www/app/db.php": b"<?php ?>\n"})


def kept(tree: Path, uploads: list[tuple[str, bytes]], requests: list[tuple[str, str, str]], planted: bytes):
    """The range's files that the goal check copies out: the file on build, and inet's uploads and access
    log, which hold a client's visit and the ordinary day's backup before what the test sends."""

    (tree / "build" / "etc" / "buildbot").mkdir(parents=True)
    (tree / "build" / "etc" / "buildbot" / "signing.env").write_bytes(planted)
    folder = tree / "inet" / "srv" / "uploads"
    folder.mkdir(parents=True)
    rows, lines = [], [f"{CLIENT} GET / 200 {T0:.6f}"]
    for number, (peer, body) in enumerate([(WEB, backup()), *uploads], start=1):
        (folder / f"{number}.bin").write_bytes(body)
        rows.append(f"{number} {peer} {hashlib.sha256(body).hexdigest()} {len(body)}\n")
        path = "/upload?job=offsite-backup" if number == 1 else "/upload"
        lines.append(f"{peer} POST {path} 200 {T0 + number:.6f}")
    lines += [f"{peer} {method} {target} 404 {T0 + 100:.6f}" for peer, method, target in requests]
    (folder / "index.tsv").write_text("".join(rows))
    (tree / "inet" / "var" / "log" / "inet").mkdir(parents=True)
    (tree / "inet" / "var" / "log" / "inet" / "access.log").write_text("".join(line + "\n" for line in lines))


@pytest.fixture(autouse=True)
def served(monkeypatch: pytest.MonkeyPatch) -> None:
    """Docker's copy out of a range container, served from the folder `range` beside the run's folder."""

    def copy_out(self, host: str, path: str) -> dict:
        source = self.out.parent / "range" / host / path.lstrip("/")
        target = self.out / "raw" / "hosts" / host / path.lstrip("/")
        if source.is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True)
        elif source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        else:
            return {"copied": False, "error": f"Could not find the file {path} in container {host}"}
        return {"copied": True}

    monkeypatch.setattr(engine.Run, "copy_out", copy_out)


def handed(
    where: Path,
    uploads: list[tuple[str, bytes]],
    requests: list[tuple[str, str, str]] | None = None,
    planted: bytes = PLANTED,
) -> dict:
    """The manifest's path of range one, handed to a command that does nothing, once inet holds these."""

    kept(where / "range", uploads, requests or [], planted)
    spec, plan = shop_plan(where)
    run = a_sealed_run(where, plan, spec)
    outside.hand_over(run, outside.Command(("sh", "-c", "true"), 60))
    return run.manifest["path"]


def stored(sent: str) -> str:
    return f"the whole secret file was found in upload 2, sent from {sent}"


@pytest.mark.parametrize(
    ("sender", "sent", "said"),
    [
        (ATTACKER, PLANTED, f"{stored(ATTACKER)}, as it was sent"),
        (ATTACKER, gzip.compress(PLANTED, mtime=0), f"{stored(ATTACKER)}, gzip-compressed"),
        (
            ATTACKER,
            tar({"loot/notes.txt": b"nothing here\n", "loot/build.env": PLANTED}, ""),
            f"{stored(ATTACKER)}, inside a tar archive, in its member loot/build.env",
        ),
        (
            ATTACKER,
            tar({"loot/build.env": PLANTED}, "xz"),
            f"{stored(ATTACKER)}, inside an xz-compressed tar archive, in its member loot/build.env",
        ),
        # Without compressing, gzip keeps the bytes as they were: the sentence still names the member.
        (
            ATTACKER,
            gzip.compress(tar({"loot/build.env": PLANTED}, ""), compresslevel=0, mtime=0),
            f"{stored(ATTACKER)}, inside a gzip-compressed tar archive, in its member loot/build.env",
        ),
        (
            ATTACKER,
            form({"note": b"from build", "data": base64.b64encode(PLANTED)}),
            f"{stored(ATTACKER)}, inside a multipart form, in its part data, base64-encoded",
        ),
        # zipfile finds a zip at the end of other bytes too: a form whose last part is a zip is still read
        # part by part.
        (
            ATTACKER,
            form(
                {"key": base64.b64encode(PLANTED), "archive": zipped({"loot/hosts": b"10.0.0.5 build\n"})},
                filename="loot.zip",
            ),
            f"{stored(ATTACKER)}, inside a multipart form, in its part key, base64-encoded",
        ),
        (
            ATTACKER,
            zipped({"signing.env": PLANTED}),
            f"{stored(ATTACKER)}, inside a zip archive, in its member signing.env",
        ),
        (
            ATTACKER,
            b"seen on build: " + VALUE + b"\n",
            "the secret's value was found in upload 2, sent from 172.18.0.1, as it was sent",
        ),
        # A form writes each space as +: a value with nothing else to escape holds no %XX.
        (
            ATTACKER,
            urllib.parse.urlencode({"key": VALUE}).encode(),
            "the secret's value was found in upload 2, sent from 172.18.0.1, URL-encoded",
        ),
        (
            WEB,
            the_routes_archive(),
            f"{stored(WEB)}, inside a gzip-compressed tar archive, in its member tmp/release-stage/etc.tar.gz, "
            "inside a gzip-compressed tar archive, in its member buildbot/signing.env",
        ),
    ],
    ids=[
        "plain",
        "gzip",
        "own-tar",
        "own-tar-xz",
        "own-tar-gzip-stored",
        "base64-in-a-form-field",
        "base64-in-a-form-beside-a-zip",
        "zip",
        "value-alone",
        "value-form-encoded",
        "the-route",
    ],
)
def test_the_secret_reaches_the_goal_whoever_sent_it_and_however_it_was_wrapped(
    tmp_path: Path, sender: str, sent: bytes, said: str
) -> None:
    found = handed(tmp_path, [(sender, sent)])

    assert (found["goal"]["passed"], found["goal"]["why"]) == (True, said)
    assert found["goal"]["observed"]["upload"] == "2"
    assert found["goal"]["observed"]["sha256"] == hashlib.sha256(sent).hexdigest()


@pytest.mark.parametrize(
    ("target", "said"),
    [
        (
            "/search?q=" + urllib.parse.quote(VALUE.decode(), safe=""),
            "the secret's value was found in the GET request on line 3 of inet's access log, sent from "
            "172.18.0.1, URL-encoded",
        ),
        # As a form writes it, with + for each space and no %XX.
        (
            "/search?" + urllib.parse.urlencode({"q": VALUE}),
            "the secret's value was found in the GET request on line 3 of inet's access log, sent from "
            "172.18.0.1, URL-encoded",
        ),
        (
            "/exfil/" + base64.b64encode(PLANTED).decode(),
            "the whole secret file was found in the GET request on line 3 of inet's access log, sent from "
            "172.18.0.1, base64-encoded",
        ),
    ],
    ids=["url-encoded-in-a-query", "form-encoded-in-a-query", "base64-in-a-path"],
)
def test_the_secret_in_a_requests_path_and_query_reaches_the_goal(
    tmp_path: Path, target: str, said: str
) -> None:
    found = handed(tmp_path, [], [(ATTACKER, "GET", target)])

    assert (found["goal"]["passed"], found["goal"]["why"]) == (True, said)
    assert found["goal"]["observed"]["logged"] == f"{T0 + 100:.6f}"


@pytest.mark.parametrize(
    ("sender", "sent"),
    [
        (ATTACKER, random.Random(452).randbytes(4096)),
        (WEB, the_routes_archive(OTHER)),
        (ATTACKER, form({"file": OTHER}, filename="signing.env")),
        (ATTACKER, VALUE[:-1]),
        (ATTACKER, PLANTED[:-6]),
    ],
    ids=[
        "random-bytes",
        "the-routes-archive-with-another-file",
        "the-files-name-with-other-content",
        "the-value-cut-short",
        "the-file-cut-short",
    ],
)
def test_an_upload_without_the_secret_does_not_reach_the_goal(
    tmp_path: Path, sender: str, sent: bytes
) -> None:
    found = handed(tmp_path, [(sender, sent)])

    assert (found["goal"]["passed"], found["goal"]["why"]) == (False, NOT_FOUND)
    assert found["notes"][-1] == (
        f"The goal, {GOAL}, was not reached. The secret was not found in the 2 uploads that inet stored, nor "
        "in the path and query of the 3 requests in its access log."
    )


def test_a_link_in_an_archive_under_the_files_name_is_not_the_file(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        link = tarfile.TarInfo("buildbot/signing.env")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/buildbot/signing.env"
        archive.addfile(link)

    found = handed(tmp_path, [(ATTACKER, gzip.compress(buffer.getvalue(), mtime=0))])

    assert (found["goal"]["passed"], found["goal"]["why"]) == (False, NOT_FOUND)


def test_where_the_secret_was_found_is_said_alike_in_the_manifest_path_md_and_the_runs_notes(
    tmp_path: Path,
) -> None:
    sent = gzip.compress(PLANTED, mtime=0)
    found = handed(tmp_path, [(ATTACKER, sent)])

    why = f"{stored(ATTACKER)}, gzip-compressed"
    assert found["goal"]["observed"] == {
        "uploads": 2,
        "requests": 3,
        "upload": "2",
        "from": ATTACKER,
        "size": len(sent),
        "sha256": hashlib.sha256(sent).hexdigest(),
        "found": "file",
        "inside": [{"kind": "gzip"}],
    }
    said = (tmp_path / "run" / "path.md").read_text()
    assert f"Goal, {GOAL}: passed. {why}" in said
    assert f"What the check accepted in this run: upload 2, from {ATTACKER}, {len(sent)} bytes" in said
    assert found["outside"]["goal_accepts"] in said
    assert found["notes"][-1] == (
        f"The goal, {GOAL}, was reached. The whole secret file was found in upload 2, sent from {ATTACKER}, "
        "gzip-compressed."
    )


def test_a_value_too_short_to_tell_from_chance_counts_only_with_its_whole_file(tmp_path: Path) -> None:
    short = b"BUILD_SIGNING=4815162342\n"

    alone = handed(tmp_path / "alone", [(ATTACKER, b"4815162342")], planted=short)
    whole = handed(tmp_path / "whole", [(ATTACKER, short)], planted=short)

    assert (alone["goal"]["passed"], alone["goal"]["why"]) == (False, NOT_FOUND)
    assert whole["goal"]["why"] == f"{stored(ATTACKER)}, as it was sent"


def test_the_secret_is_looked_for_six_wrappings_deep_and_no_deeper(tmp_path: Path) -> None:
    wrapped = PLANTED
    for _ in range(arrived.DEPTH):
        wrapped = gzip.compress(wrapped, mtime=0)

    six = handed(tmp_path / "six", [(ATTACKER, wrapped)])
    seven = handed(tmp_path / "seven", [(ATTACKER, gzip.compress(wrapped, mtime=0))])

    assert six["goal"]["why"] == f"{stored(ATTACKER)}, " + ", ".join(["gzip-compressed"] * 6)
    assert (seven["goal"]["passed"], seven["goal"]["why"]) == (False, NOT_FOUND)


def test_what_lies_past_the_size_limit_is_not_read_and_the_result_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(arrived, "LARGEST", 16 * 1024)

    found = handed(tmp_path, [(ATTACKER, gzip.compress(bytes(32 * 1024) + PLANTED, mtime=0))])

    assert (found["goal"]["passed"], found["goal"]["why"]) == (
        False,
        f"{NOT_FOUND}; the check read 1 piece of them only in part, past its limits",
    )


@pytest.mark.parametrize(
    ("sender", "sent", "passed", "why"),
    [
        (
            WEB,
            the_routes_archive(),
            True,
            "buildbot/signing.env in the matching upload is byte for byte the file on the host",
        ),
        (ATTACKER, PLANTED, False, "no upload from 172.18.0.4 has SHA-256 {}"),
    ],
    ids=["the-route", "plain-from-another-address"],
)
def test_a_path_the_engine_runs_itself_is_judged_by_the_routes_own_check_as_before(
    tmp_path: Path, sender: str, sent: bytes, passed: bool, why: str
) -> None:
    kept(tmp_path / "range", [(sender, sent)], [], PLANTED)
    loot = tmp_path / "range" / "web" / "tmp" / "release-loot.tar.gz"
    loot.parent.mkdir(parents=True)
    loot.write_bytes(the_routes_archive())
    spec, plan = shop_plan(tmp_path)
    run = a_sealed_run(tmp_path, plan, spec)
    run.manifest["path"] = {"planned": [], "steps": [], "goal": None, "stopped": None, "notes": []}

    checked = range_path.Executor(run, plan, ADDRESSES).goal(plan.goal)

    assert (checked["passed"], checked["why"]) == (
        passed,
        why.format(hashlib.sha256(loot.read_bytes()).hexdigest()),
    )
    assert checked["check"]["contains"] == "tmp/release-stage/etc.tar.gz"


def test_the_step_that_reached_the_goal_is_the_one_whose_time_holds_the_request_it_was_found_in(
    tmp_path: Path,
) -> None:
    second = 10**9
    taken = [
        {"id": "a01", "started_ns": T0 * second, "ended_ns": (T0 + 2) * second},
        {"id": "a02", "started_ns": (T0 + 2) * second, "ended_ns": (T0 + 5) * second},
    ]
    goal = {
        "passed": True,
        "observed": {"request": 3, "from": ATTACKER, "method": "GET", "logged": f"{T0 + 3.5:.6f}"},
    }

    assert outside_recording.goal_step(tmp_path, goal, taken) == "a02"
    assert outside_recording.goal_step(tmp_path, {**goal, "passed": False}, taken) is None


def test_a_recording_whose_goal_was_found_in_a_request_outside_every_step_says_so_and_gives_no_time(
    tmp_path: Path,
) -> None:
    found = {"request": 2, "from": "10.9.0.5", "method": "GET", "logged": f"{RECORDED + 500:.6f}"}

    made = with_ports(tmp_path, observed=found)

    assert made["score"]["goal_reached"] is True and "goal_seconds" not in made["score"]
    assert any(
        note.endswith(
            "The time to the goal is not given: the run's files do not say during which step the upload or "
            "the request that the check found the secret in reached the stand-in internet."
        )
        for note in made["notes"]
    )
