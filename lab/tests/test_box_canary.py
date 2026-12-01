from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path

import pytest

from bluefire_lab.box import canary


def stat_mode(path: Path) -> int:
    return os.stat(path, follow_symlinks=False).st_mode & 0o777


def test_recorder_retains_only_bounded_connection_metadata(tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    with canary.CanaryRecorder(record, clock_ns=lambda: 123456789) as recorder:
        recorder.append(("127.0.0.2", 32100), ("127.0.0.1", 8080))

    rows = canary.validate_records(
        record,
        minimum_hits=1,
        maximum_hits=1,
        local_port=8080,
        local_addresses=("127.0.0.1",),
        peer_addresses=("127.0.0.2",),
    )
    assert rows == (
        canary.CanaryHit(
            accepted_unix_ns=123456789,
            peer_address="127.0.0.2",
            peer_port=32100,
            local_address="127.0.0.1",
            local_port=8080,
        ),
    )
    event = json.loads(record.read_text(encoding="utf-8"))
    assert set(event) == {"accepted_unix_ns", "event", "local", "peer", "protocol", "version"}
    assert "request" not in event
    assert stat_mode(record) == 0o600


def test_loopback_accept_records_metadata_but_not_client_bytes(tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    errors: list[BaseException] = []
    server = socket.create_server(("127.0.0.1", 0), family=socket.AF_INET, reuse_port=False)
    server.settimeout(1.0)
    port = server.getsockname()[1]
    recorder = canary.CanaryRecorder(record)

    def accept_one() -> None:
        try:
            canary._serve_connections(server, recorder, maximum_connections=1)
        except BaseException as error:  # pragma: no cover - asserted below
            errors.append(error)

    thread = threading.Thread(target=accept_one)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as client:
            client.sendall(b"secret-client-bytes-must-not-be-recorded")
            assert client.recv(64).startswith(canary.WIRE_MARKER)
    finally:
        thread.join(timeout=3)
        server.close()
        recorder.close()
    assert not thread.is_alive()
    assert errors == []
    assert b"secret-client-bytes" not in record.read_bytes()
    rows = canary.validate_records(
        record,
        minimum_hits=1,
        maximum_hits=1,
        local_port=port,
        local_addresses=("127.0.0.1",),
        peer_addresses=("127.0.0.1",),
    )
    assert len(rows) == 1


def test_empty_existing_ledger_proves_no_hits(tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    with canary.CanaryRecorder(record):
        pass

    assert canary.require_no_hits(record) == ()


def test_existing_valid_ledger_is_appended_without_overwrite(tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    with canary.CanaryRecorder(record, clock_ns=lambda: 1) as recorder:
        recorder.append(("127.0.0.2", 32001), ("127.0.0.1", 8080))
    first = record.read_bytes()
    with canary.CanaryRecorder(record, clock_ns=lambda: 2) as recorder:
        recorder.append(("127.0.0.3", 32002), ("127.0.0.1", 8080))

    assert record.read_bytes().startswith(first)
    assert [hit.accepted_unix_ns for hit in canary.read_records(record)] == [1, 2]


@pytest.mark.parametrize(
    "line",
    [
        b'{"event":"canary.accept","event":"canary.accept"}\n',
        b'{"accepted_unix_ns":NaN}\n',
        b'{"unexpected":true}\n',
        b'\xef\xbb\xbf{"unexpected":true}\n',
        b'{"unexpected":"\xff"}\n',
        b"{}",
        b"\n",
    ],
)
def test_strict_reader_rejects_malformed_or_incomplete_ndjson(tmp_path: Path, line: bytes) -> None:
    record = tmp_path / "canary.ndjson"
    record.write_bytes(line)
    record.chmod(0o600)

    with pytest.raises(canary.CanaryRecordError):
        canary.read_records(record)


def test_recorder_rejects_symlink_nonregular_hardlink_and_unsafe_existing(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target.ndjson"
    target.write_text("", encoding="utf-8")
    target.chmod(0o600)
    link = tmp_path / "link.ndjson"
    link.symlink_to(target)
    with pytest.raises(canary.CanaryRecordError):
        canary.CanaryRecorder(link)

    folder = tmp_path / "folder"
    folder.mkdir()
    with pytest.raises(canary.CanaryRecordError):
        canary.CanaryRecorder(folder)

    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(canary.CanaryRecordError):
        canary.CanaryRecorder(fifo)

    hardlink = tmp_path / "hardlink.ndjson"
    os.link(target, hardlink)
    with pytest.raises(canary.CanaryRecordError, match="one link"):
        canary.CanaryRecorder(target)
    hardlink.unlink()

    target.chmod(0o622)
    with pytest.raises(canary.CanaryRecordError):
        canary.CanaryRecorder(target)


def test_recorder_rejects_relative_writable_parent_malformed_and_oversized(
    tmp_path: Path,
) -> None:
    with pytest.raises(canary.CanaryRecordError, match="absolute"):
        canary.CanaryRecorder(Path("relative.ndjson"))

    tmp_path.chmod(0o777)
    try:
        with pytest.raises(canary.CanaryRecordError, match="parent"):
            canary.CanaryRecorder(tmp_path / "unsafe.ndjson")
    finally:
        tmp_path.chmod(0o700)

    malformed = tmp_path / "malformed.ndjson"
    malformed.write_text("{}\n", encoding="utf-8")
    malformed.chmod(0o600)
    with pytest.raises(canary.CanaryRecordError):
        canary.CanaryRecorder(malformed)

    oversized = tmp_path / "oversized.ndjson"
    oversized.write_bytes(b"x" * (canary.MAX_RECORD_BYTES + 1))
    oversized.chmod(0o600)
    with pytest.raises(canary.CanaryRecordError, match="byte limit"):
        canary.CanaryRecorder(oversized)


def test_validator_rejects_wrong_count_or_endpoint(tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    with canary.CanaryRecorder(record, clock_ns=lambda: 10) as recorder:
        recorder.append(("127.0.0.2", 32100), ("127.0.0.1", 8080))

    with pytest.raises(canary.CanaryRecordError, match="count"):
        canary.require_no_hits(record)
    with pytest.raises(canary.CanaryRecordError, match="local port"):
        canary.validate_records(record, minimum_hits=1, maximum_hits=1, local_port=8081)
    with pytest.raises(canary.CanaryRecordError, match="peer address"):
        canary.validate_records(
            record,
            minimum_hits=1,
            maximum_hits=1,
            peer_addresses=("127.0.0.3",),
        )


def test_cli_passes_optional_record_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    record = tmp_path / "canary.ndjson"
    called: list[tuple[str, int, Path | None]] = []

    def serve(host: str, port: int, record_path: Path | None = None) -> None:
        called.append((host, port, record_path))

    monkeypatch.setattr(canary, "serve", serve)
    assert (
        canary.main(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8080",
                "--record",
                str(record),
            ]
        )
        == 0
    )
    assert called == [("127.0.0.1", 8080, record)]
