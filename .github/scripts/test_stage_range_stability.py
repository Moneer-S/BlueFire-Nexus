import hashlib
import importlib.util
import json
import stat
import sys
import warnings
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("stage_range_stability.py")
SPEC = importlib.util.spec_from_file_location("stage_range_stability", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
stager = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = stager
SPEC.loader.exec_module(stager)

CASE = "ssh-open"
RUN_ID = 101
ARTIFACT_ID = 202
ARTIFACT_NAME = f"range-one-{CASE}-run"
MANIFEST = b'{"result":"sealed"}\n'
RECORDING = b'{"schema":"bluefire.recording/1"}\n'


def write_zip(path: Path, entries: list[tuple[str | zipfile.ZipInfo, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for name, body in entries:
                archive.writestr(name, body)
    return path


def metadata(path: Path) -> tuple[str, int]:
    body = path.read_bytes()
    return f"sha256:{hashlib.sha256(body).hexdigest()}", len(body)


def forge_last_central_compressed_size(path: Path, size: int) -> None:
    body = bytearray(path.read_bytes())
    central = body.rfind(b"PK\x01\x02")
    assert central >= 0
    body[central + 20 : central + 24] = size.to_bytes(4, "little")
    path.write_bytes(body)


def stage_one(
    archive: Path,
    destination: Path,
    *,
    allow_partial: bool = False,
    api_digest: str | None = None,
    api_size: int | None = None,
) -> dict[str, object]:
    digest, size = metadata(archive)
    destination.mkdir(parents=True, exist_ok=True)
    return stager.stage(
        archive,
        api_digest=digest if api_digest is None else api_digest,
        api_size=size if api_size is None else api_size,
        run_id=RUN_ID,
        artifact_id=ARTIFACT_ID,
        artifact_name=ARTIFACT_NAME,
        case=CASE,
        destination=destination,
        allow_partial=allow_partial,
    )


def valid_entries() -> list[tuple[str | zipfile.ZipInfo, bytes]]:
    return [
        ("run/manifest.json", MANIFEST),
        ("run/recording.json", RECORDING),
    ]


def test_only_selected_json_members_are_opened_and_receipt_is_canonical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = write_zip(
        tmp_path / "artifact.zip",
        valid_entries()
        + [
            ("run/ordinary-http.json", b'{"200":3}\n'),
            ("run/ssh-response-cost.json", b'{"actions":1}\n'),
            ("run/raw/sentinel.pcap", b"not a packet capture"),
            ("run/raw/page.html", b"<script>sentinel</script>"),
            ("run/raw/events.ndjson", b"not selected"),
        ],
    )
    opened: list[str] = []
    original_open = stager.zipfile.ZipFile.open

    def watched_open(
        owner: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        mode: str = "r",
        pwd: bytes | None = None,
        *,
        force_zip64: bool = False,
    ) -> object:
        filename = name.filename if isinstance(name, zipfile.ZipInfo) else name
        assert not filename.endswith((".pcap", ".html", ".ndjson"))
        opened.append(filename)
        return original_open(owner, name, mode, pwd, force_zip64=force_zip64)

    monkeypatch.setattr(stager.zipfile.ZipFile, "open", watched_open)
    destination = tmp_path / "staged"
    receipt = stage_one(archive, destination)

    assert opened == [
        "run/manifest.json",
        "run/ordinary-http.json",
        "run/recording.json",
        "run/ssh-response-cost.json",
    ]
    case_files = sorted(path.name for path in (destination / "cases" / CASE).iterdir())
    assert case_files == [
        "manifest.json",
        "ordinary-http.json",
        "recording.json",
        "ssh-response-cost.json",
    ]
    assert receipt["staging_error"] is None
    receipt_path = destination / "staging" / f"{ARTIFACT_ID}.json"
    assert (
        receipt_path.read_bytes()
        == (
            json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode()
    )


def test_api_size_and_digest_are_required_before_zip_is_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    digest, size = metadata(archive)

    def forbidden_zip(*args: object, **kwargs: object) -> object:
        raise AssertionError("ZipFile was constructed before authentication")

    monkeypatch.setattr(stager.zipfile, "ZipFile", forbidden_zip)
    with pytest.raises(stager.AuthenticationError, match="archive_size_mismatch"):
        stage_one(archive, tmp_path / "size", api_size=size + 1)
    with pytest.raises(stager.AuthenticationError, match="archive_digest_mismatch"):
        stage_one(archive, tmp_path / "digest", api_digest="sha256:" + "0" * 64)
    assert digest != "sha256:" + "0" * 64
    assert list((tmp_path / "size").iterdir()) == []
    assert list((tmp_path / "digest").iterdir()) == []


def test_malformed_failed_artifact_is_preserved_as_empty_partial_case(tmp_path: Path) -> None:
    archive = tmp_path / "broken.zip"
    archive.write_bytes(b"authenticated, but not a ZIP")

    destination = tmp_path / "partial"
    receipt = stage_one(archive, destination, allow_partial=True)
    assert receipt["staging_error"] == "zip_invalid"
    assert receipt["selected"] == []
    assert sorted(receipt["missing"]) == [
        "manifest.json",
        "ordinary-http.json",
        "recording.json",
    ]
    assert list((destination / "cases" / CASE).iterdir()) == []
    assert (destination / "staging" / f"{ARTIFACT_ID}.json").is_file()

    with pytest.raises(stager.ArchiveContentError, match="zip_invalid"):
        stage_one(archive, tmp_path / "strict")
    assert list((tmp_path / "strict").iterdir()) == []


def test_partial_artifact_stages_safe_present_json_and_records_missing_files(
    tmp_path: Path,
) -> None:
    archive = write_zip(
        tmp_path / "partial.zip",
        [
            ("run/manifest.json", b'{"result":"failed"}\n'),
            ("run/web-firewall-cost.json", b'{"mode":"unknown"}\n'),
            ("run/raw/sentinel.pcap", b"must remain unopened"),
        ],
    )
    destination = tmp_path / "partial"
    receipt = stage_one(archive, destination, allow_partial=True)

    assert receipt["staging_error"] is None
    assert receipt["missing"] == ["recording.json", "ordinary-http.json"]
    assert sorted(path.name for path in (destination / "cases" / CASE).iterdir()) == [
        "manifest.json",
        "web-firewall-cost.json",
    ]
    with pytest.raises(stager.ArchiveContentError, match="required_member_missing"):
        stage_one(archive, tmp_path / "strict")


@pytest.mark.parametrize(
    "bad_name",
    [
        "/absolute.json",
        "C:/absolute.json",
        "run\\backslash.json",
        "run/../escape.json",
        "run//empty.json",
        "run/./dot.json",
    ],
)
def test_unsafe_member_paths_fail_before_any_member_is_opened(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_name: str,
) -> None:
    archive = write_zip(tmp_path / "unsafe.zip", valid_entries() + [(bad_name, b"{}")])
    opened: list[object] = []
    original_open = stager.zipfile.ZipFile.open

    def watched_open(
        owner: zipfile.ZipFile, name: object, *args: object, **kwargs: object
    ) -> object:
        opened.append(name)
        return original_open(owner, name, *args, **kwargs)

    monkeypatch.setattr(stager.zipfile.ZipFile, "open", watched_open)
    with pytest.raises(stager.ArchiveContentError, match="member_path_unsafe"):
        stage_one(archive, tmp_path / "out")
    assert opened == []


@pytest.mark.parametrize("second_name", ["run/manifest.json", "RUN/MANIFEST.JSON"])
def test_duplicate_and_case_colliding_members_are_rejected(
    tmp_path: Path, second_name: str
) -> None:
    archive = write_zip(
        tmp_path / "collision.zip",
        valid_entries() + [(second_name, b"{}")],
    )
    with pytest.raises(stager.ArchiveContentError, match="member_name_collision"):
        stage_one(archive, tmp_path / "out")


def test_symlink_member_is_rejected(tmp_path: Path) -> None:
    member = zipfile.ZipInfo("run/raw/link")
    member.create_system = 3
    member.external_attr = (stat.S_IFLNK | 0o777) << 16
    archive = write_zip(tmp_path / "symlink.zip", valid_entries() + [(member, b"target")])
    with pytest.raises(stager.ArchiveContentError, match="member_type_unsafe"):
        stage_one(archive, tmp_path / "out")


def test_valid_explicit_directory_entry_is_validated_but_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = zipfile.ZipInfo("run/raw/")
    directory.create_system = 3
    directory.external_attr = (stat.S_IFDIR | 0o755) << 16
    archive = write_zip(tmp_path / "directory.zip", valid_entries() + [(directory, b"")])
    opened: list[str] = []
    original_open = stager.zipfile.ZipFile.open

    def watched_open(owner: zipfile.ZipFile, member: zipfile.ZipInfo, *args: object) -> object:
        opened.append(member.filename)
        return original_open(owner, member, *args)

    monkeypatch.setattr(stager.zipfile.ZipFile, "open", watched_open)
    stage_one(archive, tmp_path / "out")
    assert opened == ["run/manifest.json", "run/recording.json"]


def test_directory_entry_requires_canonical_empty_metadata(tmp_path: Path) -> None:
    directory = zipfile.ZipInfo("run/raw/")
    directory.create_system = 3
    directory.external_attr = (stat.S_IFDIR | 0o755) << 16
    archive = write_zip(tmp_path / "directory-size.zip", valid_entries() + [(directory, b"")])
    forge_last_central_compressed_size(archive, 1)
    with pytest.raises(stager.ArchiveContentError, match="member_type_unsafe"):
        stage_one(archive, tmp_path / "out")


def test_unselected_member_compressed_size_must_fit_its_local_span(tmp_path: Path) -> None:
    archive = write_zip(
        tmp_path / "forged-size.zip",
        valid_entries() + [("run/raw/padding.bin", b"x")],
    )
    forge_last_central_compressed_size(archive, 1_000_000)
    with pytest.raises(stager.ArchiveContentError, match="member_span_invalid"):
        stage_one(archive, tmp_path / "out")


@pytest.mark.parametrize(
    "document",
    [
        b'{"same":1,"same":2}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b'{"value":1e999}',
        b'"\xff"',
        b"[" * 65 + b"0" + b"]" * 65,
    ],
)
def test_invalid_selected_json_makes_failed_artifact_explicitly_incomplete(
    tmp_path: Path, document: bytes
) -> None:
    archive = write_zip(
        tmp_path / "bad-json.zip",
        [("run/manifest.json", document), ("run/recording.json", RECORDING)],
    )
    destination = tmp_path / "out"
    receipt = stage_one(archive, destination, allow_partial=True)
    assert receipt["staging_error"] == "selected_json_invalid"
    assert receipt["selected"] == []
    assert list((destination / "cases" / CASE).iterdir()) == []


@pytest.mark.parametrize(
    ("limit", "value", "error"),
    [
        ("MAX_MEMBERS", 1, "member_count_exceeded"),
        ("MAX_TOTAL_UNCOMPRESSED_BYTES", 1, "aggregate_size_exceeded"),
        ("MAX_COMPRESSION_RATIO", 0, "aggregate_ratio_exceeded"),
        ("MAX_SELECTED_BYTES", 1, "selected_size_exceeded"),
    ],
)
def test_archive_and_selected_size_limits_are_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    value: int,
    error: str,
) -> None:
    archive = write_zip(tmp_path / "large.zip", valid_entries())
    monkeypatch.setattr(stager, limit, value)
    with pytest.raises(stager.ArchiveContentError, match=error):
        stage_one(archive, tmp_path / "out")


def test_zip_comment_cannot_dilute_the_aggregate_compression_ratio(tmp_path: Path) -> None:
    archive = tmp_path / "padded.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as made:
        made.writestr("run/manifest.json", b'"' + b"a" * 100_000 + b'"')
        made.writestr("run/recording.json", RECORDING)
        made.comment = b"padding" * 8_000
    with pytest.raises(stager.ArchiveContentError, match="aggregate_ratio_exceeded"):
        stage_one(archive, tmp_path / "out")


def test_corrupt_deflate_data_is_a_bounded_staging_error(tmp_path: Path) -> None:
    archive = write_zip(
        tmp_path / "corrupt.zip",
        [
            ("run/manifest.json", b'{"value":"' + b"a" * 10_000 + b'"}'),
            ("run/recording.json", RECORDING),
        ],
    )
    with zipfile.ZipFile(archive) as source:
        info = source.getinfo("run/manifest.json")
    body = bytearray(archive.read_bytes())
    name_size = int.from_bytes(body[info.header_offset + 26 : info.header_offset + 28], "little")
    extra_size = int.from_bytes(body[info.header_offset + 28 : info.header_offset + 30], "little")
    data_offset = info.header_offset + 30 + name_size + extra_size
    body[data_offset] ^= 0xFF
    archive.write_bytes(body)

    with pytest.raises(stager.ArchiveContentError, match="selected_read_failed"):
        stage_one(archive, tmp_path / "out")


def test_encryption_and_unsupported_compression_are_rejected() -> None:
    encrypted = zipfile.ZipInfo("run/manifest.json")
    encrypted.flag_bits = 1
    with pytest.raises(stager.ArchiveContentError, match="member_encrypted"):
        stager._validate_member(encrypted, set())

    compressed = zipfile.ZipInfo("run/manifest.json")
    compressed.compress_type = 99
    with pytest.raises(stager.ArchiveContentError, match="member_compression_unsafe"):
        stager._validate_member(compressed, set())


@pytest.mark.parametrize("symlink_at", ["ancestor", "destination"])
def test_destination_path_rejects_symlinked_components(tmp_path: Path, symlink_at: str) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    real_parent = tmp_path / "real"
    real_destination = real_parent / "run"
    real_destination.mkdir(parents=True)
    if symlink_at == "ancestor":
        linked_parent = tmp_path / "linked"
        linked_parent.symlink_to(real_parent, target_is_directory=True)
        destination = linked_parent / "run"
    else:
        destination = tmp_path / "linked-run"
        destination.symlink_to(real_destination, target_is_directory=True)

    with pytest.raises(stager.DestinationError, match="destination_root_unsafe"):
        stage_one(archive, destination)
    assert list(real_destination.iterdir()) == []


@pytest.mark.parametrize("child", ["cases", "staging"])
def test_destination_rejects_symlinked_output_directories(tmp_path: Path, child: str) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    destination = tmp_path / "out"
    destination.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (destination / child).symlink_to(outside, target_is_directory=True)

    with pytest.raises(stager.DestinationError, match="destination_directory_unsafe"):
        stage_one(archive, destination)
    assert list(outside.iterdir()) == []


def test_case_directory_open_failure_is_cleaned_for_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    destination = tmp_path / "out"
    original_open = stager.os.open
    failed = False

    def fail_first_case_open(
        path: object,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal failed
        if path == CASE and dir_fd is not None and not failed:
            failed = True
            raise OSError("planted case-directory open failure")
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(stager.os, "open", fail_first_case_open)
    with pytest.raises(stager.DestinationError, match="case_destination_unsafe"):
        stage_one(archive, destination)
    assert not (destination / "cases" / CASE).exists()

    stage_one(archive, destination)
    assert (destination / "cases" / CASE / "manifest.json").is_file()


def test_receipts_are_deterministic_and_existing_destinations_are_not_overwritten(
    tmp_path: Path,
) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    first = tmp_path / "first"
    second = tmp_path / "second"
    stage_one(archive, first)
    stage_one(archive, second)
    assert (first / "staging" / f"{ARTIFACT_ID}.json").read_bytes() == (
        second / "staging" / f"{ARTIFACT_ID}.json"
    ).read_bytes()

    occupied = tmp_path / "occupied"
    receipt_path = occupied / "staging" / f"{ARTIFACT_ID}.json"
    receipt_path.parent.mkdir(parents=True)
    receipt_path.write_bytes(b"keep me")
    with pytest.raises(stager.DestinationError, match="destination_file_failed"):
        stage_one(archive, occupied)
    assert receipt_path.read_bytes() == b"keep me"
    assert not (occupied / "cases" / CASE).exists()


def test_artifact_name_must_be_bound_to_the_exact_case(tmp_path: Path) -> None:
    archive = write_zip(tmp_path / "artifact.zip", valid_entries())
    digest, size = metadata(archive)
    (tmp_path / "out").mkdir()
    with pytest.raises(stager.AuthenticationError, match="artifact_case_mismatch"):
        stager.stage(
            archive,
            api_digest=digest,
            api_size=size,
            run_id=RUN_ID,
            artifact_id=ARTIFACT_ID,
            artifact_name="range-one-shop-open-run",
            case=CASE,
            destination=tmp_path / "out",
        )
    assert list((tmp_path / "out").iterdir()) == []
