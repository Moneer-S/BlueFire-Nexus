"""Safely stage the small JSON view of an authenticated hosted-run artifact."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import stat
import tempfile
import unicodedata
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

SCHEMA = "bluefire.range-staging/1"
CASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
ARTIFACT = re.compile(r"range-one-(?P<case>[A-Za-z0-9][A-Za-z0-9_-]{0,63})-run\Z")
COST_MEMBER = re.compile(r"run/(?P<file>[a-z0-9][a-z0-9-]{0,63}-cost\.json)\Z")
FIXED_MEMBERS = {
    "run/manifest.json": "manifest.json",
    "run/recording.json": "recording.json",
    "run/ordinary-http.json": "ordinary-http.json",
}
REQUIRED_FILES = ("manifest.json", "recording.json")
NAMED_FILES = (*REQUIRED_FILES, "ordinary-http.json")
SAFE_COMPRESSION = frozenset((zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
MAX_MEMBERS = 10_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
MAX_SELECTED_BYTES = 64 * 1024 * 1024
MAX_JSON_DEPTH = 64
READ_SIZE = 1024 * 1024


class StagingError(ValueError):
    """The artifact cannot be authenticated or safely staged."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class AuthenticationError(StagingError):
    """The local bytes do not match the authenticated API metadata."""


class ArchiveContentError(StagingError):
    """Authenticated bytes are not a safe artifact ZIP view."""


class DestinationError(StagingError):
    """The caller-controlled destination is not safe to populate."""


class _StrictJSONError(ValueError):
    pass


@dataclass(frozen=True)
class SelectedFile:
    member: str
    file: str
    body: bytes
    sha256: str

    def receipt(self) -> dict[str, object]:
        return {
            "bytes": len(self.body),
            "file": self.file,
            "member": self.member,
            "sha256": self.sha256,
        }


def _positive_integer(value: object, code: str) -> int:
    if type(value) is not int or value < 1:
        raise AuthenticationError(code)
    return value


def _metadata(
    *,
    api_digest: object,
    api_size: object,
    run_id: object,
    artifact_id: object,
    artifact_name: object,
    case: object,
    allow_partial: object,
) -> tuple[str, int, int, int, str, str, bool]:
    if type(api_digest) is not str or DIGEST.fullmatch(api_digest) is None:
        raise AuthenticationError("api_digest_invalid")
    size = _positive_integer(api_size, "api_size_invalid")
    run = _positive_integer(run_id, "run_id_invalid")
    artifact = _positive_integer(artifact_id, "artifact_id_invalid")
    if type(case) is not str or CASE.fullmatch(case) is None:
        raise AuthenticationError("case_invalid")
    if type(artifact_name) is not str:
        raise AuthenticationError("artifact_name_invalid")
    match = ARTIFACT.fullmatch(artifact_name)
    if match is None or match.group("case") != case:
        raise AuthenticationError("artifact_case_mismatch")
    if type(allow_partial) is not bool:
        raise AuthenticationError("allow_partial_invalid")
    return api_digest, size, run, artifact, artifact_name, case, allow_partial


def _archive_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


@contextmanager
def _authenticated_snapshot(
    path: Path, *, expected_digest: str, expected_size: int
) -> Iterator[BinaryIO]:
    try:
        descriptor = os.open(path, _archive_flags())
    except OSError as error:
        raise AuthenticationError("archive_open_failed") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise AuthenticationError("archive_not_regular")
        with os.fdopen(descriptor, "rb", closefd=True) as source:
            descriptor = -1
            with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b") as snapshot:
                digest = hashlib.sha256()
                size = 0
                while True:
                    chunk = source.read(READ_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)
                    snapshot.write(chunk)
                actual_digest = f"sha256:{digest.hexdigest()}"
                if size != expected_size:
                    raise AuthenticationError("archive_size_mismatch")
                if not hmac.compare_digest(actual_digest, expected_digest):
                    raise AuthenticationError("archive_digest_mismatch")
                snapshot.seek(0)
                yield snapshot
    except OSError as error:
        raise AuthenticationError("archive_read_failed") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _unsafe_path(name: str, original: str) -> bool:
    if name != original or not name or "\\" in name:
        return True
    if name.startswith("/") or re.match(r"[A-Za-z]:", name) is not None:
        return True
    if any(ord(character) < 32 or ord(character) == 127 for character in name):
        return True
    components = name.split("/")
    return any(component in ("", ".", "..") for component in components)


def _member_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _validate_member(info: zipfile.ZipInfo, seen: set[str]) -> None:
    mode = (info.external_attr >> 16) & 0xFFFF
    kind = stat.S_IFMT(mode)
    dos_directory = bool(info.external_attr & 0x10)
    directory = info.is_dir()
    if directory:
        if not info.orig_filename.endswith("/"):
            raise ArchiveContentError("member_path_unsafe")
        name = info.filename[:-1]
        original = info.orig_filename[:-1]
    else:
        name = info.filename
        original = info.orig_filename
    if _unsafe_path(name, original):
        raise ArchiveContentError("member_path_unsafe")
    key = _member_key(name)
    if key in seen:
        raise ArchiveContentError("member_name_collision")
    seen.add(key)
    if directory:
        if (
            kind not in (0, stat.S_IFDIR)
            or info.compress_type != zipfile.ZIP_STORED
            or info.file_size != 0
            or info.compress_size != 0
            or info.CRC != 0
        ):
            raise ArchiveContentError("member_type_unsafe")
    elif dos_directory or kind not in (0, stat.S_IFREG):
        raise ArchiveContentError("member_type_unsafe")
    if info.flag_bits & ((1 << 0) | (1 << 6)):
        raise ArchiveContentError("member_encrypted")
    if info.compress_type not in SAFE_COMPRESSION:
        raise ArchiveContentError("member_compression_unsafe")
    if info.file_size < 0 or info.compress_size < 0 or info.header_offset < 0:
        raise ArchiveContentError("member_metadata_invalid")


def _selected_name(name: str) -> str | None:
    fixed = FIXED_MEMBERS.get(name)
    if fixed is not None:
        return fixed
    match = COST_MEMBER.fullmatch(name)
    if match is not None:
        return match.group("file")
    if name.startswith("run/") and name.count("/") == 1 and name.endswith("-cost.json"):
        raise ArchiveContentError("selected_name_unsafe")
    return None


def _validate_member_spans(
    source: BinaryIO,
    infos: list[zipfile.ZipInfo],
    *,
    central_offset: int,
    archive_size: int,
) -> None:
    if central_offset < 0 or central_offset > archive_size:
        raise ArchiveContentError("member_span_invalid")
    ordered = sorted(infos, key=lambda info: info.header_offset)
    for index, info in enumerate(ordered):
        end = ordered[index + 1].header_offset if index + 1 < len(ordered) else central_offset
        if info.header_offset < 0 or info.header_offset >= end:
            raise ArchiveContentError("member_span_invalid")
        try:
            source.seek(info.header_offset)
            header = source.read(30)
        except OSError as error:
            raise ArchiveContentError("member_span_invalid") from error
        if len(header) != 30 or header[:4] != b"PK\x03\x04":
            raise ArchiveContentError("member_span_invalid")
        local_flags = int.from_bytes(header[6:8], "little")
        local_compression = int.from_bytes(header[8:10], "little")
        name_size = int.from_bytes(header[26:28], "little")
        extra_size = int.from_bytes(header[28:30], "little")
        data_offset = info.header_offset + 30 + name_size + extra_size
        if (
            local_flags != info.flag_bits
            or local_compression != info.compress_type
            or data_offset > end
            or info.compress_size > end - data_offset
        ):
            raise ArchiveContentError("member_span_invalid")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    made: dict[str, object] = {}
    for key, value in pairs:
        if key in made:
            raise _StrictJSONError("duplicate key")
        made[key] = value
    return made


def _reject_constant(value: str) -> object:
    raise _StrictJSONError(f"non-finite constant {value}")


def _finite_float(value: str) -> float:
    made = float(value)
    if not math.isfinite(made):
        raise _StrictJSONError("non-finite number")
    return made


def _check_depth(text: str) -> None:
    depth = 0
    quoted = False
    escaped = False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
            continue
        if character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise _StrictJSONError("excess depth")
        elif character in "]}":
            depth -= 1


def _strict_json(body: bytes) -> None:
    try:
        text = body.decode("utf-8")
        _check_depth(text)
        json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        _StrictJSONError,
        RecursionError,
        ValueError,
    ) as error:
        raise ArchiveContentError("selected_json_invalid") from error


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    chunks: list[bytes] = []
    size = 0
    try:
        with archive.open(info, "r") as source:
            while True:
                chunk = source.read(min(READ_SIZE, info.file_size - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                if size > info.file_size or size > MAX_SELECTED_BYTES:
                    raise ArchiveContentError("selected_size_exceeded")
                chunks.append(chunk)
    except ArchiveContentError:
        raise
    except (
        EOFError,
        OSError,
        RuntimeError,
        NotImplementedError,
        zlib.error,
        zipfile.BadZipFile,
    ) as error:
        raise ArchiveContentError("selected_read_failed") from error
    if size != info.file_size:
        raise ArchiveContentError("selected_size_mismatch")
    return b"".join(chunks)


def _selected_files(
    source: BinaryIO, *, archive_size: int, allow_partial: bool
) -> list[SelectedFile]:
    try:
        archive = zipfile.ZipFile(source, "r")
    except (
        OSError,
        RuntimeError,
        UnicodeError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
    ) as error:
        raise ArchiveContentError("zip_invalid") from error
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ArchiveContentError("member_count_exceeded")
        seen: set[str] = set()
        chosen: list[tuple[str, zipfile.ZipInfo]] = []
        total_size = 0
        selected_size = 0
        total_compressed = 0
        for info in infos:
            _validate_member(info, seen)
            total_size += info.file_size
            output_name = _selected_name(info.filename)
            total_compressed += info.compress_size
            if output_name is not None:
                chosen.append((output_name, info))
                selected_size += info.file_size
        _validate_member_spans(
            source,
            infos,
            central_offset=archive.start_dir,
            archive_size=archive_size,
        )
        if total_size > MAX_TOTAL_UNCOMPRESSED_BYTES:
            raise ArchiveContentError("aggregate_size_exceeded")
        if total_size > max(total_compressed, 1) * MAX_COMPRESSION_RATIO:
            raise ArchiveContentError("aggregate_ratio_exceeded")
        if selected_size > MAX_SELECTED_BYTES:
            raise ArchiveContentError("selected_size_exceeded")
        output_names = [name for name, _ in chosen]
        if len(output_names) != len(set(output_names)):
            raise ArchiveContentError("selected_name_collision")
        if not allow_partial and any(name not in output_names for name in REQUIRED_FILES):
            raise ArchiveContentError("required_member_missing")
        made: list[SelectedFile] = []
        for output_name, info in sorted(chosen, key=lambda item: item[0]):
            body = _read_member(archive, info)
            _strict_json(body)
            made.append(
                SelectedFile(
                    member=info.filename,
                    file=output_name,
                    body=body,
                    sha256=hashlib.sha256(body).hexdigest(),
                )
            )
        return made


def _receipt(
    *,
    api_digest: str,
    api_size: int,
    run_id: int,
    artifact_id: int,
    artifact_name: str,
    case: str,
    allow_partial: bool,
    selected: list[SelectedFile],
    staging_error: str | None,
) -> dict[str, object]:
    selected_names = {item.file for item in selected}
    return {
        "allow_partial": allow_partial,
        "archive": {"bytes": api_size, "sha256": api_digest},
        "artifact": {"id": artifact_id, "name": artifact_name},
        "case": case,
        "missing": [name for name in NAMED_FILES if name not in selected_names],
        "run_id": run_id,
        "schema": SCHEMA,
        "selected": [item.receipt() for item in selected],
        "staging_error": staging_error,
    }


def _canonical(value: dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode("utf-8")


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _open_destination(path: Path) -> int:
    if not isinstance(path, Path):
        raise DestinationError("destination_root_unsafe")
    if path.is_absolute():
        if path.anchor != "/":
            raise DestinationError("destination_root_unsafe")
        start = Path("/")
        components = path.parts[1:]
    else:
        start = Path(".")
        components = path.parts
    if not components or any(component in ("", ".", "..") for component in components):
        raise DestinationError("destination_root_unsafe")
    try:
        descriptor = os.open(start, _directory_flags())
    except OSError as error:
        raise DestinationError("destination_root_unsafe") from error
    try:
        for component in components:
            child = -1
            try:
                child = os.open(component, _directory_flags(), dir_fd=descriptor)
                if not stat.S_ISDIR(os.fstat(child).st_mode):
                    raise OSError("destination component is not a directory")
            except OSError as error:
                if child >= 0:
                    os.close(child)
                raise DestinationError("destination_root_unsafe") from error
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _shared_directory(parent: int, name: str) -> int:
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    except OSError as error:
        raise DestinationError("destination_directory_failed") from error
    try:
        descriptor = os.open(name, _directory_flags(), dir_fd=parent)
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise DestinationError("destination_directory_unsafe")
        return descriptor
    except DestinationError:
        raise
    except OSError as error:
        raise DestinationError("destination_directory_unsafe") from error


def _exclusive_file(parent: int, name: str, body: bytes) -> None:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = -1
    created = False
    complete = False
    try:
        descriptor = os.open(name, flags, 0o600, dir_fd=parent)
        created = True
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise DestinationError("destination_file_unsafe")
        view = memoryview(body)
        while view:
            written = os.write(descriptor, view)
            if written < 1:
                raise OSError("short write")
            view = view[written:]
        complete = True
    except DestinationError:
        raise
    except OSError as error:
        raise DestinationError("destination_file_failed") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if created and not complete:
            try:
                os.unlink(name, dir_fd=parent)
            except OSError:
                pass


def _remove_case(cases: int, case_descriptor: int, case: str, names: list[str]) -> None:
    if case_descriptor < 0:
        names = []
    for name in names:
        try:
            os.unlink(name, dir_fd=case_descriptor)
        except OSError:
            pass
    try:
        os.rmdir(case, dir_fd=cases)
    except OSError:
        pass


def _write_outputs(
    destination: Path,
    *,
    case: str,
    artifact_id: int,
    selected: list[SelectedFile],
    receipt: dict[str, object],
) -> None:
    receipt_body = _canonical(receipt)
    root = _open_destination(destination)
    cases = staging = case_descriptor = -1
    case_created = False
    written: list[str] = []
    try:
        cases = _shared_directory(root, "cases")
        staging = _shared_directory(root, "staging")
        try:
            os.mkdir(case, 0o700, dir_fd=cases)
        except OSError as error:
            raise DestinationError("case_destination_exists") from error
        case_created = True
        try:
            case_descriptor = os.open(case, _directory_flags(), dir_fd=cases)
        except OSError as error:
            raise DestinationError("case_destination_unsafe") from error
        if not stat.S_ISDIR(os.fstat(case_descriptor).st_mode):
            raise DestinationError("case_destination_unsafe")
        for item in selected:
            _exclusive_file(case_descriptor, item.file, item.body)
            written.append(item.file)
        _exclusive_file(staging, f"{artifact_id}.json", receipt_body)
    except DestinationError:
        if case_created:
            _remove_case(cases, case_descriptor, case, written)
        raise
    except OSError as error:
        if case_created:
            _remove_case(cases, case_descriptor, case, written)
        raise DestinationError("destination_write_failed") from error
    finally:
        for descriptor in (case_descriptor, staging, cases, root):
            if descriptor >= 0:
                os.close(descriptor)


def stage(
    archive: Path,
    *,
    api_digest: str,
    api_size: int,
    run_id: int,
    artifact_id: int,
    artifact_name: str,
    case: str,
    destination: Path,
    allow_partial: bool = False,
) -> dict[str, object]:
    (
        api_digest,
        api_size,
        run_id,
        artifact_id,
        artifact_name,
        case,
        allow_partial,
    ) = _metadata(
        api_digest=api_digest,
        api_size=api_size,
        run_id=run_id,
        artifact_id=artifact_id,
        artifact_name=artifact_name,
        case=case,
        allow_partial=allow_partial,
    )

    selected: list[SelectedFile] = []
    staging_error = None
    with _authenticated_snapshot(
        archive, expected_digest=api_digest, expected_size=api_size
    ) as snapshot:
        try:
            selected = _selected_files(snapshot, archive_size=api_size, allow_partial=allow_partial)
        except ArchiveContentError as error:
            if not allow_partial:
                raise
            staging_error = error.code
    made = _receipt(
        api_digest=api_digest,
        api_size=api_size,
        run_id=run_id,
        artifact_id=artifact_id,
        artifact_name=artifact_name,
        case=case,
        allow_partial=allow_partial,
        selected=selected,
        staging_error=staging_error,
    )
    _write_outputs(
        destination,
        case=case,
        artifact_id=artifact_id,
        selected=selected,
        receipt=made,
    )
    return made


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--api-digest", required=True)
    parser.add_argument("--api-size", required=True, type=int)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--artifact-id", required=True, type=int)
    parser.add_argument("--artifact-name", required=True)
    parser.add_argument("--case", required=True)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--allow-partial", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        receipt = stage(
            arguments.archive,
            api_digest=arguments.api_digest,
            api_size=arguments.api_size,
            run_id=arguments.run_id,
            artifact_id=arguments.artifact_id,
            artifact_name=arguments.artifact_name,
            case=arguments.case,
            destination=arguments.destination,
            allow_partial=arguments.allow_partial,
        )
    except StagingError as error:
        raise SystemExit(f"range stability staging: {error.code}") from error
    status = receipt["staging_error"] or "staged"
    print(f"{arguments.artifact_name}: {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
