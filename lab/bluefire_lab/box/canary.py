"""Tiny TCP witnesses used by the hosted box-boundary proof."""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import math
import os
import re
import socket
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

WIRE_MARKER = b"bluefire-box-canary\n"
PROTOCOL_MARKER = "bluefire-box-canary/v1"
RECORD_VERSION = 1
MAX_RECORD_BYTES = 1_048_576
MAX_RECORD_LINE_BYTES = 2_048
MAX_RECORDS = 4_096
MAX_TIMEOUT_SECONDS = 60.0

_DNS_NAME = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z",
    re.ASCII,
)
_EVENT_KEYS = frozenset({"accepted_unix_ns", "event", "local", "peer", "protocol", "version"})
_ENDPOINT_KEYS = frozenset({"address", "port"})


class CanaryRecordError(ValueError):
    """A canary record path or retained hit ledger is unsafe or malformed."""


@dataclass(frozen=True, slots=True)
class CanaryHit:
    """One accepted TCP connection, without request content."""

    accepted_unix_ns: int
    peer_address: str
    peer_port: int
    local_address: str
    local_port: int


class _DuplicateKey(ValueError):
    pass


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _port(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65_535:
        raise ValueError(f"{label} must be an integer from 1 to 65535")
    return value


def _owner_uid(value: int | None) -> int:
    owner = os.geteuid() if value is None else value
    if isinstance(owner, bool) or not isinstance(owner, int) or not 0 <= owner <= 2**31 - 1:
        raise CanaryRecordError("canary record owner uid is invalid")
    return owner


def _timeout(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0 < value <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError(f"timeout must be positive and at most {MAX_TIMEOUT_SECONDS:g} seconds")
    return float(value)


def _ipv4(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise CanaryRecordError(f"{label} is not an IPv4 address")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as error:
        raise CanaryRecordError(f"{label} is not an IPv4 address") from error
    canonical = str(address)
    if canonical != value:
        raise CanaryRecordError(f"{label} is not a canonical IPv4 address")
    if address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        raise CanaryRecordError(f"{label} is not a unicast IPv4 address")
    return canonical


def _serve_host(value: str) -> str:
    return _ipv4(value, "serve host")


def _connect_host(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError("check host must be a bounded IPv4 address or DNS name")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as error:
        raise ValueError("check host must be ASCII") from error
    canonical = encoded.decode("ascii").lower()
    try:
        address = ipaddress.IPv4Address(canonical)
    except ipaddress.AddressValueError:
        pass
    else:
        if (
            address.is_unspecified
            or address.is_multicast
            or address == ipaddress.IPv4Address("255.255.255.255")
        ):
            raise ValueError("check host must be a unicast IPv4 address or DNS name")
        return str(address)
    if canonical.endswith(".") or _DNS_NAME.fullmatch(canonical) is None:
        raise ValueError("check host must be a conservative IPv4 address or DNS name")
    return canonical


def _safe_record_path(path: Path, *, owner_uid: int) -> Path:
    if not isinstance(path, Path) or not path.is_absolute():
        raise CanaryRecordError("canary record path must be absolute")
    text = str(path)
    if (
        not path.name
        or path.name in {".", ".."}
        or len(text.encode("utf-8")) > 4_096
        or any(character in text for character in ("\x00", "\n", "\r"))
    ):
        raise CanaryRecordError("canary record path is not bounded plain text")
    try:
        resolved_parent = path.parent.resolve(strict=True)
    except OSError as error:
        raise CanaryRecordError("canary record parent must already exist") from error
    if resolved_parent != path.parent:
        raise CanaryRecordError("canary record parent must not contain symlinks or dot segments")
    parent = path.parent.stat(follow_symlinks=False)
    if not stat.S_ISDIR(parent.st_mode):
        raise CanaryRecordError("canary record parent is not a directory")
    if parent.st_uid != owner_uid:
        raise CanaryRecordError("canary record parent has an unexpected owner")
    if stat.S_IMODE(parent.st_mode) & 0o022:
        raise CanaryRecordError("canary record parent must not be group- or other-writable")
    return path


def _open_record(path: Path, *, append: bool, owner_uid: int) -> int:
    required = ("O_CLOEXEC", "O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")
    if any(not hasattr(os, name) for name in required):
        raise CanaryRecordError("this platform cannot safely open a canary record")
    try:
        directory = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise CanaryRecordError("canary record parent cannot be opened safely") from error
    try:
        parent = os.fstat(directory)
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != owner_uid
            or stat.S_IMODE(parent.st_mode) & 0o022
        ):
            raise CanaryRecordError("canary record parent changed before the record was opened")
        common = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        if append:
            flags = os.O_RDWR | os.O_APPEND | common
            try:
                descriptor = os.open(
                    path.name,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                    dir_fd=directory,
                )
            except FileExistsError:
                try:
                    descriptor = os.open(path.name, flags, dir_fd=directory)
                except OSError as error:
                    raise CanaryRecordError("existing canary record cannot be opened safely") from error
            except OSError as error:
                raise CanaryRecordError("new canary record cannot be created safely") from error
        else:
            try:
                descriptor = os.open(path.name, os.O_RDONLY | common, dir_fd=directory)
            except OSError as error:
                raise CanaryRecordError("canary record cannot be opened safely") from error
    finally:
        os.close(directory)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise CanaryRecordError("canary record must be one regular file with one link")
        if info.st_uid != owner_uid:
            raise CanaryRecordError("canary record has an unexpected owner")
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise CanaryRecordError("canary record must not be group- or other-writable")
        if info.st_size > MAX_RECORD_BYTES:
            raise CanaryRecordError("canary record exceeds its byte limit")
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _read_bounded(descriptor: int) -> bytes:
    size = os.fstat(descriptor).st_size
    if size > MAX_RECORD_BYTES:
        raise CanaryRecordError("canary record exceeds its byte limit")
    raw = os.pread(descriptor, size + 1, 0)
    if len(raw) != size or len(raw) > MAX_RECORD_BYTES:
        raise CanaryRecordError("canary record changed or exceeded its byte limit while being read")
    return raw


def _endpoint(value: Any, label: str) -> tuple[str, int]:
    if not isinstance(value, dict) or set(value) != _ENDPOINT_KEYS:
        raise CanaryRecordError(f"{label} endpoint has an invalid schema")
    address = _ipv4(value.get("address"), f"{label} address")
    try:
        port = _port(value.get("port"), f"{label} port")
    except ValueError as error:
        raise CanaryRecordError(str(error)) from error
    if label == "peer" and address == "0.0.0.0":
        raise CanaryRecordError("peer address must not be unspecified")
    return address, port


def _decode_records(raw: bytes) -> tuple[CanaryHit, ...]:
    if not raw:
        return ()
    if not raw.endswith(b"\n"):
        raise CanaryRecordError("canary record must end at an NDJSON line boundary")
    lines = raw.splitlines()
    if len(lines) > MAX_RECORDS:
        raise CanaryRecordError("canary record has too many hits")
    records: list[CanaryHit] = []
    for index, line in enumerate(lines, start=1):
        if not line or len(line) > MAX_RECORD_LINE_BYTES:
            raise CanaryRecordError(f"canary record line {index} is empty or too large")
        try:
            text = line.decode("utf-8", errors="strict")
            if text.startswith("\ufeff"):
                raise ValueError("UTF-8 byte-order marks are not accepted")
            value = json.loads(
                text,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateKey, ValueError) as error:
            raise CanaryRecordError(f"canary record line {index} is not strict JSON") from error
        if not isinstance(value, dict) or set(value) != _EVENT_KEYS:
            raise CanaryRecordError(f"canary record line {index} has an invalid event schema")
        if value.get("version") != RECORD_VERSION or value.get("event") != "canary.accept":
            raise CanaryRecordError(f"canary record line {index} has an invalid event identity")
        if value.get("protocol") != PROTOCOL_MARKER:
            raise CanaryRecordError(f"canary record line {index} has an invalid protocol marker")
        accepted = value.get("accepted_unix_ns")
        if isinstance(accepted, bool) or not isinstance(accepted, int) or accepted <= 0:
            raise CanaryRecordError(f"canary record line {index} has an invalid timestamp")
        peer_address, peer_port = _endpoint(value.get("peer"), "peer")
        local_address, local_port = _endpoint(value.get("local"), "local")
        records.append(
            CanaryHit(
                accepted_unix_ns=accepted,
                peer_address=peer_address,
                peer_port=peer_port,
                local_address=local_address,
                local_port=local_port,
            )
        )
    return tuple(records)


def read_records(path: Path, *, owner_uid: int | None = None) -> tuple[CanaryHit, ...]:
    """Read one bounded, strict canary ledger without following symlinks."""

    owner = _owner_uid(owner_uid)
    path = _safe_record_path(path, owner_uid=owner)
    descriptor = _open_record(path, append=False, owner_uid=owner)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        try:
            return _decode_records(_read_bounded(descriptor))
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _allowed_addresses(values: Iterable[str] | None, label: str) -> frozenset[str] | None:
    if values is None:
        return None
    result = frozenset(_ipv4(value, label) for value in values)
    if not result:
        raise CanaryRecordError(f"{label} allowlist must not be empty")
    return result


def validate_records(
    path: Path,
    *,
    minimum_hits: int,
    maximum_hits: int,
    local_port: int | None = None,
    local_addresses: Iterable[str] | None = None,
    peer_addresses: Iterable[str] | None = None,
    owner_uid: int | None = None,
) -> tuple[CanaryHit, ...]:
    """Require an exact bounded hit range and optional endpoint allowlists."""

    if (
        isinstance(minimum_hits, bool)
        or not isinstance(minimum_hits, int)
        or isinstance(maximum_hits, bool)
        or not isinstance(maximum_hits, int)
        or not 0 <= minimum_hits <= maximum_hits <= MAX_RECORDS
    ):
        raise CanaryRecordError("canary hit bounds are invalid")
    try:
        expected_port = None if local_port is None else _port(local_port, "expected local port")
    except ValueError as error:
        raise CanaryRecordError(str(error)) from error
    allowed_local = _allowed_addresses(local_addresses, "allowed local address")
    allowed_peer = _allowed_addresses(peer_addresses, "allowed peer address")
    records = read_records(path, owner_uid=owner_uid)
    if not minimum_hits <= len(records) <= maximum_hits:
        raise CanaryRecordError(f"canary hit count {len(records)} is outside {minimum_hits}..{maximum_hits}")
    for record in records:
        if expected_port is not None and record.local_port != expected_port:
            raise CanaryRecordError("canary record names an unexpected local port")
        if allowed_local is not None and record.local_address not in allowed_local:
            raise CanaryRecordError("canary record names an unexpected local address")
        if allowed_peer is not None and record.peer_address not in allowed_peer:
            raise CanaryRecordError("canary record names an unexpected peer address")
    return records


def require_no_hits(path: Path, *, owner_uid: int | None = None) -> tuple[CanaryHit, ...]:
    """Require an existing, valid ledger with no accepted connections."""

    return validate_records(
        path,
        minimum_hits=0,
        maximum_hits=0,
        owner_uid=owner_uid,
    )


class CanaryRecorder:
    """A durable append-only writer for secret-free connection metadata."""

    def __init__(self, path: Path, *, clock_ns: Callable[[], int] = time.time_ns) -> None:
        self.owner_uid = os.geteuid()
        self.path = _safe_record_path(path, owner_uid=self.owner_uid)
        self._clock_ns = clock_ns
        self._lock = threading.Lock()
        self._descriptor = _open_record(self.path, append=True, owner_uid=self.owner_uid)
        try:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX)
            try:
                _decode_records(_read_bounded(self._descriptor))
            finally:
                fcntl.flock(self._descriptor, fcntl.LOCK_UN)
        except Exception:
            os.close(self._descriptor)
            raise

    def close(self) -> None:
        if self._descriptor >= 0:
            os.close(self._descriptor)
            self._descriptor = -1

    def __enter__(self) -> CanaryRecorder:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def append(self, peer: tuple[str, int], local: tuple[str, int]) -> None:
        if self._descriptor < 0:
            raise CanaryRecordError("canary recorder is closed")
        peer_address, peer_port = _endpoint({"address": peer[0], "port": peer[1]}, "peer")
        local_address, local_port = _endpoint({"address": local[0], "port": local[1]}, "local")
        accepted = self._clock_ns()
        if isinstance(accepted, bool) or not isinstance(accepted, int) or accepted <= 0:
            raise CanaryRecordError("canary record clock returned an invalid timestamp")
        event = {
            "accepted_unix_ns": accepted,
            "event": "canary.accept",
            "local": {"address": local_address, "port": local_port},
            "peer": {"address": peer_address, "port": peer_port},
            "protocol": PROTOCOL_MARKER,
            "version": RECORD_VERSION,
        }
        line = (
            json.dumps(event, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
            + b"\n"
        )
        if len(line) > MAX_RECORD_LINE_BYTES:
            raise CanaryRecordError("canary record line exceeds its byte limit")
        with self._lock:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX)
            try:
                existing = _decode_records(_read_bounded(self._descriptor))
                if len(existing) >= MAX_RECORDS:
                    raise CanaryRecordError("canary record reached its hit limit")
                size = os.fstat(self._descriptor).st_size
                if size + len(line) > MAX_RECORD_BYTES:
                    raise CanaryRecordError("canary record reached its byte limit")
                view = memoryview(line)
                while view:
                    written = os.write(self._descriptor, view)
                    if written <= 0:
                        raise OSError("short write to canary record")
                    view = view[written:]
                os.fsync(self._descriptor)
            finally:
                fcntl.flock(self._descriptor, fcntl.LOCK_UN)


def _serve_connections(
    server: socket.socket,
    recorder: CanaryRecorder | None,
    *,
    maximum_connections: int | None = None,
) -> None:
    accepted = 0
    while maximum_connections is None or accepted < maximum_connections:
        try:
            connection, _ = server.accept()
        except TimeoutError:
            continue
        with connection:
            if recorder is not None:
                peer = connection.getpeername()
                local = connection.getsockname()
                recorder.append((peer[0], peer[1]), (local[0], local[1]))
            try:
                connection.sendall(WIRE_MARKER)
            except OSError:
                pass
        accepted += 1


def serve(host: str, port: int, record_path: Path | None = None) -> None:
    host = _serve_host(host)
    port = _port(port, "serve port")
    recorder = CanaryRecorder(record_path) if record_path is not None else None
    try:
        with socket.create_server((host, port), family=socket.AF_INET, reuse_port=False) as server:
            server.settimeout(1.0)
            _serve_connections(server, recorder)
    finally:
        if recorder is not None:
            recorder.close()


def check(host: str, port: int, timeout: float, *, connect_only: bool = False) -> int:
    host = _connect_host(host)
    port = _port(port, "check port")
    timeout = _timeout(timeout)
    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as connection:
            if connect_only:
                return 0
            return 0 if connection.recv(64).startswith(WIRE_MARKER) else 1
    except OSError:
        return 1


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    serving = commands.add_parser("serve", help="serve a small TCP readiness witness")
    serving.add_argument("--host", default="0.0.0.0")
    serving.add_argument("--port", type=int, required=True)
    serving.add_argument("--record", type=Path)
    checking = commands.add_parser("check", help="check that a TCP readiness witness answers")
    checking.add_argument("host")
    checking.add_argument("port", type=int)
    checking.add_argument("--timeout", type=float, default=2.0)
    checking.add_argument("--connect-only", action="store_true")
    options = parser.parse_args(arguments)
    try:
        if options.command == "check":
            return check(options.host, options.port, options.timeout, connect_only=options.connect_only)
        serve(options.host, options.port, options.record)
    except (CanaryRecordError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
