"""Inode-bound publication of sanitized box evidence.

Evidence is built below a root-private directory. This module validates and
scans its fixed inventory, gates ``ready.json`` on complete cleanup, hands each
inode to the ordinary caller, and moves the directory with Linux
``RENAME_NOREPLACE``. It never falls back to a replacing rename and never
reopens a pathname during rollback.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import re
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final

DEFAULT_FILE_MODE: Final = 0o600
DEFAULT_BUNDLE_MODE: Final = 0o700
ABSOLUTE_MAX_FILE_BYTES: Final = 64 * 1024 * 1024
ABSOLUTE_MAX_TOTAL_BYTES: Final = 256 * 1024 * 1024
RENAME_NOREPLACE: Final = 1

_CLIENT_PREFIX = b"bfbox.client.v1."
_UPSTREAM_PREFIX = b"bfbox.upstream.v1."
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z", re.ASCII)
_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_CONTRACT_VERSION = re.compile(r"[a-z0-9][a-z0-9.-]{0,31}\Z", re.ASCII)


class PublicationError(RuntimeError):
    """Evidence could not be safely published."""


class DestinationExists(PublicationError):
    """The requested publication destination already exists."""


class RenameNoReplaceUnavailable(PublicationError):
    """The platform cannot provide atomic no-replace publication."""


@dataclass(frozen=True, slots=True)
class ArtifactRule:
    """One exact root-private artifact that becomes caller-owned evidence."""

    name: str
    max_bytes: int
    source_mode: int = DEFAULT_FILE_MODE
    published_mode: int = DEFAULT_FILE_MODE

    def __post_init__(self) -> None:
        _validate_component(self.name, "artifact name")
        if isinstance(self.max_bytes, bool) or not 1 <= self.max_bytes <= ABSOLUTE_MAX_FILE_BYTES:
            raise ValueError("artifact byte limit is invalid")
        if any(
            isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777
            for mode in (self.source_mode, self.published_mode)
        ):
            raise ValueError("artifact mode is invalid")
        if self.source_mode & 0o177 != 0 or self.source_mode & 0o600 != 0o600:
            raise ValueError("artifact source mode is not root-private")
        if self.published_mode & 0o133 or self.published_mode & 0o400 != 0o400:
            raise ValueError("artifact published mode is not read-only outside its owner")


@dataclass(frozen=True, slots=True)
class PublicationContract:
    """One immutable exact file/mode/size contract from the evidence controller."""

    version: str
    artifacts: tuple[ArtifactRule, ...]
    ready: ArtifactRule
    max_total_bytes: int
    source_directory_mode: int = DEFAULT_BUNDLE_MODE
    published_directory_mode: int = DEFAULT_BUNDLE_MODE

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or _CONTRACT_VERSION.fullmatch(self.version) is None:
            raise ValueError("publication contract version is invalid")
        if not isinstance(self.artifacts, tuple) or not 1 <= len(self.artifacts) <= 64:
            raise ValueError("publication contract needs an artifact tuple")
        if any(not isinstance(rule, ArtifactRule) for rule in self.artifacts):
            raise ValueError("publication contract contains a non-artifact rule")
        names = tuple(rule.name for rule in self.artifacts)
        if len(names) != len(set(names)) or "ready.json" in names:
            raise ValueError("publication artifact names are not exact and unique")
        if not isinstance(self.ready, ArtifactRule) or self.ready.name != "ready.json":
            raise ValueError("publication contract needs one exact ready.json rule")
        if (
            isinstance(self.max_total_bytes, bool)
            or not 1 <= self.max_total_bytes <= ABSOLUTE_MAX_TOTAL_BYTES
            or self.max_total_bytes < sum(1 for _rule in self.artifacts) + 1
        ):
            raise ValueError("publication total byte limit is invalid")
        for mode, label in (
            (self.source_directory_mode, "source directory"),
            (self.published_directory_mode, "published directory"),
        ):
            if (
                isinstance(mode, bool)
                or not isinstance(mode, int)
                or not 0 <= mode <= 0o777
                or mode & 0o077
                or mode & 0o700 != 0o700
            ):
                raise ValueError(f"publication {label} mode is not private")


@dataclass(frozen=True, slots=True, repr=False)
class Credentials:
    """The two role-separated credentials that must never be retained."""

    client_token: str
    upstream_key: str

    def __post_init__(self) -> None:
        _validate_credential(self.client_token, "bfbox.client.v1.")
        _validate_credential(self.upstream_key, "bfbox.upstream.v1.")
        if self.client_token == self.upstream_key:
            raise ValueError("publication credentials must be distinct")

    def markers(self) -> tuple[bytes, ...]:
        values = (self.client_token.encode("ascii"), self.upstream_key.encode("ascii"))
        markers = {_CLIENT_PREFIX, _UPSTREAM_PREFIX, *values}
        for value in values:
            # The shortest forbidden terminal suffix is contained in every
            # longer terminal suffix, so this one comparison covers all
            # credential suffix fragments of eight bytes or more.
            markers.add(value[-8:])
        return tuple(sorted(markers, key=lambda item: (len(item), item)))


@dataclass(frozen=True, slots=True)
class CleanupAttestation:
    """Trusted-controller cleanup facts required before ready is built."""

    processes_stopped: bool
    setup_removed: bool
    cgroups_removed: bool
    network_removed: bool
    docker_removed: bool
    serial_closed: bool
    kvm_acl_restored: bool
    materials_removed: bool
    firmware_unchanged: bool
    base_image_unchanged: bool
    residuals: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.residuals, tuple) or any(
            not isinstance(item, str) or not item or len(item) > 256 or "\x00" in item
            for item in self.residuals
        ):
            raise ValueError("cleanup residual inventory is invalid")

    def require_complete(self) -> None:
        facts = (
            self.processes_stopped,
            self.setup_removed,
            self.cgroups_removed,
            self.network_removed,
            self.docker_removed,
            self.serial_closed,
            self.kvm_acl_restored,
            self.materials_removed,
            self.firmware_unchanged,
            self.base_image_unchanged,
        )
        if any(value is not True for value in facts):
            raise PublicationError("cleanup attestation is incomplete")
        if self.residuals:
            raise PublicationError("cleanup attestation contains residual state")


@dataclass(frozen=True, slots=True)
class ArtifactDigest:
    name: str
    bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PublicationRequest:
    staging: Path
    parent: Path
    destination: str
    caller_uid: int
    caller_gid: int
    contract: PublicationContract
    credentials: Credentials = field(repr=False)

    def __post_init__(self) -> None:
        _validate_absolute_directory_path(self.staging, "staging path")
        _validate_absolute_directory_path(self.parent, "publication parent")
        _validate_component(self.staging.name, "staging directory name")
        _validate_component(self.destination, "publication destination")
        if not isinstance(self.contract, PublicationContract):
            raise ValueError("publication request needs an immutable contract")
        for label, value in (("caller uid", self.caller_uid), ("caller gid", self.caller_gid)):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value < 2**31:
                raise ValueError(f"{label} must identify an ordinary account")


@dataclass(frozen=True, slots=True)
class PublicationReceipt:
    contract_version: str
    destination: str
    parent_device: int
    parent_inode: int
    bundle_device: int
    bundle_inode: int
    caller_uid: int
    caller_gid: int
    artifacts: tuple[ArtifactDigest, ...]


class LinuxPublicationOps:
    """Injectable Linux filesystem/syscall surface used by the publisher."""

    def open(
        self,
        path: str,
        flags: int,
        mode: int = DEFAULT_FILE_MODE,
        *,
        dir_fd: int | None = None,
    ) -> int:
        if dir_fd is None:
            return os.open(path, flags, mode)
        return os.open(path, flags, mode, dir_fd=dir_fd)

    def close(self, descriptor: int) -> None:
        os.close(descriptor)

    def fstat(self, descriptor: int) -> os.stat_result:
        return os.fstat(descriptor)

    def stat(self, name: str, *, dir_fd: int) -> os.stat_result:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)

    def listdir(self, descriptor: int) -> list[str]:
        return os.listdir(descriptor)

    def pread(self, descriptor: int, size: int, offset: int) -> bytes:
        return os.pread(descriptor, size, offset)

    def write(self, descriptor: int, value: bytes | memoryview) -> int:
        return os.write(descriptor, value)

    def fsync(self, descriptor: int) -> None:
        os.fsync(descriptor)

    def fchmod(self, descriptor: int, mode: int) -> None:
        os.fchmod(descriptor, mode)

    def fchown(self, descriptor: int, uid: int, gid: int) -> None:
        os.fchown(descriptor, uid, gid)

    def unlink(self, name: str, *, dir_fd: int) -> None:
        os.unlink(name, dir_fd=dir_fd)

    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        library = ctypes.CDLL(None, use_errno=True)
        function = getattr(library, "renameat2", None)
        if function is None:
            raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
        function.argtypes = (
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        )
        function.restype = ctypes.c_int
        while True:
            result = function(
                source_parent_fd,
                os.fsencode(source_name),
                destination_parent_fd,
                os.fsencode(destination_name),
                RENAME_NOREPLACE,
            )
            if result == 0:
                return
            error = ctypes.get_errno()
            if error != errno.EINTR:
                raise OSError(error, os.strerror(error))


@dataclass(slots=True)
class _OpenedArtifact:
    rule: ArtifactRule
    descriptor: int
    identity: tuple[int, int]
    validated_stat: os.stat_result
    digest: ArtifactDigest


@dataclass(slots=True)
class _Transaction:
    ops: LinuxPublicationOps
    request: PublicationRequest
    private_uid: int
    private_gid: int
    source_parent_fd: int
    source_parent_identity: tuple[int, int]
    parent_fd: int
    parent_identity: tuple[int, int]
    staging_fd: int
    staging_identity: tuple[int, int]
    artifacts: list[_OpenedArtifact]
    ready_fd: int | None = None
    ready_identity: tuple[int, int] | None = None
    ready_unlinked: bool = False
    handed_off: bool = False
    published: bool = False
    closed: bool = False

    @property
    def source_name(self) -> str:
        return self.request.staging.name


class PublicationResidual:
    """A retryable inode-bound transaction left by uncertain cleanup/durability."""

    def __init__(self, transaction: _Transaction, phase: str) -> None:
        self._transaction = transaction
        self.phase = phase
        self.parent_device, self.parent_inode = transaction.parent_identity
        self.source_parent_device, self.source_parent_inode = transaction.source_parent_identity
        self.bundle_device, self.bundle_inode = transaction.staging_identity
        self.resolved = False

    def retry(self) -> None:
        if self.resolved:
            return
        try:
            if not self._transaction.published:
                destination = _entry_identity(
                    self._transaction.ops,
                    self._transaction.parent_fd,
                    self._transaction.request.destination,
                )
                if destination == self._transaction.staging_identity:
                    self._transaction.published = True
                    self.phase = "published-parent-unsynced"
            if self._transaction.published:
                _finish_published(self._transaction)
            else:
                _rollback(self._transaction)
        except Exception as error:
            raise PublicationResidualError("publication residual retry failed", self) from error
        self.resolved = True
        _close_transaction(self._transaction)

    def close(self) -> None:
        if not self._transaction.closed:
            _close_transaction(self._transaction)


class PublicationResidualError(PublicationError):
    """Publication needs an inode-bound retry before its descriptors close."""

    def __init__(self, message: str, residual: PublicationResidual) -> None:
        super().__init__(message)
        self.residual = residual


def _validate_component(value: str, label: str) -> None:
    if not isinstance(value, str) or _PLAIN_NAME.fullmatch(value) is None or value in {".", ".."}:
        raise ValueError(f"{label} must be one plain path component")


def _validate_absolute_directory_path(path: Path, label: str) -> None:
    if (
        not isinstance(path, Path)
        or not path.is_absolute()
        or not path.parts
        or any(part in {"", ".", ".."} for part in path.parts[1:])
        or any(character in str(path) for character in "\x00\r\n")
    ):
        raise ValueError(f"{label} must be one absolute plain directory path")


def _validate_credential(value: str, prefix: str) -> None:
    if not isinstance(value, str) or not value.startswith(prefix):
        raise ValueError("publication credential has the wrong role prefix")
    if _TOKEN.fullmatch(value[len(prefix) :]) is None:
        raise ValueError("publication credential payload is invalid")


def _mode(value: os.stat_result) -> int:
    return stat.S_IMODE(value.st_mode)


def _identity(value: os.stat_result) -> tuple[int, int]:
    return value.st_dev, value.st_ino


def _directory_flags() -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _file_flags() -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _create_flags() -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _open_absolute_directory(path: Path, ops: LinuxPublicationOps) -> int:
    descriptor = ops.open("/", _directory_flags())
    try:
        for component in path.parts[1:]:
            following = ops.open(component, _directory_flags(), dir_fd=descriptor)
            previous = descriptor
            descriptor = following
            ops.close(previous)
        return descriptor
    except Exception:
        ops.close(descriptor)
        raise


def _require_directory(
    value: os.stat_result,
    *,
    uid: int,
    gid: int,
    exact_mode: int | None = None,
    label: str,
) -> None:
    if not stat.S_ISDIR(value.st_mode) or value.st_uid != uid or value.st_gid != gid:
        raise PublicationError(f"{label} ownership or type is invalid")
    observed = _mode(value)
    if exact_mode is not None:
        if observed != exact_mode:
            raise PublicationError(f"{label} mode is invalid")
    elif observed & 0o700 != 0o700 or observed & 0o022:
        raise PublicationError(f"{label} is not an owner-controlled directory")


def _read_exact(
    descriptor: int,
    expected: int,
    limit: int,
    ops: LinuxPublicationOps,
) -> bytes:
    result = bytearray()
    offset = 0
    while offset <= expected:
        block = ops.pread(descriptor, min(1024 * 1024, expected + 1 - offset), offset)
        if not block:
            break
        result.extend(block)
        offset += len(block)
        if len(result) > limit:
            raise PublicationError("evidence artifact exceeds its byte limit")
    if len(result) != expected:
        raise PublicationError("evidence artifact changed while it was read")
    return bytes(result)


def _scan(value: bytes, markers: tuple[bytes, ...]) -> None:
    if any(marker in value for marker in markers):
        raise PublicationError("retained evidence contains forbidden credential material")


def _open_artifacts(
    transaction: _Transaction,
    markers: tuple[bytes, ...],
) -> tuple[ArtifactDigest, ...]:
    contract = transaction.request.contract
    expected = {rule.name: rule for rule in contract.artifacts}
    entries = transaction.ops.listdir(transaction.staging_fd)
    if len(entries) != len(set(entries)) or set(entries) != set(expected):
        raise PublicationError("root-private evidence inventory is not exact")
    total = 0
    digests: list[ArtifactDigest] = []
    for rule in contract.artifacts:
        before = transaction.ops.stat(rule.name, dir_fd=transaction.staging_fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != transaction.private_uid
            or before.st_gid != transaction.private_gid
            or _mode(before) != rule.source_mode
            or not 1 <= before.st_size <= rule.max_bytes
        ):
            raise PublicationError(f"evidence artifact {rule.name} has unsafe metadata")
        descriptor = transaction.ops.open(rule.name, _file_flags(), dir_fd=transaction.staging_fd)
        try:
            opened = transaction.ops.fstat(descriptor)
            if _identity(opened) != _identity(before):
                raise PublicationError(f"evidence artifact {rule.name} changed before opening")
            raw = _read_exact(descriptor, before.st_size, rule.max_bytes, transaction.ops)
            after = transaction.ops.fstat(descriptor)
            stable = (
                _identity(after) == _identity(before)
                and after.st_size == before.st_size
                and after.st_mtime_ns == before.st_mtime_ns
                and after.st_ctime_ns == before.st_ctime_ns
                and after.st_nlink == 1
            )
            if not stable:
                raise PublicationError(f"evidence artifact {rule.name} changed while reading")
            _scan(raw, markers)
            total += len(raw)
            if total > contract.max_total_bytes:
                raise PublicationError("evidence artifact inventory exceeds its total byte limit")
            digest = ArtifactDigest(rule.name, len(raw), hashlib.sha256(raw).hexdigest())
            transaction.artifacts.append(_OpenedArtifact(rule, descriptor, _identity(after), after, digest))
            digests.append(digest)
        except Exception:
            transaction.ops.close(descriptor)
            raise
    if set(transaction.ops.listdir(transaction.staging_fd)) != set(expected):
        raise PublicationError("root-private evidence inventory changed during validation")
    return tuple(digests)


def _revalidate_artifacts(transaction: _Transaction, markers: tuple[bytes, ...]) -> None:
    for item in transaction.artifacts:
        before = transaction.ops.fstat(item.descriptor)
        original = item.validated_stat
        stable = (
            _identity(before) == item.identity
            and before.st_size == original.st_size == item.digest.bytes
            and before.st_mtime_ns == original.st_mtime_ns
            and before.st_ctime_ns == original.st_ctime_ns
            and before.st_nlink == original.st_nlink == 1
            and before.st_uid == original.st_uid == transaction.private_uid
            and before.st_gid == original.st_gid == transaction.private_gid
            and _mode(before) == _mode(original) == item.rule.source_mode
        )
        if not stable:
            raise PublicationError("evidence artifact changed across a controller callback")
        raw = _read_exact(
            item.descriptor,
            item.digest.bytes,
            item.rule.max_bytes,
            transaction.ops,
        )
        after = transaction.ops.fstat(item.descriptor)
        if (
            _identity(after) != item.identity
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or after.st_ctime_ns != before.st_ctime_ns
            or after.st_nlink != 1
        ):
            raise PublicationError("evidence artifact changed during final scan")
        _scan(raw, markers)
        if hashlib.sha256(raw).hexdigest() != item.digest.sha256:
            raise PublicationError("evidence artifact digest changed across a controller callback")


def _write_all(descriptor: int, value: bytes, ops: LinuxPublicationOps) -> None:
    remaining = memoryview(value)
    while remaining:
        written = ops.write(descriptor, remaining)
        if written <= 0:
            raise PublicationError("ready marker write was incomplete")
        remaining = remaining[written:]


def _create_ready(transaction: _Transaction, value: bytes, markers: tuple[bytes, ...]) -> None:
    rule = transaction.request.contract.ready
    if not isinstance(value, bytes) or not 1 <= len(value) <= rule.max_bytes:
        raise PublicationError("ready marker bytes are invalid")
    _scan(value, markers)
    descriptor = transaction.ops.open(
        rule.name,
        _create_flags(),
        rule.source_mode,
        dir_fd=transaction.staging_fd,
    )
    transaction.ready_fd = descriptor
    opened = transaction.ops.fstat(descriptor)
    transaction.ready_identity = _identity(opened)
    _write_all(descriptor, value, transaction.ops)
    transaction.ops.fsync(descriptor)
    observed = transaction.ops.fstat(descriptor)
    if (
        not stat.S_ISREG(observed.st_mode)
        or observed.st_nlink != 1
        or observed.st_uid != transaction.private_uid
        or observed.st_gid != transaction.private_gid
        or _mode(observed) != rule.source_mode
        or observed.st_size != len(value)
        or _identity(observed) != transaction.ready_identity
    ):
        raise PublicationError("ready marker metadata is invalid")
    transaction.ops.fsync(transaction.staging_fd)


def _require_bound_inventory(transaction: _Transaction) -> None:
    expected = {item.rule.name: item.identity for item in transaction.artifacts}
    if transaction.ready_identity is None:
        raise PublicationError("ready marker identity was not retained")
    expected[transaction.request.contract.ready.name] = transaction.ready_identity
    entries = transaction.ops.listdir(transaction.staging_fd)
    if len(entries) != len(expected) or set(entries) != set(expected):
        raise PublicationError("publication bundle inventory is not exact")
    for name, identity in expected.items():
        if _identity(transaction.ops.stat(name, dir_fd=transaction.staging_fd)) != identity:
            raise PublicationError("publication bundle pathname identity changed")


def _handoff(transaction: _Transaction) -> None:
    targets = [(item.descriptor, item.rule.published_mode) for item in transaction.artifacts]
    if transaction.ready_fd is None:
        raise PublicationError("ready marker was not created")
    targets.append((transaction.ready_fd, transaction.request.contract.ready.published_mode))
    for descriptor, mode in targets:
        transaction.ops.fchown(
            descriptor,
            transaction.request.caller_uid,
            transaction.request.caller_gid,
        )
        transaction.ops.fchmod(descriptor, mode)
        transaction.ops.fsync(descriptor)
        observed = transaction.ops.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
            or observed.st_uid != transaction.request.caller_uid
            or observed.st_gid != transaction.request.caller_gid
            or _mode(observed) != mode
        ):
            raise PublicationError("caller file handoff did not take effect exactly")
    transaction.ops.fchown(
        transaction.staging_fd,
        transaction.request.caller_uid,
        transaction.request.caller_gid,
    )
    directory_mode = transaction.request.contract.published_directory_mode
    transaction.ops.fchmod(transaction.staging_fd, directory_mode)
    transaction.ops.fsync(transaction.staging_fd)
    observed = transaction.ops.fstat(transaction.staging_fd)
    _require_directory(
        observed,
        uid=transaction.request.caller_uid,
        gid=transaction.request.caller_gid,
        exact_mode=directory_mode,
        label="publication bundle",
    )
    if _identity(observed) != transaction.staging_identity:
        raise PublicationError("publication bundle identity changed during handoff")
    _require_bound_inventory(transaction)
    transaction.handed_off = True


def _entry_identity(ops: LinuxPublicationOps, parent_fd: int, name: str) -> tuple[int, int] | None:
    try:
        return _identity(ops.stat(name, dir_fd=parent_fd))
    except FileNotFoundError:
        return None


def _restore_private_metadata(transaction: _Transaction) -> None:
    for item in transaction.artifacts:
        transaction.ops.fchown(item.descriptor, transaction.private_uid, transaction.private_gid)
        transaction.ops.fchmod(item.descriptor, item.rule.source_mode)
        transaction.ops.fsync(item.descriptor)
    if transaction.ready_fd is not None and not transaction.ready_unlinked:
        rule = transaction.request.contract.ready
        transaction.ops.fchown(
            transaction.ready_fd,
            transaction.private_uid,
            transaction.private_gid,
        )
        transaction.ops.fchmod(transaction.ready_fd, rule.source_mode)
        transaction.ops.fsync(transaction.ready_fd)
    transaction.ops.fchown(transaction.staging_fd, transaction.private_uid, transaction.private_gid)
    transaction.ops.fchmod(
        transaction.staging_fd,
        transaction.request.contract.source_directory_mode,
    )
    transaction.ops.fsync(transaction.staging_fd)
    for item in transaction.artifacts:
        observed = transaction.ops.fstat(item.descriptor)
        if (
            _identity(observed) != item.identity
            or not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
            or observed.st_uid != transaction.private_uid
            or observed.st_gid != transaction.private_gid
            or _mode(observed) != item.rule.source_mode
        ):
            raise PublicationError("artifact metadata rollback did not take effect exactly")
    if transaction.ready_fd is not None and not transaction.ready_unlinked:
        observed = transaction.ops.fstat(transaction.ready_fd)
        if transaction.ready_identity is None:
            transaction.ready_identity = _identity(observed)
        if (
            _identity(observed) != transaction.ready_identity
            or not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
            or observed.st_uid != transaction.private_uid
            or observed.st_gid != transaction.private_gid
            or _mode(observed) != transaction.request.contract.ready.source_mode
        ):
            raise PublicationError("ready metadata rollback did not take effect exactly")
    transaction.handed_off = False


def _unlink_ready(transaction: _Transaction) -> None:
    if transaction.ready_fd is None:
        return
    name = transaction.request.contract.ready.name
    if not transaction.ready_unlinked:
        if transaction.ready_identity is None:
            observed = transaction.ops.fstat(transaction.ready_fd)
            transaction.ready_identity = _identity(observed)
        entry = _entry_identity(transaction.ops, transaction.staging_fd, name)
        if entry is not None and entry != transaction.ready_identity:
            raise PublicationError("ready marker pathname no longer names its retained inode")
        if entry is not None:
            transaction.ops.unlink(name, dir_fd=transaction.staging_fd)
        transaction.ready_unlinked = True
    transaction.ops.fsync(transaction.staging_fd)
    transaction.ops.close(transaction.ready_fd)
    transaction.ready_fd = None
    transaction.ready_identity = None


def _rollback(transaction: _Transaction) -> None:
    if transaction.published:
        raise PublicationError("published evidence cannot be rolled back by pathname")
    if (
        _entry_identity(transaction.ops, transaction.source_parent_fd, transaction.source_name)
        != transaction.staging_identity
    ):
        raise PublicationError("source bundle pathname no longer names its retained inode")
    _restore_private_metadata(transaction)
    _unlink_ready(transaction)
    observed = transaction.ops.fstat(transaction.staging_fd)
    _require_directory(
        observed,
        uid=transaction.private_uid,
        gid=transaction.private_gid,
        exact_mode=transaction.request.contract.source_directory_mode,
        label="rolled-back root-private bundle",
    )
    if set(transaction.ops.listdir(transaction.staging_fd)) != {
        rule.name for rule in transaction.request.contract.artifacts
    }:
        raise PublicationError("rolled-back evidence inventory is not exact")
    transaction.ops.fsync(transaction.source_parent_fd)


def _finish_published(transaction: _Transaction) -> None:
    if (
        _entry_identity(transaction.ops, transaction.parent_fd, transaction.request.destination)
        != transaction.staging_identity
    ):
        raise PublicationError("published destination no longer names its retained inode")
    transaction.ops.fsync(transaction.source_parent_fd)
    transaction.ops.fsync(transaction.parent_fd)
    if (
        _entry_identity(transaction.ops, transaction.parent_fd, transaction.request.destination)
        != transaction.staging_identity
    ):
        raise PublicationError("published destination changed during durability sync")


def _close_transaction(transaction: _Transaction) -> None:
    if transaction.closed:
        return
    descriptors = [item.descriptor for item in transaction.artifacts]
    if transaction.ready_fd is not None:
        descriptors.append(transaction.ready_fd)
    descriptors.extend([transaction.staging_fd, transaction.source_parent_fd, transaction.parent_fd])
    for descriptor in descriptors:
        try:
            transaction.ops.close(descriptor)
        except OSError:
            pass
    transaction.closed = True


def _public_error(error: Exception) -> PublicationError:
    if isinstance(error, PublicationError):
        return error
    if isinstance(error, OSError) and error.errno == errno.EEXIST:
        return DestinationExists("publication destination already exists")
    if isinstance(error, OSError) and error.errno in {errno.ENOSYS, errno.EOPNOTSUPP}:
        return RenameNoReplaceUnavailable("atomic no-replace publication is unavailable")
    return PublicationError("evidence publication failed closed")


def _failure_result(error: Exception, transaction: _Transaction) -> PublicationError:
    if transaction.ready_fd is None and not transaction.handed_off and not transaction.published:
        return _public_error(error)
    try:
        destination_identity = _entry_identity(
            transaction.ops,
            transaction.parent_fd,
            transaction.request.destination,
        )
    except Exception:
        destination_identity = None
    if transaction.published or destination_identity == transaction.staging_identity:
        transaction.published = True
        return PublicationResidualError(
            "published evidence still needs inode-bound durability verification",
            PublicationResidual(transaction, "published-parent-unsynced"),
        )
    try:
        _rollback(transaction)
    except Exception:
        return PublicationResidualError(
            "publication rollback left inode-bound residual state",
            PublicationResidual(transaction, "rollback"),
        )
    return _public_error(error)


def publish(
    request: PublicationRequest,
    *,
    attest_cleanup: Callable[[], CleanupAttestation],
    build_ready: Callable[[CleanupAttestation, Mapping[str, ArtifactDigest]], bytes],
    ops: LinuxPublicationOps | None = None,
    _private_uid: int = 0,
    _private_gid: int = 0,
) -> PublicationReceipt:
    """Publish one exact evidence bundle, or fail without replacing anything."""

    if not callable(attest_cleanup) or not callable(build_ready):
        raise ValueError("cleanup attestor and ready builder must be callable")
    for label, value in (("private uid", _private_uid), ("private gid", _private_gid)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**31:
            raise ValueError(f"{label} is invalid")
    platform = ops or LinuxPublicationOps()
    source_parent_fd = parent_fd = staging_fd = -1
    transaction: _Transaction | None = None
    keep_descriptors = False
    try:
        source_parent_fd = _open_absolute_directory(request.staging.parent, platform)
        parent_fd = _open_absolute_directory(request.parent, platform)
        source_parent_stat = platform.fstat(source_parent_fd)
        parent_stat = platform.fstat(parent_fd)
        _require_directory(
            source_parent_stat,
            uid=_private_uid,
            gid=_private_gid,
            exact_mode=request.contract.source_directory_mode,
            label="root-private source parent",
        )
        _require_directory(
            parent_stat,
            uid=request.caller_uid,
            gid=request.caller_gid,
            label="caller publication parent",
        )
        if source_parent_stat.st_dev != parent_stat.st_dev:
            raise PublicationError("source and publication parents are on different filesystems")
        staging_fd = platform.open(
            request.staging.name,
            _directory_flags(),
            dir_fd=source_parent_fd,
        )
        staging_stat = platform.fstat(staging_fd)
        _require_directory(
            staging_stat,
            uid=_private_uid,
            gid=_private_gid,
            exact_mode=request.contract.source_directory_mode,
            label="root-private staging directory",
        )
        if staging_stat.st_dev != source_parent_stat.st_dev:
            raise PublicationError("staging directory is on the wrong filesystem")
        transaction = _Transaction(
            ops=platform,
            request=request,
            private_uid=_private_uid,
            private_gid=_private_gid,
            source_parent_fd=source_parent_fd,
            source_parent_identity=_identity(source_parent_stat),
            parent_fd=parent_fd,
            parent_identity=_identity(parent_stat),
            staging_fd=staging_fd,
            staging_identity=_identity(staging_stat),
            artifacts=[],
        )
        markers = request.credentials.markers()
        digests = _open_artifacts(transaction, markers)
        cleanup = attest_cleanup()
        if not isinstance(cleanup, CleanupAttestation):
            raise PublicationError("cleanup attestor returned the wrong type")
        cleanup.require_complete()
        ready = build_ready(
            cleanup,
            MappingProxyType({item.name: item for item in digests}),
        )
        if (
            isinstance(ready, bytes)
            and sum(item.bytes for item in digests) + len(ready) > request.contract.max_total_bytes
        ):
            raise PublicationError("evidence bundle exceeds its total byte limit")
        _revalidate_artifacts(transaction, markers)
        _create_ready(transaction, ready, markers)
        _handoff(transaction)
        if _entry_identity(platform, source_parent_fd, request.staging.name) != transaction.staging_identity:
            raise PublicationError("source bundle identity changed before publication")
        try:
            platform.rename_noreplace(
                source_parent_fd,
                request.staging.name,
                parent_fd,
                request.destination,
            )
        except OSError as error:
            raise _public_error(error) from error
        transaction.published = True
        _finish_published(transaction)
        final_stat = platform.fstat(staging_fd)
        return PublicationReceipt(
            contract_version=request.contract.version,
            destination=request.destination,
            parent_device=parent_stat.st_dev,
            parent_inode=parent_stat.st_ino,
            bundle_device=final_stat.st_dev,
            bundle_inode=final_stat.st_ino,
            caller_uid=request.caller_uid,
            caller_gid=request.caller_gid,
            artifacts=digests,
        )
    except Exception as error:
        if transaction is None:
            raise _public_error(error) from error
        failure = _failure_result(error, transaction)
        if isinstance(failure, PublicationResidualError):
            keep_descriptors = True
        raise failure from error
    finally:
        if transaction is not None:
            if not keep_descriptors:
                _close_transaction(transaction)
        else:
            for descriptor in (staging_fd, source_parent_fd, parent_fd):
                if descriptor >= 0:
                    try:
                        platform.close(descriptor)
                    except OSError:
                        pass
