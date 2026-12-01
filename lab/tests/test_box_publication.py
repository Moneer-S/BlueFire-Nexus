from __future__ import annotations

import errno
import os
import stat
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from bluefire_lab.box import publication

CLIENT = "bfbox.client.v1." + "A" * 43
UPSTREAM = "bfbox.upstream.v1." + "B" * 43
CONTRACT = publication.PublicationContract(
    version="test-v1",
    artifacts=(
        publication.ArtifactRule("manifest.json", 4096),
        publication.ArtifactRule("serial.log", 4096, published_mode=0o640),
        publication.ArtifactRule("records.ndjson", 4096, published_mode=0o644),
    ),
    ready=publication.ArtifactRule("ready.json", 4096, published_mode=0o640),
    max_total_bytes=12 * 1024,
)


def complete_cleanup(**changes: object) -> publication.CleanupAttestation:
    value = publication.CleanupAttestation(
        processes_stopped=True,
        setup_removed=True,
        cgroups_removed=True,
        network_removed=True,
        docker_removed=True,
        serial_closed=True,
        kvm_acl_restored=True,
        materials_removed=True,
        firmware_unchanged=True,
        base_image_unchanged=True,
    )
    return replace(value, **changes)


def make_request(
    tmp_path: Path,
    *,
    contract: publication.PublicationContract = CONTRACT,
) -> publication.PublicationRequest:
    private_parent = tmp_path / "private"
    private_parent.mkdir(mode=0o700)
    os.chmod(private_parent, 0o700)
    staging = private_parent / "staging"
    staging.mkdir(mode=0o700)
    os.chmod(staging, contract.source_directory_mode)
    for rule in contract.artifacts:
        path = staging / rule.name
        path.write_bytes(b"clean:" + rule.name.encode("ascii") + b"\n")
        os.chmod(path, rule.source_mode)
    parent = tmp_path / "published"
    parent.mkdir(mode=0o700)
    os.chmod(parent, 0o700)
    return publication.PublicationRequest(
        staging=staging,
        parent=parent,
        destination="proof",
        caller_uid=os.getuid(),
        caller_gid=os.getgid(),
        contract=contract,
        credentials=publication.Credentials(CLIENT, UPSTREAM),
    )


def publish_request(
    request: publication.PublicationRequest,
    *,
    ops: publication.LinuxPublicationOps | None = None,
    cleanup: publication.CleanupAttestation | None = None,
    ready: bytes = b'{"ready":true}\n',
) -> publication.PublicationReceipt:
    return publication.publish(
        request,
        attest_cleanup=lambda: cleanup or complete_cleanup(),
        build_ready=lambda _cleanup, _digests: ready,
        ops=ops,
        _private_uid=os.getuid(),
        _private_gid=os.getgid(),
    )


def test_publish_moves_exact_scanned_bundle_with_exact_handoff(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    source_inode = request.staging.stat().st_ino

    receipt = publish_request(request)

    destination = request.parent / request.destination
    assert not request.staging.exists()
    assert destination.stat().st_ino == source_inode == receipt.bundle_inode
    assert stat.S_IMODE(destination.stat().st_mode) == CONTRACT.published_directory_mode
    assert destination.stat().st_uid == request.caller_uid
    assert destination.stat().st_gid == request.caller_gid
    assert {path.name for path in destination.iterdir()} == {
        *(rule.name for rule in CONTRACT.artifacts),
        CONTRACT.ready.name,
    }
    expected_modes = {rule.name: rule.published_mode for rule in CONTRACT.artifacts}
    expected_modes[CONTRACT.ready.name] = CONTRACT.ready.published_mode
    for name, mode in expected_modes.items():
        observed = (destination / name).stat()
        assert stat.S_ISREG(observed.st_mode)
        assert observed.st_nlink == 1
        assert observed.st_uid == request.caller_uid
        assert observed.st_gid == request.caller_gid
        assert stat.S_IMODE(observed.st_mode) == mode
    assert (destination / "ready.json").read_bytes() == b'{"ready":true}\n'
    assert [item.name for item in receipt.artifacts] == [rule.name for rule in CONTRACT.artifacts]


def _with_owner(value: os.stat_result, uid: int, gid: int) -> SimpleNamespace:
    return SimpleNamespace(
        st_mode=value.st_mode,
        st_ino=value.st_ino,
        st_dev=value.st_dev,
        st_nlink=value.st_nlink,
        st_uid=uid,
        st_gid=gid,
        st_size=value.st_size,
        st_mtime_ns=value.st_mtime_ns,
        st_ctime_ns=value.st_ctime_ns,
    )


class VirtualOwnershipOps(publication.LinuxPublicationOps):
    def __init__(self, parent: Path, caller_uid: int, caller_gid: int) -> None:
        observed = parent.stat()
        self.owners = {(observed.st_dev, observed.st_ino): (caller_uid, caller_gid)}
        self.chowns: list[tuple[int, int]] = []

    def fchown(self, descriptor: int, uid: int, gid: int) -> None:
        observed = super().fstat(descriptor)
        self.owners[(observed.st_dev, observed.st_ino)] = (uid, gid)
        self.chowns.append((uid, gid))

    def fstat(self, descriptor: int):  # type: ignore[no-untyped-def]
        observed = super().fstat(descriptor)
        uid, gid = self.owners.get(
            (observed.st_dev, observed.st_ino),
            (observed.st_uid, observed.st_gid),
        )
        return _with_owner(observed, uid, gid)

    def stat(self, name: str, *, dir_fd: int):  # type: ignore[no-untyped-def]
        observed = super().stat(name, dir_fd=dir_fd)
        uid, gid = self.owners.get(
            (observed.st_dev, observed.st_ino),
            (observed.st_uid, observed.st_gid),
        )
        return _with_owner(observed, uid, gid)


def test_handoff_targets_a_distinct_ordinary_uid_and_gid(tmp_path: Path) -> None:
    original = make_request(tmp_path)
    caller_uid = os.getuid() + 1000
    caller_gid = os.getgid() + 1000
    request = replace(original, caller_uid=caller_uid, caller_gid=caller_gid)
    ops = VirtualOwnershipOps(request.parent, caller_uid, caller_gid)

    receipt = publish_request(request, ops=ops)

    assert receipt.caller_uid == caller_uid
    assert receipt.caller_gid == caller_gid
    assert ops.chowns.count((caller_uid, caller_gid)) == len(CONTRACT.artifacts) + 2


class EventOps(publication.LinuxPublicationOps):
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def write(self, descriptor: int, value: bytes | memoryview) -> int:
        self.events.append("ready-write")
        return super().write(descriptor, value)

    def fchown(self, descriptor: int, uid: int, gid: int) -> None:
        self.events.append("handoff")
        super().fchown(descriptor, uid, gid)

    def rename_noreplace(self, *arguments: object) -> None:
        self.events.append("rename-noreplace")
        super().rename_noreplace(*arguments)  # type: ignore[arg-type]


def test_ready_is_built_and_written_only_after_cleanup_attestation(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    events: list[str] = []

    publication.publish(
        request,
        attest_cleanup=lambda: events.append("cleanup") or complete_cleanup(),
        build_ready=lambda _cleanup, _digests: events.append("ready-build") or b'{"ready":true}\n',
        ops=EventOps(events),
        _private_uid=os.getuid(),
        _private_gid=os.getgid(),
    )

    assert events.index("cleanup") < events.index("ready-build")
    assert events.index("ready-build") < events.index("ready-write")
    assert events.index("ready-write") < events.index("handoff")
    assert events.index("handoff") < events.index("rename-noreplace")


@pytest.mark.parametrize(
    "mutation",
    ["missing", "extra", "wrong-mode", "empty", "oversize", "hardlink", "symlink", "fifo", "directory"],
)
def test_contract_rejects_inventory_type_link_mode_and_size_drift(
    tmp_path: Path,
    mutation: str,
) -> None:
    request = make_request(tmp_path)
    target = request.staging / CONTRACT.artifacts[0].name
    if mutation == "missing":
        target.unlink()
    elif mutation == "extra":
        extra = request.staging / "extra.json"
        extra.write_bytes(b"extra\n")
        os.chmod(extra, 0o600)
    elif mutation == "wrong-mode":
        os.chmod(target, 0o644)
    elif mutation == "empty":
        target.write_bytes(b"")
    elif mutation == "oversize":
        target.write_bytes(b"x" * (CONTRACT.artifacts[0].max_bytes + 1))
    elif mutation == "hardlink":
        os.link(target, tmp_path / "outside-link")
    else:
        target.unlink()
        if mutation == "symlink":
            target.symlink_to(tmp_path / "missing-target")
        elif mutation == "fifo":
            os.mkfifo(target, 0o600)
        else:
            target.mkdir(mode=0o700)

    with pytest.raises(publication.PublicationError):
        publish_request(request)

    assert request.staging.exists()
    assert not (request.parent / request.destination).exists()
    assert not (request.staging / CONTRACT.ready.name).exists()


@pytest.mark.parametrize(
    "marker",
    [
        CLIENT.encode(),
        UPSTREAM.encode(),
        b"bfbox.client.v1.",
        b"bfbox.upstream.v1.",
        CLIENT[-8:].encode(),
        UPSTREAM[-8:].encode(),
    ],
)
def test_every_retained_artifact_rejects_credentials_prefixes_and_suffixes(
    tmp_path: Path,
    marker: bytes,
) -> None:
    request = make_request(tmp_path)
    target = request.staging / CONTRACT.artifacts[-1].name
    target.write_bytes(b"before\n" + marker + b"\nafter\n")
    os.chmod(target, CONTRACT.artifacts[-1].source_mode)

    with pytest.raises(publication.PublicationError) as stopped:
        publish_request(request)

    assert marker.decode("ascii") not in str(stopped.value)
    assert not (request.parent / request.destination).exists()


def test_ready_bytes_receive_the_same_credential_scan(tmp_path: Path) -> None:
    request = make_request(tmp_path)

    with pytest.raises(publication.PublicationError):
        publish_request(request, ready=b'{"leak":"' + CLIENT[-8:].encode() + b'"}\n')

    assert request.staging.exists()
    assert not (request.staging / CONTRACT.ready.name).exists()
    assert not (request.parent / request.destination).exists()


def test_contract_total_cap_includes_ready_marker(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    artifact_bytes = sum((request.staging / rule.name).stat().st_size for rule in CONTRACT.artifacts)
    request = replace(request, contract=replace(CONTRACT, max_total_bytes=artifact_bytes))

    with pytest.raises(publication.PublicationError, match="total byte limit"):
        publish_request(request)

    assert not (request.staging / CONTRACT.ready.name).exists()
    assert not (request.parent / request.destination).exists()


@pytest.mark.parametrize("kind", ["source-parent-mode", "staging-symlink"])
def test_root_private_directory_contract_is_enforced(tmp_path: Path, kind: str) -> None:
    request = make_request(tmp_path)
    if kind == "source-parent-mode":
        os.chmod(request.staging.parent, 0o755)
    else:
        real = request.staging.with_name("real-staging")
        request.staging.rename(real)
        request.staging.symlink_to(real, target_is_directory=True)

    with pytest.raises(publication.PublicationError):
        publish_request(request)

    assert not (request.parent / request.destination).exists()


@pytest.mark.parametrize(
    "cleanup",
    [
        complete_cleanup(processes_stopped=False),
        complete_cleanup(kvm_acl_restored=False),
        complete_cleanup(residuals=("pid:42",)),
    ],
)
def test_incomplete_cleanup_never_builds_ready_or_publishes(
    tmp_path: Path,
    cleanup: publication.CleanupAttestation,
) -> None:
    request = make_request(tmp_path)
    built = False

    def build_ready(
        _cleanup: publication.CleanupAttestation,
        _digests: object,
    ) -> bytes:
        nonlocal built
        built = True
        return b"{}\n"

    with pytest.raises(publication.PublicationError, match="cleanup attestation"):
        publication.publish(
            request,
            attest_cleanup=lambda: cleanup,
            build_ready=build_ready,
            _private_uid=os.getuid(),
            _private_gid=os.getgid(),
        )

    assert built is False
    assert not (request.staging / CONTRACT.ready.name).exists()
    assert not (request.parent / request.destination).exists()


@pytest.mark.parametrize("mutator", ["attestor", "ready-builder"])
def test_controller_callbacks_cannot_mutate_an_already_scanned_artifact(
    tmp_path: Path,
    mutator: str,
) -> None:
    request = make_request(tmp_path)
    target = request.staging / CONTRACT.artifacts[0].name

    def mutate() -> None:
        target.write_bytes(CLIENT.encode("ascii"))
        os.chmod(target, CONTRACT.artifacts[0].source_mode)

    def attest() -> publication.CleanupAttestation:
        if mutator == "attestor":
            mutate()
        return complete_cleanup()

    def ready_builder(_cleanup: object, _digests: object) -> bytes:
        if mutator == "ready-builder":
            mutate()
        return b'{"ready":true}\n'

    with pytest.raises(publication.PublicationError):
        publication.publish(
            request,
            attest_cleanup=attest,
            build_ready=ready_builder,
            _private_uid=os.getuid(),
            _private_gid=os.getgid(),
        )

    assert not (request.staging / CONTRACT.ready.name).exists()
    assert not (request.parent / request.destination).exists()


def test_preexisting_empty_destination_is_never_replaced(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    destination = request.parent / request.destination
    destination.mkdir(mode=0o700)
    inode = destination.stat().st_ino

    with pytest.raises(publication.DestinationExists):
        publish_request(request)

    assert destination.stat().st_ino == inode
    assert list(destination.iterdir()) == []
    assert request.staging.exists()
    assert not (request.staging / CONTRACT.ready.name).exists()


class RaceDestinationOps(publication.LinuxPublicationOps):
    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        os.mkdir(destination_name, mode=0o700, dir_fd=destination_parent_fd)
        super().rename_noreplace(
            source_parent_fd,
            source_name,
            destination_parent_fd,
            destination_name,
        )


def test_destination_created_at_rename_loses_to_noreplace_without_fallback(tmp_path: Path) -> None:
    request = make_request(tmp_path)

    with pytest.raises(publication.DestinationExists):
        publish_request(request, ops=RaceDestinationOps())

    assert (request.parent / request.destination).is_dir()
    assert list((request.parent / request.destination).iterdir()) == []
    assert request.staging.exists()


class RenameErrorOps(publication.LinuxPublicationOps):
    def __init__(self, error: int) -> None:
        self.error = error

    def rename_noreplace(self, *_: object) -> None:
        raise OSError(self.error, os.strerror(self.error))


@pytest.mark.parametrize("error", [errno.ENOSYS, errno.EINVAL, errno.EXDEV, errno.EPERM, errno.EIO])
def test_rename_errors_fail_closed_without_replace_fallback(tmp_path: Path, error: int) -> None:
    request = make_request(tmp_path)
    expected = (
        publication.RenameNoReplaceUnavailable if error == errno.ENOSYS else publication.PublicationError
    )

    with pytest.raises(expected):
        publish_request(request, ops=RenameErrorOps(error))

    assert request.staging.exists()
    assert not (request.staging / CONTRACT.ready.name).exists()
    assert not (request.parent / request.destination).exists()


class RollbackResidualOps(RenameErrorOps):
    def __init__(self) -> None:
        super().__init__(errno.ENOSYS)
        self.fail_unlink = True

    def unlink(self, name: str, *, dir_fd: int) -> None:
        if self.fail_unlink:
            raise OSError(errno.EIO, "injected unlink failure")
        super().unlink(name, dir_fd=dir_fd)


def test_partial_rollback_returns_inode_bound_residual_that_can_retry(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    ops = RollbackResidualOps()

    with pytest.raises(publication.PublicationResidualError) as stopped:
        publish_request(request, ops=ops)

    residual = stopped.value.residual
    assert residual.phase == "rollback"
    assert (request.staging / CONTRACT.ready.name).exists()
    ops.fail_unlink = False
    residual.retry()

    assert residual.resolved is True
    assert request.staging.exists()
    assert not (request.staging / CONTRACT.ready.name).exists()


class FailInitialReadyStatOps(publication.LinuxPublicationOps):
    def __init__(self) -> None:
        self.ready_fd: int | None = None
        self.failed = False

    def open(
        self,
        path: str,
        flags: int,
        mode: int = publication.DEFAULT_FILE_MODE,
        *,
        dir_fd: int | None = None,
    ) -> int:
        descriptor = super().open(path, flags, mode, dir_fd=dir_fd)
        if path == "ready.json":
            self.ready_fd = descriptor
        return descriptor

    def fstat(self, descriptor: int):  # type: ignore[no-untyped-def]
        if descriptor == self.ready_fd and not self.failed:
            self.failed = True
            raise OSError(errno.EIO, "injected initial ready fstat failure")
        return super().fstat(descriptor)


def test_ready_identity_is_recovered_from_held_fd_during_rollback(tmp_path: Path) -> None:
    request = make_request(tmp_path)

    with pytest.raises(publication.PublicationError) as stopped:
        publish_request(request, ops=FailInitialReadyStatOps())

    assert not isinstance(stopped.value, publication.PublicationResidualError)
    assert request.staging.exists()
    assert not (request.staging / CONTRACT.ready.name).exists()


class FailPostUnlinkFsyncOps(RenameErrorOps):
    def __init__(self) -> None:
        super().__init__(errno.ENOSYS)
        self.unlinked_parent_fd: int | None = None
        self.failed = False

    def unlink(self, name: str, *, dir_fd: int) -> None:
        super().unlink(name, dir_fd=dir_fd)
        self.unlinked_parent_fd = dir_fd

    def fsync(self, descriptor: int) -> None:
        if descriptor == self.unlinked_parent_fd and not self.failed:
            self.failed = True
            raise OSError(errno.EIO, "injected post-unlink directory fsync failure")
        super().fsync(descriptor)


def test_ready_unlink_is_idempotent_after_directory_fsync_failure(tmp_path: Path) -> None:
    request = make_request(tmp_path)

    with pytest.raises(publication.PublicationResidualError) as stopped:
        publish_request(request, ops=FailPostUnlinkFsyncOps())

    assert not (request.staging / CONTRACT.ready.name).exists()
    stopped.value.residual.retry()
    assert stopped.value.residual.resolved is True


class PublishedFsyncOps(publication.LinuxPublicationOps):
    def __init__(self) -> None:
        self.destination_parent_fd: int | None = None
        self.published = False
        self.fail_once = True
        self.rename_calls = 0
        self.post_rename_fsyncs: list[int] = []

    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        self.rename_calls += 1
        self.destination_parent_fd = destination_parent_fd
        super().rename_noreplace(
            source_parent_fd,
            source_name,
            destination_parent_fd,
            destination_name,
        )
        self.published = True

    def fsync(self, descriptor: int) -> None:
        if self.published:
            self.post_rename_fsyncs.append(descriptor)
        if self.published and self.fail_once and descriptor == self.destination_parent_fd:
            self.fail_once = False
            raise OSError(errno.EIO, "injected parent fsync failure")
        super().fsync(descriptor)


def test_post_rename_fsync_failure_retries_without_second_rename(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    ops = PublishedFsyncOps()

    with pytest.raises(publication.PublicationResidualError) as stopped:
        publish_request(request, ops=ops)

    residual = stopped.value.residual
    assert residual.phase == "published-parent-unsynced"
    assert not request.staging.exists()
    assert (request.parent / request.destination).exists()
    residual.retry()

    assert residual.resolved is True
    assert ops.rename_calls == 1
    assert len(set(ops.post_rename_fsyncs)) == 2


class PublishedSourceFsyncOps(PublishedFsyncOps):
    def __init__(self) -> None:
        super().__init__()
        self.fail_once = False
        self.source_parent_fd: int | None = None
        self.fail_source_once = True

    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        self.source_parent_fd = source_parent_fd
        super().rename_noreplace(
            source_parent_fd,
            source_name,
            destination_parent_fd,
            destination_name,
        )

    def fsync(self, descriptor: int) -> None:
        if self.published and self.fail_source_once and descriptor == self.source_parent_fd:
            self.fail_source_once = False
            raise OSError(errno.EIO, "injected source-parent fsync failure")
        super().fsync(descriptor)


def test_post_rename_source_parent_fsync_failure_is_retryable(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    ops = PublishedSourceFsyncOps()

    with pytest.raises(publication.PublicationResidualError) as stopped:
        publish_request(request, ops=ops)

    assert stopped.value.residual.phase == "published-parent-unsynced"
    stopped.value.residual.retry()
    assert stopped.value.residual.resolved is True
    assert ops.rename_calls == 1


class SwapCallerParentOps(publication.LinuxPublicationOps):
    def __init__(self, parent: Path) -> None:
        self.parent = parent

    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        moved = self.parent.with_name(self.parent.name + "-moved")
        self.parent.rename(moved)
        self.parent.mkdir(mode=0o700)
        super().rename_noreplace(
            source_parent_fd,
            source_name,
            destination_parent_fd,
            destination_name,
        )


def test_destination_parent_path_swap_cannot_redirect_retained_dirfd(tmp_path: Path) -> None:
    request = make_request(tmp_path)
    moved = request.parent.with_name(request.parent.name + "-moved")

    publish_request(request, ops=SwapCallerParentOps(request.parent))

    assert not (request.parent / request.destination).exists()
    assert (moved / request.destination / "ready.json").is_file()
    assert list(request.parent.iterdir()) == []


class SwapSourceOps(publication.LinuxPublicationOps):
    def rename_noreplace(
        self,
        source_parent_fd: int,
        source_name: str,
        destination_parent_fd: int,
        destination_name: str,
    ) -> None:
        os.rename(
            source_name,
            "moved-staging",
            src_dir_fd=source_parent_fd,
            dst_dir_fd=source_parent_fd,
        )
        os.mkdir(source_name, mode=0o700, dir_fd=source_parent_fd)
        swapped = os.open(source_name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=source_parent_fd)
        try:
            marker = os.open(
                "attacker-marker",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
                dir_fd=swapped,
            )
            os.close(marker)
        finally:
            os.close(swapped)
        raise OSError(errno.EIO, "injected source swap")


def test_rollback_never_unlinks_an_attacker_swapped_source_path(tmp_path: Path) -> None:
    request = make_request(tmp_path)

    with pytest.raises(publication.PublicationResidualError) as stopped:
        publish_request(request, ops=SwapSourceOps())

    attacker = request.staging
    moved = request.staging.with_name("moved-staging")
    assert (attacker / "attacker-marker").is_file()
    assert (moved / "ready.json").is_file()
    (attacker / "attacker-marker").unlink()
    attacker.rmdir()
    moved.rename(request.staging)
    stopped.value.residual.retry()

    assert request.staging.exists()
    assert not (request.staging / "ready.json").exists()


def test_request_and_contract_reject_nonplain_or_insecure_inputs(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        publication.PublicationContract(
            version="BAD VERSION",
            artifacts=CONTRACT.artifacts,
            ready=CONTRACT.ready,
            max_total_bytes=CONTRACT.max_total_bytes,
        )
    with pytest.raises(ValueError):
        publication.ArtifactRule("bad/name", 10)
    with pytest.raises(ValueError):
        publication.ArtifactRule("bad.json", 10, published_mode=0o666)
    request = make_request(tmp_path)
    with pytest.raises(ValueError):
        replace(request, destination="../proof")
