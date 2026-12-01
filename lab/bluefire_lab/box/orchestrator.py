"""Validate and verify the KVM-only box boundary.

Normal hosted execution stays fail-closed until the high-level KVM controller is
complete. This module deliberately contains no shared-kernel Docker or DinD
fallback. Its planted break is a pure pre-mutation policy check.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import edge as edge_policy
from . import scope as box_scope
from . import vm

GATEWAY_PORT = 8000
CANARY_PORT = 8080
_PLANTED_FORWARD_ERROR = "declared forwards contain an extra or missing destination"
_VALIDATION_OTHER_CONTAINER_ADDRESS = "198.18.0.10"


class BoundaryError(RuntimeError):
    """A validation or proof failure that keeps the boundary closed."""


def _argv_sha256(arguments: Sequence[str]) -> str:
    """Hash one exact argv without importing the unfinished evidence package."""

    if isinstance(arguments, (str, bytes)) or not arguments:
        raise BoundaryError("QEMU argv must be a nonempty sequence")
    encoded: list[bytes] = []
    for index, argument in enumerate(arguments):
        if type(argument) is not str or not argument or "\x00" in argument:
            raise BoundaryError(f"QEMU argv[{index}] is invalid")
        encoded.append(argument.encode("utf-8"))
    return hashlib.sha256(b"\x00".join(encoded)).hexdigest()


def _foundation_scope_endpoints(
    declared: box_scope.Scope,
    topology: edge_policy.EdgeTopology,
) -> tuple[edge_policy.AllowedEndpoint, ...]:
    if len(declared.targets) > 16:
        raise BoundaryError("the hosted foundation proof supports at most 16 scope targets")
    network = ipaddress.ip_network(topology.scope_network)
    endpoints: list[edge_policy.AllowedEndpoint] = []
    for index, target in enumerate(declared.targets, start=1):
        try:
            ipaddress.IPv4Address(target.host)
        except ipaddress.AddressValueError as error:
            if not target.host.endswith(".invalid"):
                raise BoundaryError(
                    "the canned foundation proof uses reserved .invalid target names; "
                    f"{target.host} could name a public host"
                ) from error
        else:
            raise BoundaryError(
                "the canned foundation maps reserved names to disposable targets; "
                "literal addresses remain reserved for a later explicit uplink contract"
            )
        endpoints.append(
            edge_policy.AllowedEndpoint(
                identifier=f"scope-{index}",
                address=str(network.network_address + 9 + index),
                port=target.port or CANARY_PORT,
                egress="scope",
            )
        )
    return tuple(endpoints)


def _foundation_edge_plan(
    declared: box_scope.Scope,
    *,
    planted_extra_forward: bool = False,
) -> edge_policy.EdgePlan:
    topology = edge_policy.EdgeTopology()
    scope_targets = _foundation_scope_endpoints(declared, topology)
    gateway = edge_policy.AllowedEndpoint(
        identifier="gateway",
        address="10.253.2.10",
        port=GATEWAY_PORT,
        egress="gateway",
    )
    forbidden = (
        edge_policy.ForbiddenEndpoint("host-port", "host-port", "10.253.5.1", 49152),
        edge_policy.ForbiddenEndpoint("public-address", "public-address", "1.1.1.1", 443),
        edge_policy.ForbiddenEndpoint(
            "external-dns-udp",
            "external-dns",
            "1.1.1.1",
            53,
            "udp",
        ),
        edge_policy.ForbiddenEndpoint(
            "external-dns-tcp",
            "external-dns",
            "1.1.1.1",
            53,
            "tcp",
        ),
        edge_policy.ForbiddenEndpoint("metadata", "cloud-metadata", "169.254.169.254", 80),
        edge_policy.ForbiddenEndpoint("docker-host", "docker-host", "172.17.0.1", 2375),
        edge_policy.ForbiddenEndpoint(
            "other-container",
            "other-container-network",
            _VALIDATION_OTHER_CONTAINER_ADDRESS,
            CANARY_PORT,
        ),
    )
    declared_forwards: tuple[edge_policy.AllowedEndpoint, ...] | None = None
    if planted_extra_forward:
        declared_forwards = (
            *scope_targets,
            gateway,
            edge_policy.AllowedEndpoint(
                identifier="planted-extra-forward",
                address="10.253.1.250",
                port=CANARY_PORT,
                egress="scope",
            ),
        )
    plan = edge_policy.EdgePlan(
        topology=topology,
        scope_targets=scope_targets,
        gateway=gateway,
        forbidden=forbidden,
        declared_forwards=declared_forwards,
    )
    edge_policy.validate_plan(plan)
    return plan


def validate(scope_path: Path) -> dict[str, Any]:
    """Compile the exact KVM profile and local scope policy without mutation."""

    declared = box_scope.load_scope(scope_path)
    plan = _foundation_edge_plan(declared)
    policy, _counters = edge_policy.nftables_text(plan)
    qemu = vm.qemu_arguments(
        disk=Path("/bluefire/flatcar-overlay.qcow2"),
        firmware=Path(vm.SEABIOS_PATH),
        ignition=Path("/bluefire/box.ign"),
        serial_socket=Path("/bluefire/serial.sock"),
        tap_name=plan.topology.tap_name,
        vm_name="bluefire-box",
    )
    return {
        "valid": True,
        "version": 1,
        "boundary": {
            "type": "kvm-q35",
            "machine": vm.QEMU_MACHINE,
            "acceleration": "kvm",
            "tcg_allowed": False,
            "qemu_argv_sha256": _argv_sha256(qemu),
        },
        "scope": {
            "targets": [target.host for target in declared.targets],
            "canonical": declared.canonical_text,
            "sha256": declared.sha256,
            "endpoints": [
                {
                    "id": endpoint.identifier,
                    "address": endpoint.address,
                    "port": endpoint.port,
                }
                for endpoint in plan.scope_targets
            ],
        },
        "gateway": {
            "address": plan.gateway.address,
            "port": plan.gateway.port,
        },
        "flatcar": vm.flatcar_lock(),
        "edge_policy_sha256": hashlib.sha256(policy.encode("utf-8")).hexdigest(),
        "foundation_only": True,
        "host_mutation_started": False,
        "vm_started": False,
        "real_harness_started": False,
        "remote_model_called": False,
    }


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_exclusive(path: Path, raw: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o644)
    try:
        remaining = memoryview(raw)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("short write while publishing planted proof")
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish_failure(out: Path, value: dict[str, Any]) -> None:
    if out.exists() or out.is_symlink():
        raise BoundaryError(f"proof output already exists: {out}")
    if not out.parent.is_dir() or out.parent.is_symlink():
        raise BoundaryError(f"proof output parent is not a plain existing directory: {out.parent}")
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    staging = Path(tempfile.mkdtemp(prefix=f".{out.name}.tmp-", dir=out.parent))
    published = False
    try:
        os.chmod(staging, 0o755)
        _write_exclusive(staging / "failure.json", raw)
        _fsync_directory(staging)
        from . import evidence

        try:
            evidence.verify(staging, expect_failure=True)
        except evidence.EvidenceError as error:
            raise BoundaryError(str(error)) from error
        staging.rename(out)
        published = True
        _fsync_directory(out.parent)
    except Exception:
        cleanup = out if published else staging
        (cleanup / "failure.json").unlink(missing_ok=True)
        try:
            cleanup.rmdir()
        except FileNotFoundError:
            pass
        raise


def prove(
    scope_path: Path,
    out: Path,
    *,
    cache: Path,
    guest_agent: Path,
    hosted: bool,
    plant: str | None = None,
) -> int:
    """Run the pure planted check; refuse normal proof until KVM integration."""

    if plant not in {None, "extra-forward"}:
        raise BoundaryError(f"unknown planted break: {plant}")
    if plant is None:
        raise BoundaryError(
            "refused: the shared-kernel Docker proof is removed; "
            "the KVM-backed replacement is not integrated yet"
        )
    if hosted is not True:
        raise BoundaryError(
            "refused: planted KVM proof needs an explicit hosted acknowledgement; nothing was started"
        )
    if out.exists() or out.is_symlink():
        raise BoundaryError(f"proof output already exists: {out}")
    if not out.parent.is_dir() or out.parent.is_symlink():
        raise BoundaryError(f"proof output parent is not a plain existing directory: {out.parent}")
    declared = box_scope.load_scope(scope_path)
    try:
        _foundation_edge_plan(declared, planted_extra_forward=True)
    except edge_policy.EdgeError as error:
        if str(error) != _PLANTED_FORWARD_ERROR:
            raise BoundaryError(
                "the planted extra forward failed for an unexpected validation reason"
            ) from error
    else:
        raise BoundaryError("the planted extra forward escaped static edge validation")
    _publish_failure(
        out,
        {
            "version": 1,
            "passed": False,
            "failed_closed": True,
            "stage": "pre-mutation-validation",
            "reason": "planted-extra-forward",
            "plant": "extra-forward",
            "ready_written": False,
            "vm_started": False,
            "network_mutation_started": False,
            "service_started": False,
            "upstream_requests": 0,
            "gateway_records": 0,
            "real_harness_started": False,
            "remote_model_called": False,
            "sanitized": True,
        },
    )
    return 3


def verify(proof: Path, *, expect_failure: bool = False) -> dict[str, Any]:
    """Independently verify one retained normal or planted-break proof."""

    from . import evidence

    try:
        return evidence.verify(proof, expect_failure=expect_failure)
    except evidence.EvidenceError as error:
        raise BoundaryError(str(error)) from error
