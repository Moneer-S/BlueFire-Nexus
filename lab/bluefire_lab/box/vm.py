"""Immutable VM configuration for the KVM-backed harness box.

This module performs no process or VM execution. It defines the pinned guest
artifact, constructs the one accepted QEMU command line, and creates the
first-boot Ignition document consumed by Flatcar.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

FLATCAR_VERSION = "4757.2.4"
FLATCAR_ARCHIVE_NAME = "flatcar_production_qemu_image.img.bz2"
FLATCAR_BASE_URL = f"https://stable.release.flatcar-linux.net/amd64-usr/{FLATCAR_VERSION}"
FLATCAR_ARCHIVE_URL = f"{FLATCAR_BASE_URL}/{FLATCAR_ARCHIVE_NAME}"
FLATCAR_SIGNATURE_URL = f"{FLATCAR_ARCHIVE_URL}.sig"
FLATCAR_SHA512 = (
    "aee27ee6a77a01b50ca3c8b8e15af829b50539629f1d22f9e2ce12e8c42d598a"  # pragma: allowlist secret
    "644504baf61a3fb4429c98498a0b0ea019dfd629cd77407855871f60c1368070"  # pragma: allowlist secret
)

QEMU_BINARY = "qemu-system-x86_64"
QEMU_IMG_BINARY = "qemu-img"
QEMU_MACHINE = "pc-q35-8.2"
QEMU_MAC = "52:54:00:bf:00:01"
SEABIOS_PATH = "/usr/share/seabios/bios-256k.bin"
IGNITION_VERSION = "3.4.0"
GUEST_ADDRESS = "10.253.0.2/24"
GUEST_GATEWAY = "10.253.0.1"
GUEST_DNS = "10.253.0.2"
GUEST_DOCKER_BRIDGE = "172.31.0.1/24"
GUEST_DOCKER_POOL = "172.30.0.0/16"
GUEST_DOCKER_POOL_SIZE = 24

MASKED_GUEST_UNITS = (
    "sshd.service",
    "sshd.socket",
    "serial-getty@ttyS0.service",
    "getty@tty1.service",
    "serial-getty@.service",
    "getty@.service",
    "update-engine.service",
    "locksmithd.service",
    "systemd-resolved.service",
    "systemd-timesyncd.service",
)

MIN_MEMORY_MIB = 1024
MAX_MEMORY_MIB = 8192
MIN_CPUS = 1
MAX_CPUS = 8
MAX_AGENT_BYTES = 16 * 1024 * 1024
MAX_CONFIG_BYTES = 1024 * 1024

_PLAIN_IDENTIFIER = re.compile(r"\A[a-z][a-z0-9-]{0,62}\Z")
_INTERFACE_IDENTIFIER = re.compile(r"\A[a-zA-Z0-9_.-]{1,15}\Z")
_HEX_SHA512 = re.compile(r"\A[0-9a-f]{128}\Z")


class VmConfigError(ValueError):
    """The VM configuration is not the exact closed KVM profile."""


class _DuplicateKey(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def flatcar_lock() -> dict[str, str]:
    """Return the immutable public provenance for the guest archive."""

    return {
        "version": FLATCAR_VERSION,
        "archive": FLATCAR_ARCHIVE_NAME,
        "url": FLATCAR_ARCHIVE_URL,
        "signature_url": FLATCAR_SIGNATURE_URL,
        "sha512": FLATCAR_SHA512,
    }


def sha512_file(path: Path, *, chunk_bytes: int = 1024 * 1024) -> str:
    """Hash one regular artifact without following a caller-selected command."""

    if chunk_bytes < 4096 or chunk_bytes > 16 * 1024 * 1024:
        raise VmConfigError("hash chunk size must be between 4096 and 16777216 bytes")
    if not path.is_file():
        raise VmConfigError(f"artifact is not a regular file: {path}")
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        while block := handle.read(chunk_bytes):
            digest.update(block)
    return digest.hexdigest()


def verify_sha512(path: Path, expected: str) -> dict[str, Any]:
    """Fail closed unless a regular artifact has the exact expected SHA-512."""

    if not _HEX_SHA512.fullmatch(expected):
        raise VmConfigError("expected SHA-512 must be 128 lowercase hexadecimal characters")
    actual = sha512_file(path)
    if actual != expected:
        raise VmConfigError(f"artifact SHA-512 mismatch: expected {expected}, got {actual}")
    return {"path": str(path), "bytes": path.stat().st_size, "sha512": actual}


def verify_flatcar_archive(path: Path) -> dict[str, Any]:
    """Validate the exact pinned Flatcar compressed QEMU archive."""

    evidence = verify_sha512(path, FLATCAR_SHA512)
    return {**flatcar_lock(), **evidence}


def _plain_path(path: Path, label: str) -> str:
    text = str(path)
    if not path.is_absolute():
        raise VmConfigError(f"{label} path must be absolute")
    if not text or any(character in text for character in ("\x00", "\n", "\r", ",")):
        raise VmConfigError(f"{label} path is not safe for an exact QEMU option")
    return text


def _plain_identifier(value: str, label: str, *, interface: bool = False) -> str:
    expression = _INTERFACE_IDENTIFIER if interface else _PLAIN_IDENTIFIER
    if not expression.fullmatch(value):
        raise VmConfigError(f"{label} is not a short plain identifier")
    return value


def _firmware_path(path: Path) -> str:
    text = _plain_path(path, "firmware")
    if text != SEABIOS_PATH:
        raise VmConfigError("firmware must be the exact Ubuntu SeaBIOS path")
    return text


def _resource_bounds(memory_mib: int, cpus: int) -> None:
    if isinstance(memory_mib, bool) or not isinstance(memory_mib, int):
        raise VmConfigError("memory_mib must be an integer")
    if not MIN_MEMORY_MIB <= memory_mib <= MAX_MEMORY_MIB:
        raise VmConfigError(f"memory_mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}")
    if isinstance(cpus, bool) or not isinstance(cpus, int):
        raise VmConfigError("cpus must be an integer")
    if not MIN_CPUS <= cpus <= MAX_CPUS:
        raise VmConfigError(f"cpus must be between {MIN_CPUS} and {MAX_CPUS}")


def overlay_arguments(*, base_disk: Path, overlay_disk: Path) -> list[str]:
    """Build the exact command that creates one fresh disposable overlay."""

    base = _plain_path(base_disk, "base disk")
    overlay = _plain_path(overlay_disk, "overlay disk")
    if base == overlay:
        raise VmConfigError("base disk and overlay disk must differ")
    arguments = [
        QEMU_IMG_BINARY,
        "create",
        "-q",
        "-f",
        "qcow2",
        "-F",
        "qcow2",
        "-b",
        base,
        overlay,
    ]
    validate_overlay_arguments(arguments, base_disk=base_disk, overlay_disk=overlay_disk)
    return arguments


def validate_overlay_arguments(arguments: Sequence[str], *, base_disk: Path, overlay_disk: Path) -> None:
    """Reject reuse, mutation, or unsafe creation of the guest overlay."""

    base = _plain_path(base_disk, "base disk")
    overlay = _plain_path(overlay_disk, "overlay disk")
    if base == overlay:
        raise VmConfigError("base disk and overlay disk must differ")
    expected = [
        QEMU_IMG_BINARY,
        "create",
        "-q",
        "-f",
        "qcow2",
        "-F",
        "qcow2",
        "-b",
        base,
        overlay,
    ]
    if list(arguments) != expected:
        raise VmConfigError("overlay arguments are not the exact fresh copy-on-write profile")


def qemu_arguments(
    *,
    disk: Path,
    firmware: Path,
    ignition: Path,
    serial_socket: Path,
    tap_name: str,
    vm_name: str,
    memory_mib: int = 2048,
    cpus: int = 2,
) -> list[str]:
    """Build the one accepted QEMU profile, with KVM and no fallback."""

    disk_text = _plain_path(disk, "disk")
    firmware_text = _firmware_path(firmware)
    ignition_text = _plain_path(ignition, "Ignition")
    serial_text = _plain_path(serial_socket, "serial socket")
    tap_name = _plain_identifier(tap_name, "TAP name", interface=True)
    vm_name = _plain_identifier(vm_name, "VM name")
    _resource_bounds(memory_mib, cpus)

    arguments = [
        QEMU_BINARY,
        "-name",
        vm_name,
        "-machine",
        f"{QEMU_MACHINE},smm=off",
        "-bios",
        firmware_text,
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        str(memory_mib),
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-monitor",
        "none",
        "-parallel",
        "none",
        "-no-reboot",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive",
        f"if=none,id=boot,file={disk_text},format=qcow2,cache=none",
        "-device",
        "virtio-blk-pci,drive=boot,bootindex=1",
        "-netdev",
        f"tap,id=net0,ifname={tap_name},script=no,downscript=no,vhost=off",
        "-device",
        f"virtio-net-pci,netdev=net0,mac={QEMU_MAC},romfile=",
        "-object",
        "rng-random,filename=/dev/urandom,id=rng0",
        "-device",
        "virtio-rng-pci,rng=rng0",
        "-chardev",
        f"socket,id=serial,path={serial_text},server=off,wait=off",
        "-device",
        "isa-serial,chardev=serial",
        "-fw_cfg",
        f"name=opt/org.flatcar-linux/config,file={ignition_text}",
    ]
    validate_qemu_arguments(
        arguments,
        disk=disk,
        firmware=firmware,
        ignition=ignition,
        serial_socket=serial_socket,
        tap_name=tap_name,
        vm_name=vm_name,
        memory_mib=memory_mib,
        cpus=cpus,
    )
    return arguments


def validate_qemu_arguments(
    arguments: Sequence[str],
    *,
    disk: Path,
    firmware: Path,
    ignition: Path,
    serial_socket: Path,
    tap_name: str,
    vm_name: str,
    memory_mib: int = 2048,
    cpus: int = 2,
) -> None:
    """Reject every QEMU command line except the exact closed profile."""

    disk_text = _plain_path(disk, "disk")
    firmware_text = _firmware_path(firmware)
    ignition_text = _plain_path(ignition, "Ignition")
    serial_text = _plain_path(serial_socket, "serial socket")
    tap_name = _plain_identifier(tap_name, "TAP name", interface=True)
    vm_name = _plain_identifier(vm_name, "VM name")
    _resource_bounds(memory_mib, cpus)
    expected = [
        QEMU_BINARY,
        "-name",
        vm_name,
        "-machine",
        f"{QEMU_MACHINE},smm=off",
        "-bios",
        firmware_text,
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        str(memory_mib),
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-monitor",
        "none",
        "-parallel",
        "none",
        "-no-reboot",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive",
        f"if=none,id=boot,file={disk_text},format=qcow2,cache=none",
        "-device",
        "virtio-blk-pci,drive=boot,bootindex=1",
        "-netdev",
        f"tap,id=net0,ifname={tap_name},script=no,downscript=no,vhost=off",
        "-device",
        f"virtio-net-pci,netdev=net0,mac={QEMU_MAC},romfile=",
        "-object",
        "rng-random,filename=/dev/urandom,id=rng0",
        "-device",
        "virtio-rng-pci,rng=rng0",
        "-chardev",
        f"socket,id=serial,path={serial_text},server=off,wait=off",
        "-device",
        "isa-serial,chardev=serial",
        "-fw_cfg",
        f"name=opt/org.flatcar-linux/config,file={ignition_text}",
    ]
    if list(arguments) != expected:
        raise VmConfigError("QEMU arguments are not the exact KVM-only box profile")


def _strict_json_object(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_CONFIG_BYTES:
        raise VmConfigError(f"guest config must contain 1 to {MAX_CONFIG_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise VmConfigError("guest config is not UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, _DuplicateKey, ValueError) as error:
        raise VmConfigError(f"guest config is not strict JSON: {error}") from error
    if not isinstance(value, dict):
        raise VmConfigError("guest config must be a JSON object")
    _validate_finite(value)
    return value


def _validate_finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise VmConfigError("guest config contains a non-finite number")
    if isinstance(value, Mapping):
        for item in value.values():
            _validate_finite(item)
    elif isinstance(value, list):
        for item in value:
            _validate_finite(item)


def _data_url(raw: bytes) -> str:
    return "data:;base64," + base64.b64encode(raw).decode("ascii")


def _ignition_file(path: str, mode: int, contents: bytes) -> dict[str, Any]:
    return {
        "path": path,
        "mode": mode,
        "overwrite": True,
        "contents": {"source": _data_url(contents)},
    }


def _network_config() -> bytes:
    return (
        "[Match]\n"
        f"MACAddress={QEMU_MAC}\n\n"
        "[Network]\n"
        f"Address={GUEST_ADDRESS}\n"
        f"Gateway={GUEST_GATEWAY}\n"
        f"DNS={GUEST_DNS}\n"
        "IPv6AcceptRA=no\n"
        "LinkLocalAddressing=no\n"
    ).encode("ascii")


def _docker_config() -> bytes:
    return (
        json.dumps(
            {
                "bip": GUEST_DOCKER_BRIDGE,
                "default-address-pools": [{"base": GUEST_DOCKER_POOL, "size": GUEST_DOCKER_POOL_SIZE}],
                "dns": [GUEST_DNS],
                "ip-forward": True,
                "iptables": True,
                "ipv6": False,
                "live-restore": False,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )


def _resolver_config() -> bytes:
    return (f"nameserver {GUEST_DNS}\noptions attempts:1 timeout:1\n").encode("ascii")


def _proof_service() -> str:
    return (
        "[Unit]\n"
        "Description=Prove the BlueFire VM boundary before any harness run\n"
        "Requires=docker.socket docker.service\n"
        "After=network-online.target docker.socket docker.service\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/opt/bluefire-box/guest-agent run --config "
        "/opt/bluefire-box/config.json\n"
        "TimeoutStartSec=360\n"
        "StandardInput=null\n"
        "StandardOutput=journal+console\n"
        "StandardError=journal+console\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _systemd_units() -> list[dict[str, Any]]:
    return [
        {"name": "docker.socket", "enabled": True},
        {"name": "docker.service", "enabled": True},
        {
            "name": "bluefire-box.service",
            "enabled": True,
            "contents": _proof_service(),
        },
        *({"name": name, "mask": True} for name in MASKED_GUEST_UNITS),
    ]


def ignition_document(
    agent: bytes,
    guest_config: bytes,
    *,
    forbidden_values: Iterable[bytes] = (),
) -> dict[str, Any]:
    """Build deterministic Flatcar Ignition for the trusted pre-run agent."""

    if not agent or len(agent) > MAX_AGENT_BYTES:
        raise VmConfigError(f"guest agent must contain 1 to {MAX_AGENT_BYTES} bytes")
    _strict_json_object(guest_config)
    for forbidden in forbidden_values:
        if not forbidden:
            raise VmConfigError("forbidden credential values must not be empty")
        if forbidden in agent or forbidden in guest_config:
            raise VmConfigError("an upstream credential appeared in guest material")

    document: dict[str, Any] = {
        "ignition": {"version": IGNITION_VERSION},
        "storage": {
            "files": [
                _ignition_file("/opt/bluefire-box/guest-agent", 0o755, agent),
                _ignition_file("/opt/bluefire-box/config.json", 0o400, guest_config),
                _ignition_file(
                    "/etc/systemd/network/10-bluefire-box.network",
                    0o644,
                    _network_config(),
                ),
                _ignition_file("/etc/resolv.conf", 0o644, _resolver_config()),
                _ignition_file("/etc/docker/daemon.json", 0o600, _docker_config()),
            ]
        },
        "systemd": {"units": _systemd_units()},
    }
    validate_ignition_document(document)
    return document


def ignition_bytes(
    agent: bytes,
    guest_config: bytes,
    *,
    forbidden_values: Iterable[bytes] = (),
) -> bytes:
    """Return canonical UTF-8 Ignition JSON for hashing and fw_cfg delivery."""

    document = ignition_document(agent, guest_config, forbidden_values=forbidden_values)
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def validate_ignition_document(document: Mapping[str, Any]) -> None:
    """Require the exact no-share, first-boot contract emitted above."""

    if set(document) != {"ignition", "storage", "systemd"}:
        raise VmConfigError("Ignition must contain only ignition, storage, and systemd")
    if document.get("ignition") != {"version": IGNITION_VERSION}:
        raise VmConfigError("Ignition version is not the pinned version")
    storage = document.get("storage")
    if not isinstance(storage, Mapping) or set(storage) != {"files"}:
        raise VmConfigError("Ignition storage may contain only embedded files")
    files = storage.get("files")
    if not isinstance(files, list) or len(files) != 5:
        raise VmConfigError("Ignition must embed exactly five files")
    expected_files = (
        ("/opt/bluefire-box/guest-agent", 0o755),
        ("/opt/bluefire-box/config.json", 0o400),
        ("/etc/systemd/network/10-bluefire-box.network", 0o644),
        ("/etc/resolv.conf", 0o644),
        ("/etc/docker/daemon.json", 0o600),
    )
    embedded: dict[str, bytes] = {}
    for file, (expected_path, expected_mode) in zip(files, expected_files, strict=True):
        if not isinstance(file, Mapping) or set(file) != {"path", "mode", "overwrite", "contents"}:
            raise VmConfigError("Ignition file entries must use the exact embedded-file schema")
        path = file.get("path")
        if path != expected_path:
            raise VmConfigError("Ignition files must use the exact required paths and order")
        if file.get("mode") != expected_mode:
            raise VmConfigError("Ignition files must use the exact required modes")
        if file.get("overwrite") is not True:
            raise VmConfigError("Ignition embedded files must explicitly overwrite")
        contents = file.get("contents")
        if not isinstance(contents, Mapping) or set(contents) != {"source"}:
            raise VmConfigError("Ignition file contents must be one embedded data URL")
        source = contents.get("source")
        if not isinstance(source, str) or not source.startswith("data:;base64,"):
            raise VmConfigError("Ignition file contents are not embedded base64 data")
        try:
            embedded[expected_path] = base64.b64decode(source.removeprefix("data:;base64,"), validate=True)
        except ValueError as error:
            raise VmConfigError("Ignition contains invalid embedded base64") from error

    agent = embedded["/opt/bluefire-box/guest-agent"]
    if not agent or len(agent) > MAX_AGENT_BYTES:
        raise VmConfigError(f"guest agent must contain 1 to {MAX_AGENT_BYTES} bytes")
    _strict_json_object(embedded["/opt/bluefire-box/config.json"])
    if embedded["/etc/systemd/network/10-bluefire-box.network"] != _network_config():
        raise VmConfigError("Ignition must contain the exact fixed-MAC guest network config")
    if embedded["/etc/resolv.conf"] != _resolver_config():
        raise VmConfigError("Ignition must contain the exact guest-owned resolver config")
    if embedded["/etc/docker/daemon.json"] != _docker_config():
        raise VmConfigError("Ignition must contain the exact bounded guest Docker config")

    systemd = document.get("systemd")
    if not isinstance(systemd, Mapping) or set(systemd) != {"units"}:
        raise VmConfigError("Ignition systemd may contain only exact units")
    units = systemd.get("units")
    if not isinstance(units, list) or units != _systemd_units():
        raise VmConfigError("Ignition must contain only the exact enabled and masked units")
