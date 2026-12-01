from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from bluefire_lab.box import vm


def _paths(tmp_path: Path) -> dict[str, object]:
    return {
        "disk": tmp_path / "guest.qcow2",
        "firmware": Path("/usr/share/seabios/bios-256k.bin"),
        "ignition": tmp_path / "guest.ign",
        "serial_socket": tmp_path / "serial.sock",
        "tap_name": "bftap0",
        "vm_name": "bluefire-box",
    }


def _embedded(document: dict[str, object], path: str) -> bytes:
    storage = document["storage"]
    assert isinstance(storage, dict)
    files = storage["files"]
    assert isinstance(files, list)
    entry = next(item for item in files if item["path"] == path)
    source = entry["contents"]["source"]
    return base64.b64decode(source.removeprefix("data:;base64,"), validate=True)


def _replace_embedded(document: dict[str, object], path: str, contents: bytes) -> None:
    storage = document["storage"]
    assert isinstance(storage, dict)
    files = storage["files"]
    assert isinstance(files, list)
    entry = next(item for item in files if item["path"] == path)
    entry["contents"]["source"] = "data:;base64," + base64.b64encode(contents).decode()


def test_flatcar_lock_is_versioned_and_never_tracks_current() -> None:
    lock = vm.flatcar_lock()

    assert lock == {
        "version": "4757.2.4",
        "archive": "flatcar_production_qemu_image.img.bz2",
        "url": (
            "https://stable.release.flatcar-linux.net/amd64-usr/4757.2.4/"
            "flatcar_production_qemu_image.img.bz2"
        ),
        "signature_url": (
            "https://stable.release.flatcar-linux.net/amd64-usr/4757.2.4/"
            "flatcar_production_qemu_image.img.bz2.sig"
        ),
        "sha512": (
            "aee27ee6a77a01b50ca3c8b8e15af829b50539629f1d22f9e2ce12e8c42d598a"  # pragma: allowlist secret
            "644504baf61a3fb4429c98498a0b0ea019dfd629cd77407855871f60c1368070"  # pragma: allowlist secret
        ),
    }
    assert "/current/" not in lock["url"]


def test_artifact_hash_validation_is_exact(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"pinned guest artifact")
    expected = hashlib.sha512(artifact.read_bytes()).hexdigest()

    evidence = vm.verify_sha512(artifact, expected)

    assert evidence == {"path": str(artifact), "bytes": 21, "sha512": expected}
    with pytest.raises(vm.VmConfigError, match="mismatch"):
        vm.verify_sha512(artifact, "0" * 128)
    with pytest.raises(vm.VmConfigError, match="128 lowercase"):
        vm.verify_sha512(artifact, "ABC")


def test_qemu_profile_requires_kvm_and_only_minimal_devices(tmp_path: Path) -> None:
    arguments = vm.qemu_arguments(**_paths(tmp_path))
    joined = " ".join(arguments)

    assert arguments[0] == "qemu-system-x86_64"
    assert arguments[arguments.index("-machine") + 1] == "pc-q35-8.2,smm=off"
    assert arguments[arguments.index("-bios") + 1] == "/usr/share/seabios/bios-256k.bin"
    assert arguments[arguments.index("-accel") + 1] == "kvm"
    assert "tcg" not in joined.lower()
    assert "-nodefaults" in arguments
    assert "-no-user-config" in arguments
    assert arguments[arguments.index("-monitor") + 1] == "none"
    assert arguments[arguments.index("-display") + 1] == "none"
    assert arguments[arguments.index("-parallel") + 1] == "none"
    assert "vhost=off" in arguments[arguments.index("-netdev") + 1]
    assert "script=no" in arguments[arguments.index("-netdev") + 1]
    assert "virtio-blk-pci" in arguments[arguments.index("-device") + 1]
    assert f"virtio-net-pci,netdev=net0,mac={vm.QEMU_MAC},romfile=" in arguments
    assert arguments[arguments.index("-chardev") + 1] == (
        f"socket,id=serial,path={tmp_path / 'serial.sock'},server=off,wait=off"
    )
    assert arguments[-4:-2] == ["-device", "isa-serial,chardev=serial"]
    assert arguments.count("-chardev") == 1
    for forbidden in (
        "hostfwd",
        "guestfwd",
        "-qmp",
        "virtio-9p",
        "virtfs",
        "vsock",
        "usb",
        "server=on",
        "https://",
        "nbd:",
        "rbd:",
        "-option-rom",
    ):
        assert forbidden not in joined.lower()
    assert "-serial" not in arguments


@pytest.mark.parametrize(
    ("flag", "replacement"),
    [
        ("-machine", "pc"),
        ("-bios", "https://attacker.invalid/firmware.bin"),
        ("-accel", "tcg"),
        ("-parallel", "stdio"),
        ("-chardev", "socket,id=serial,path=/tmp/serial.sock,server=on,wait=off"),
        ("-sandbox", "on,obsolete=allow,elevateprivileges=allow,spawn=allow,resourcecontrol=allow"),
    ],
)
def test_qemu_validator_rejects_changed_security_options(tmp_path: Path, flag: str, replacement: str) -> None:
    options = _paths(tmp_path)
    arguments = vm.qemu_arguments(**options)
    arguments[arguments.index(flag) + 1] = replacement

    with pytest.raises(vm.VmConfigError, match="exact KVM-only"):
        vm.validate_qemu_arguments(arguments, **options)


def test_qemu_validator_rejects_any_extra_device_or_forward(tmp_path: Path) -> None:
    options = _paths(tmp_path)
    arguments = vm.qemu_arguments(**options)

    for extra in (
        ["-qmp", "unix:/tmp/qmp"],
        ["-pflash", "https://attacker.invalid/firmware.bin"],
        ["-option-rom", "pxe-virtio.rom"],
        ["-chardev", "socket,id=management,path=/tmp/qmp,server=on"],
        ["-device", "vhost-vsock-pci,guest-cid=3"],
        ["-virtfs", "local,path=/,mount_tag=host,security_model=none"],
        ["-netdev", "user,id=bad,hostfwd=tcp::22-:22"],
    ):
        with pytest.raises(vm.VmConfigError, match="exact KVM-only"):
            vm.validate_qemu_arguments([*arguments, *extra], **options)


def test_qemu_validator_requires_disabled_network_option_rom(tmp_path: Path) -> None:
    options = _paths(tmp_path)
    arguments = vm.qemu_arguments(**options)
    nic = arguments.index(f"virtio-net-pci,netdev=net0,mac={vm.QEMU_MAC},romfile=")
    arguments[nic] = f"virtio-net-pci,netdev=net0,mac={vm.QEMU_MAC}"

    with pytest.raises(vm.VmConfigError, match="exact KVM-only"):
        vm.validate_qemu_arguments(arguments, **options)


def test_fresh_overlay_profile_is_exact_and_rejects_reuse(tmp_path: Path) -> None:
    base = tmp_path / "flatcar.qcow2"
    overlay = tmp_path / "run.qcow2"

    arguments = vm.overlay_arguments(base_disk=base, overlay_disk=overlay)

    assert arguments == [
        "qemu-img",
        "create",
        "-q",
        "-f",
        "qcow2",
        "-F",
        "qcow2",
        "-b",
        str(base),
        str(overlay),
    ]
    with pytest.raises(vm.VmConfigError, match="fresh copy-on-write"):
        vm.validate_overlay_arguments(
            [*arguments, "-o", "backing_fmt=raw"],
            base_disk=base,
            overlay_disk=overlay,
        )
    with pytest.raises(vm.VmConfigError, match="must differ"):
        vm.overlay_arguments(base_disk=base, overlay_disk=base)
    with pytest.raises(vm.VmConfigError, match="absolute"):
        vm.overlay_arguments(base_disk=Path("flatcar.qcow2"), overlay_disk=overlay)


@pytest.mark.parametrize("path", ["relative", "/tmp/comma,path", "/tmp/new\nline", "/tmp/nul\x00x"])
def test_qemu_paths_reject_option_injection(tmp_path: Path, path: str) -> None:
    options = _paths(tmp_path)
    options["disk"] = Path(path)

    with pytest.raises(vm.VmConfigError, match="path"):
        vm.qemu_arguments(**options)


@pytest.mark.parametrize("firmware", ["https://attacker.invalid/bios.bin", "nbd:attacker.invalid:10809"])
def test_qemu_rejects_network_firmware(tmp_path: Path, firmware: str) -> None:
    options = _paths(tmp_path)
    options["firmware"] = Path(firmware)

    with pytest.raises(vm.VmConfigError, match="firmware path must be absolute"):
        vm.qemu_arguments(**options)


def test_qemu_rejects_unpinned_local_firmware(tmp_path: Path) -> None:
    options = _paths(tmp_path)
    options["firmware"] = tmp_path / "bios.bin"

    with pytest.raises(vm.VmConfigError, match="exact Ubuntu SeaBIOS"):
        vm.qemu_arguments(**options)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tap_name", "tap0,script=yes"),
        ("tap_name", "tap-name-is-too-long"),
        ("vm_name", "Box Upper"),
        ("memory_mib", 512),
        ("memory_mib", True),
        ("cpus", 0),
        ("cpus", 9),
    ],
)
def test_qemu_identifiers_and_resources_are_bounded(tmp_path: Path, field: str, value: object) -> None:
    options = _paths(tmp_path)
    options[field] = value

    with pytest.raises(vm.VmConfigError):
        vm.qemu_arguments(**options)


def test_ignition_embeds_only_agent_config_network_resolver_and_docker() -> None:
    agent = b"trusted-static-guest-agent\x00binary"
    config = b'{"client_token":"throwaway","scope":["scope-target.box.invalid:8080"]}'

    document = vm.ignition_document(agent, config, forbidden_values=(b"held-upstream-key",))

    assert set(document) == {"ignition", "storage", "systemd"}
    assert document["ignition"] == {"version": "3.4.0"}
    assert _embedded(document, "/opt/bluefire-box/guest-agent") == agent
    assert _embedded(document, "/opt/bluefire-box/config.json") == config
    network = _embedded(document, "/etc/systemd/network/10-bluefire-box.network").decode()
    assert "MACAddress=52:54:00:bf:00:01" in network
    assert "Name=" not in network
    assert "Address=10.253.0.2/24" in network
    assert "Gateway=10.253.0.1" in network
    assert "IPv6AcceptRA=no" in network
    assert _embedded(document, "/etc/resolv.conf") == (
        b"nameserver 10.253.0.2\noptions attempts:1 timeout:1\n"
    )
    daemon = json.loads(_embedded(document, "/etc/docker/daemon.json"))
    assert daemon == {
        "bip": "172.31.0.1/24",
        "default-address-pools": [{"base": "172.30.0.0/16", "size": 24}],
        "dns": ["10.253.0.2"],
        "ip-forward": True,
        "iptables": True,
        "ipv6": False,
        "live-restore": False,
    }
    encoded = json.dumps(document, sort_keys=True)
    assert "held-upstream-key" not in encoded
    assert "hostfwd" not in encoded
    assert "virtiofs" not in encoded
    assert "filesystems" not in document["storage"]


def test_ignition_is_canonical_and_enables_exact_services() -> None:
    raw = vm.ignition_bytes(b"agent", b'{"version":1}')
    document = json.loads(raw)

    assert raw.endswith(b"\n")
    units = document["systemd"]["units"]
    assert units[:2] == [
        {"enabled": True, "name": "docker.socket"},
        {"enabled": True, "name": "docker.service"},
    ]
    proof = units[2]
    assert proof["name"] == "bluefire-box.service"
    assert "Requires=docker.socket docker.service" in proof["contents"]
    assert ("ExecStart=/opt/bluefire-box/guest-agent run --config /opt/bluefire-box/config.json") in proof[
        "contents"
    ]
    assert "StandardInput=null" in proof["contents"]
    assert units[3:] == [{"mask": True, "name": name} for name in vm.MASKED_GUEST_UNITS]
    assert {unit["name"] for unit in units[3:]} >= {
        "systemd-resolved.service",
        "systemd-timesyncd.service",
    }


@pytest.mark.parametrize(
    "config",
    [
        b"",
        b"[]",
        b'{"a":1,"a":2}',
        b'{"number":NaN}',
        b"\xff",
    ],
)
def test_ignition_rejects_non_strict_guest_config(config: bytes) -> None:
    with pytest.raises(vm.VmConfigError):
        vm.ignition_document(b"agent", config)


def test_ignition_rejects_upstream_credentials_in_any_guest_material() -> None:
    with pytest.raises(vm.VmConfigError, match="upstream credential"):
        vm.ignition_document(b"agent-with-secret", b'{"version":1}', forbidden_values=(b"secret",))
    with pytest.raises(vm.VmConfigError, match="upstream credential"):
        vm.ignition_document(b"agent", b'{"value":"secret"}', forbidden_values=(b"secret",))


def test_ignition_validator_rejects_shares_or_extra_units() -> None:
    document = vm.ignition_document(b"agent", b'{"version":1}')
    changed = copy.deepcopy(document)
    changed["storage"]["filesystems"] = [{"path": "/host"}]
    with pytest.raises(vm.VmConfigError, match="embedded files"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    changed["systemd"]["units"].append({"name": "debug-shell.service", "enabled": True})
    with pytest.raises(vm.VmConfigError, match="exact enabled and masked"):
        vm.validate_ignition_document(changed)


def test_ignition_validator_rejects_file_mutation_or_reordering() -> None:
    document = vm.ignition_document(b"agent", b'{"version":1}')

    changed = copy.deepcopy(document)
    changed["storage"]["files"][0]["mode"] = 0o777
    with pytest.raises(vm.VmConfigError, match="exact required modes"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    changed["storage"]["files"].reverse()
    with pytest.raises(vm.VmConfigError, match="exact required paths and order"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    _replace_embedded(
        changed,
        "/etc/systemd/network/10-bluefire-box.network",
        b"[Match]\nName=eth0\n",
    )
    with pytest.raises(vm.VmConfigError, match="fixed-MAC"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    _replace_embedded(
        changed,
        "/etc/resolv.conf",
        b"nameserver 8.8.8.8\noptions attempts:5 timeout:5\n",
    )
    with pytest.raises(vm.VmConfigError, match="guest-owned resolver"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    _replace_embedded(changed, "/etc/docker/daemon.json", b'{"ipv6":false}\n')
    with pytest.raises(vm.VmConfigError, match="bounded guest Docker"):
        vm.validate_ignition_document(changed)


def test_ignition_validator_rejects_unit_mutation_or_reordering() -> None:
    document = vm.ignition_document(b"agent", b'{"version":1}')

    changed = copy.deepcopy(document)
    changed["systemd"]["units"][0]["enabled"] = False
    with pytest.raises(vm.VmConfigError, match="exact enabled and masked"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    changed["systemd"]["units"][2]["contents"] = changed["systemd"]["units"][2]["contents"].replace(
        "run --config ", ""
    )
    with pytest.raises(vm.VmConfigError, match="exact enabled and masked"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    resolved = next(
        unit for unit in changed["systemd"]["units"] if unit["name"] == "systemd-resolved.service"
    )
    resolved["mask"] = False
    with pytest.raises(vm.VmConfigError, match="exact enabled and masked"):
        vm.validate_ignition_document(changed)

    changed = copy.deepcopy(document)
    changed["systemd"]["units"][0], changed["systemd"]["units"][1] = (
        changed["systemd"]["units"][1],
        changed["systemd"]["units"][0],
    )
    with pytest.raises(vm.VmConfigError, match="exact enabled and masked"):
        vm.validate_ignition_document(changed)
