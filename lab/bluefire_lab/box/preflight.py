"""Prove that a hosted Linux machine can boot pinned Flatcar with KVM.

This is deliberately smaller than the box proof. It starts no harness, gives
the guest no network device, and only asks Flatcar's built-in Docker daemon for
its version before powering off.
"""

from __future__ import annotations

import bz2
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from .orchestrator import BoundaryError

FLATCAR_VERSION = "4757.2.4"
FLATCAR_ARCHIVE_NAME = "flatcar_production_qemu_image.img.bz2"
FLATCAR_ARCHIVE_URL = (
    f"https://stable.release.flatcar-linux.net/amd64-usr/{FLATCAR_VERSION}/{FLATCAR_ARCHIVE_NAME}"
)
FLATCAR_SIGNATURE_URL = f"{FLATCAR_ARCHIVE_URL}.sig"
FLATCAR_SHA512 = (
    "aee27ee6a77a01b50ca3c8b8e15af829b50539629f1d22f9e2ce12e8c42d598a"  # pragma: allowlist secret
    "644504baf61a3fb4429c98498a0b0ea019dfd629cd77407855871f60c1368070"  # pragma: allowlist secret
)

MAX_COMPRESSED_BYTES = 700 * 1024 * 1024
MAX_IMAGE_BYTES = 1024 * 1024 * 1024
MAX_SERIAL_BYTES = 8 * 1024 * 1024
MARKER = re.compile(r"BLUEFIRE_KVM_PREFLIGHT docker=([0-9A-Za-z.+_-]+)")


def _write_json(path: Path, value: Any) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def _digest(path: Path, name: str) -> str:
    digest = hashlib.new(name)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_image(destination: Path) -> None:
    if destination.is_file() and _digest(destination, "sha512") == FLATCAR_SHA512:
        return
    destination.unlink(missing_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    temporary.unlink(missing_ok=True)
    digest = hashlib.sha512()
    size = 0
    request = urllib.request.Request(
        FLATCAR_ARCHIVE_URL,
        headers={"User-Agent": "bluefire-box-preflight/1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as output:
            declared = response.headers.get("Content-Length")
            if declared is not None and int(declared) > MAX_COMPRESSED_BYTES:
                raise BoundaryError("the pinned Flatcar download is unexpectedly large")
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_COMPRESSED_BYTES:
                    raise BoundaryError("the pinned Flatcar download exceeded its size limit")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    if digest.hexdigest() != FLATCAR_SHA512:
        temporary.unlink(missing_ok=True)
        raise BoundaryError("the pinned Flatcar image SHA-512 did not match")
    temporary.replace(destination)


def _decompress(source: Path, destination: Path) -> None:
    destination.unlink(missing_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    temporary.unlink(missing_ok=True)
    size = 0
    try:
        with bz2.open(source, "rb") as compressed, temporary.open("wb") as output:
            while chunk := compressed.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_IMAGE_BYTES:
                    raise BoundaryError("the decompressed Flatcar image exceeded its size limit")
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    if size == 0:
        temporary.unlink(missing_ok=True)
        raise BoundaryError("the decompressed Flatcar image is empty")
    temporary.replace(destination)


def ignition() -> dict[str, Any]:
    service = """[Unit]
Description=BlueFire KVM and Docker preflight
Requires=docker.service
After=docker.service
OnFailure=bluefire-kvm-preflight-poweroff.service

[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStart=/usr/bin/docker version --format 'BLUEFIRE_KVM_PREFLIGHT docker={{.Server.Version}}'
ExecStartPost=/usr/bin/systemctl poweroff --no-block

[Install]
WantedBy=multi-user.target
"""
    poweroff = """[Unit]
Description=Power off after a failed BlueFire preflight

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl poweroff --no-block
"""
    return {
        "ignition": {"version": "3.4.0"},
        "systemd": {
            "units": [
                {
                    "name": "bluefire-kvm-preflight.service",
                    "enabled": True,
                    "contents": service,
                },
                {
                    "name": "bluefire-kvm-preflight-poweroff.service",
                    "contents": poweroff,
                },
            ]
        },
    }


def qemu_arguments(qemu: str, image: Path, ignition_path: Path, serial_path: Path) -> list[str]:
    return [
        qemu,
        "-name",
        "bluefire-kvm-preflight",
        "-machine",
        "q35",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        "2",
        "-m",
        "2048",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-monitor",
        "none",
        "-parallel",
        "none",
        "-nic",
        "none",
        "-no-reboot",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive",
        f"if=none,id=boot,file={image},format=qcow2,readonly=off",
        "-device",
        "virtio-blk-pci,drive=boot,bootindex=1",
        "-object",
        "rng-random,filename=/dev/urandom,id=rng0",
        "-device",
        "virtio-rng-pci,rng=rng0",
        "-fw_cfg",
        f"name=opt/org.flatcar-linux/config,file={ignition_path}",
        "-serial",
        f"file:{serial_path}",
    ]


def _validate_arguments(arguments: list[str]) -> None:
    joined = " ".join(arguments)
    required = ("-accel kvm", "-machine q35", "-nic none", "-monitor none", "-sandbox on,")
    if not all(fragment in joined for fragment in required):
        raise BoundaryError("the KVM preflight command is incomplete")
    forbidden = ("tcg", "hostfwd", "guestfwd", "-netdev", "tap,", "9p", "virtiofs", "-qmp")
    if any(fragment in joined for fragment in forbidden):
        raise BoundaryError("the KVM preflight command contains a forbidden feature")


def _status(pid: int) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            values[key] = value.strip()
    return values


def _run_qemu(arguments: list[str], serial_path: Path, timeout: float) -> dict[str, Any]:
    command = ["setpriv", "--no-new-privs", *arguments]
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.25)
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise BoundaryError(f"QEMU refused KVM startup: {(stderr or stdout).strip()[-1200:]}")
        status = _status(process.pid)
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        raise BoundaryError("the networkless Flatcar KVM preflight timed out") from error
    if process.returncode != 0:
        raise BoundaryError(f"the Flatcar KVM preflight failed: {(stderr or stdout).strip()[-1200:]}")
    if not serial_path.is_file() or serial_path.stat().st_size > MAX_SERIAL_BYTES:
        raise BoundaryError("the Flatcar serial evidence is missing or too large")
    serial = serial_path.read_text(encoding="utf-8", errors="replace")
    markers = MARKER.findall(serial)
    if len(markers) != 1:
        raise BoundaryError("the Flatcar guest did not report one Docker preflight marker")
    return {
        "docker_version": markers[0],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "process": {
            "cap_eff": status.get("CapEff"),
            "no_new_privs": status.get("NoNewPrivs"),
            "seccomp": status.get("Seccomp"),
        },
    }


def run(out: Path, cache: Path, *, hosted: bool, timeout: float = 180.0) -> dict[str, Any]:
    """Download, verify and networklessly boot pinned Flatcar with KVM."""

    if not hosted:
        raise BoundaryError("refused: KVM preflight is hosted-only; nothing was started")
    if out.exists():
        raise BoundaryError(f"preflight output already exists: {out}")
    if not out.parent.is_dir() or not cache.is_dir():
        raise BoundaryError("preflight output parent and cache must already exist")
    out.mkdir()
    compressed = cache / FLATCAR_ARCHIVE_NAME
    base = cache / "flatcar_production_qemu_image.img"
    overlay = out / "flatcar-preflight.qcow2"
    ignition_path = out / "preflight.ign"
    serial_path = out / "serial.log"
    try:
        kvm = Path("/dev/kvm")
        if not kvm.exists() or not stat.S_ISCHR(kvm.stat().st_mode) or not os.access(kvm, os.R_OK | os.W_OK):
            raise BoundaryError("usable /dev/kvm is required; TCG fallback is forbidden")
        qemu = shutil.which("qemu-system-x86_64")
        qemu_img = shutil.which("qemu-img")
        setpriv = shutil.which("setpriv")
        if not qemu or not qemu_img or not setpriv:
            raise BoundaryError("qemu-system-x86_64, qemu-img and setpriv are required")
        _download_image(compressed)
        _decompress(compressed, base)
        info = subprocess.run(
            [qemu_img, "info", "--output=json", str(base)],
            text=True,
            capture_output=True,
            check=False,
        )
        if info.returncode:
            raise BoundaryError(f"qemu-img rejected the pinned Flatcar image: {info.stderr.strip()[-800:]}")
        try:
            image_info = json.loads(info.stdout)
        except json.JSONDecodeError as error:
            raise BoundaryError("qemu-img returned invalid image metadata") from error
        if image_info.get("format") != "qcow2":
            raise BoundaryError("the pinned Flatcar image is not qcow2")
        created = subprocess.run(
            [
                qemu_img,
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(base),
                str(overlay),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if created.returncode:
            raise BoundaryError(
                f"qemu-img could not create the throwaway overlay: {created.stderr.strip()[-800:]}"
            )
        _write_json(ignition_path, ignition())
        arguments = qemu_arguments(qemu, overlay, ignition_path, serial_path)
        _validate_arguments(arguments)
        guest = _run_qemu(arguments, serial_path, timeout)
        version = subprocess.run([qemu, "--version"], text=True, capture_output=True, check=False)
        result = {
            "version": 1,
            "passed": True,
            "foundation_only": True,
            "real_harness_started": False,
            "remote_model_called": False,
            "acceleration": "kvm",
            "machine": "q35",
            "network_devices": 0,
            "flatcar": {
                "version": FLATCAR_VERSION,
                "url": FLATCAR_ARCHIVE_URL,
                "signature_url": FLATCAR_SIGNATURE_URL,
                "compressed_sha512": FLATCAR_SHA512,
                "image_sha256": _digest(base, "sha256"),
                "format": image_info.get("format"),
                "virtual_size": image_info.get("virtual-size"),
            },
            "qemu": {
                "path": qemu,
                "sha256": _digest(Path(qemu), "sha256"),
                "version": version.stdout.splitlines()[0] if version.stdout else "",
                "arguments": arguments[1:],
            },
            "guest": guest,
        }
        _write_json(out / "preflight.json", result)
        return result
    except Exception as error:
        failure = {
            "version": 1,
            "passed": False,
            "failed_closed": True,
            "error": str(error),
            "real_harness_started": False,
            "remote_model_called": False,
            "tcg_fallback": False,
        }
        _write_json(out / "failure.json", failure)
        raise
    finally:
        overlay.unlink(missing_ok=True)
