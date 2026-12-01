"""Fail-closed provenance checks for the pinned Flatcar guest and QEMU firmware.

The release key is copied from Flatcar's official image-signing-key endpoint.
Verification uses a fresh keyring, the exact master and release-subkey
fingerprints, and GnuPG's machine-readable status output.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from . import vm
from ._flatcar_signing_key import FLATCAR_IMAGE_SIGNING_KEY_ASCII

FLATCAR_SIGNING_KEY_URL = "https://www.flatcar.org/security/image-signing-key/Flatcar_Image_Signing_Key.asc"
FLATCAR_SIGNING_KEY_SHA256 = "74a1ecbc274577853f4e50596289eb7bcbb70737941df0135dc91ac79ae2c331"  # pragma: allowlist secret  # gitleaks:allow
FLATCAR_PRIMARY_FINGERPRINT = "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A"  # pragma: allowlist secret
FLATCAR_RELEASE_SIGNER_FINGERPRINT = "52F145DFD00BBDCD928CBB5A32DA80F91EF52974"  # pragma: allowlist secret
FLATCAR_RELEASE_SIGNER_KEY_ID = "32DA80F91EF52974"
FLATCAR_SIGNATURE_SHA256 = (
    "5d85da64a2022006db70d48f096f5d7eae5c63689d34047e971be3345e54b2e4"  # pragma: allowlist secret
)
FLATCAR_SIGNATURE_CREATED_UNIX = 1_795_227_144
FLATCAR_SIGNING_IDENTITY = "Flatcar Buildbot (Official Builds) <buildbot@flatcar-linux.org>"

QEMU_MACHINE = "pc-q35-8.2,smm=off"
SEABIOS_PATH = Path("/usr/share/seabios/bios-256k.bin")
SEABIOS_PACKAGE = "seabios"

MAX_KEY_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_ARCHIVE_BYTES = 700 * 1024 * 1024
MIN_FIRMWARE_BYTES = 64 * 1024
MAX_FIRMWARE_BYTES = 4 * 1024 * 1024

_HEX_FINGERPRINT = re.compile(r"[0-9A-F]{40}\Z", re.ASCII)
_PACKAGE_VALUE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}\Z", re.ASCII)
_VERSION_VALUE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+:~_-]{0,255}\Z", re.ASCII)

Runner = Callable[..., subprocess.CompletedProcess[str]]


class ProvenanceError(ValueError):
    """A guest or firmware artifact does not match its immutable provenance."""


def _regular_file(path: Path, label: str, *, minimum: int, maximum: int) -> os.stat_result:
    try:
        information = path.lstat()
    except OSError as error:
        raise ProvenanceError(f"{label} is unavailable: {path}") from error
    if stat.S_ISLNK(information.st_mode) or not stat.S_ISREG(information.st_mode):
        raise ProvenanceError(f"{label} must be a non-symlink regular file")
    if not minimum <= information.st_size <= maximum:
        raise ProvenanceError(f"{label} size must be between {minimum} and {maximum} bytes")
    return information


def _signing_key_material(key: Path | None) -> tuple[bytes, str]:
    if key is None:
        material = FLATCAR_IMAGE_SIGNING_KEY_ASCII
    else:
        _regular_file(key, "Flatcar signing key", minimum=1, maximum=MAX_KEY_BYTES)
        try:
            material = key.read_bytes()
        except OSError as error:
            raise ProvenanceError(f"Flatcar signing key is unavailable: {key}") from error
    if not 1 <= len(material) <= MAX_KEY_BYTES:
        raise ProvenanceError("Flatcar signing key size is outside its bound")
    digest = hashlib.sha256(material).hexdigest()
    if digest != FLATCAR_SIGNING_KEY_SHA256:
        raise ProvenanceError("Flatcar signing key SHA-256 does not match the lock")
    return material, digest


def _materialize_signing_key(homedir: Path, material: bytes) -> Path:
    key = homedir / "Flatcar_Image_Signing_Key.asc"
    try:
        key.write_bytes(material)
        key.chmod(0o600)
    except OSError as error:
        raise ProvenanceError("Flatcar signing key could not be materialized") from error
    return key


def _digests(path: Path, algorithms: Sequence[str]) -> dict[str, str]:
    values = {name: hashlib.new(name) for name in algorithms}
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            for digest in values.values():
                digest.update(block)
    return {name: digest.hexdigest() for name, digest in values.items()}


def _run(
    arguments: Sequence[str],
    *,
    runner: Runner,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    result = runner(
        list(arguments),
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        check=False,
        env=None if env is None else dict(env),
    )
    if not isinstance(result.stdout, str) or not isinstance(result.stderr, str):
        raise ProvenanceError("provenance command did not return bounded text")
    if len(result.stdout) > 1024 * 1024 or len(result.stderr) > 1024 * 1024:
        raise ProvenanceError("provenance command output exceeded its bound")
    return result


def _gpg_binary(gpg: str | None) -> Path:
    candidate = gpg or shutil.which("gpg")
    if not candidate:
        raise ProvenanceError("gpg is required for Flatcar signature verification")
    path = Path(candidate)
    if not path.is_absolute():
        raise ProvenanceError("gpg must resolve to an absolute path")
    information = _regular_file(path, "gpg", minimum=1, maximum=64 * 1024 * 1024)
    if information.st_uid != 0 or information.st_mode & 0o022:
        raise ProvenanceError("gpg must be root-owned and not group/other-writable")
    return path


def _parse_key_listing(raw: str) -> tuple[set[str], set[str]]:
    fingerprints: set[str] = set()
    identities: set[str] = set()
    for line in raw.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        if fields[0] == "fpr":
            if len(fields) <= 9 or _HEX_FINGERPRINT.fullmatch(fields[9]) is None:
                raise ProvenanceError("GnuPG returned an invalid key fingerprint")
            fingerprints.add(fields[9])
        elif fields[0] == "uid":
            if len(fields) <= 9 or not fields[9]:
                raise ProvenanceError("GnuPG returned an invalid key identity")
            identities.add(fields[9].replace("\\x3a", ":"))
    return fingerprints, identities


def _parse_valid_signature(raw: str) -> dict[str, Any]:
    bad_statuses = {
        "BADSIG",
        "ERRSIG",
        "EXPKEYSIG",
        "EXPSIG",
        "REVKEYSIG",
    }
    valid: list[list[str]] = []
    good: list[list[str]] = []
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != "[GNUPG:]":
            continue
        if fields[1] in bad_statuses:
            raise ProvenanceError(f"GnuPG reported {fields[1]}")
        if fields[1] == "VALIDSIG":
            valid.append(fields)
        elif fields[1] == "GOODSIG":
            good.append(fields)
    if len(valid) != 1 or len(good) != 1:
        raise ProvenanceError("GnuPG did not report exactly one valid signature")
    fields = valid[0]
    if len(fields) < 12:
        raise ProvenanceError("GnuPG VALIDSIG output is incomplete")
    signer = fields[2]
    primary = fields[-1]
    if signer != FLATCAR_RELEASE_SIGNER_FINGERPRINT:
        raise ProvenanceError("Flatcar signature used an unexpected signing subkey")
    if primary != FLATCAR_PRIMARY_FINGERPRINT:
        raise ProvenanceError("Flatcar signature used an unexpected primary key")
    try:
        created = int(fields[4], 10)
    except ValueError as error:
        raise ProvenanceError("Flatcar signature timestamp is invalid") from error
    if created != FLATCAR_SIGNATURE_CREATED_UNIX:
        raise ProvenanceError("Flatcar signature timestamp does not match the release lock")
    if len(good[0]) < 4 or good[0][2].upper() != FLATCAR_RELEASE_SIGNER_KEY_ID:
        raise ProvenanceError("Flatcar GOODSIG key ID does not match the release lock")
    return {
        "primary_fingerprint": primary,
        "signer_fingerprint": signer,
        "signer_key_id": good[0][2].upper(),
        "created_unix": created,
    }


def inspect_flatcar_signing_key(
    key: Path | None = None,
    *,
    gpg: str | None = None,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Validate the exact vendored official key and return its locked identities."""

    material, digest = _signing_key_material(key)
    executable = _gpg_binary(gpg)
    environment = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    with tempfile.TemporaryDirectory(prefix="bluefire-flatcar-key-") as folder:
        homedir = Path(folder)
        homedir.chmod(0o700)
        key_path = _materialize_signing_key(homedir, material)
        result = _run(
            (
                str(executable),
                "--homedir",
                str(homedir),
                "--no-options",
                "--batch",
                "--no-tty",
                "--with-colons",
                "--fixed-list-mode",
                "--import-options",
                "show-only",
                "--import",
                str(key_path),
            ),
            runner=runner,
            env=environment,
        )
    if result.returncode:
        raise ProvenanceError("GnuPG could not inspect the Flatcar signing key")
    fingerprints, identities = _parse_key_listing(result.stdout)
    required = {FLATCAR_PRIMARY_FINGERPRINT, FLATCAR_RELEASE_SIGNER_FINGERPRINT}
    if not required.issubset(fingerprints):
        raise ProvenanceError("Flatcar signing key is missing a locked fingerprint")
    if FLATCAR_SIGNING_IDENTITY not in identities:
        raise ProvenanceError("Flatcar signing key identity does not match the lock")
    return {
        "source_url": FLATCAR_SIGNING_KEY_URL,
        "sha256": digest,
        "primary_fingerprint": FLATCAR_PRIMARY_FINGERPRINT,
        "release_signer_fingerprint": FLATCAR_RELEASE_SIGNER_FINGERPRINT,
        "identity": FLATCAR_SIGNING_IDENTITY,
    }


def verify_flatcar_release(
    archive: Path,
    signature: Path,
    *,
    key: Path | None = None,
    gpg: str | None = None,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Verify the pinned archive, detached signature, and exact Flatcar key."""

    _regular_file(archive, "Flatcar archive", minimum=1, maximum=MAX_ARCHIVE_BYTES)
    _regular_file(
        signature,
        "Flatcar detached signature",
        minimum=1,
        maximum=MAX_SIGNATURE_BYTES,
    )
    archive_digests = _digests(archive, ("sha256", "sha512"))
    if archive_digests["sha512"] != vm.FLATCAR_SHA512:
        raise ProvenanceError("Flatcar archive SHA-512 does not match the release lock")
    signature_sha256 = _digests(signature, ("sha256",))["sha256"]
    if signature_sha256 != FLATCAR_SIGNATURE_SHA256:
        raise ProvenanceError("Flatcar signature SHA-256 does not match the release lock")
    key_evidence = inspect_flatcar_signing_key(key, gpg=gpg, runner=runner)
    key_material, _ = _signing_key_material(key)
    executable = _gpg_binary(gpg)
    environment = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    with tempfile.TemporaryDirectory(prefix="bluefire-flatcar-gpg-") as folder:
        homedir = Path(folder)
        homedir.chmod(0o700)
        key_path = _materialize_signing_key(homedir, key_material)
        imported = _run(
            (
                str(executable),
                "--homedir",
                str(homedir),
                "--no-options",
                "--batch",
                "--no-tty",
                "--status-fd=1",
                "--import",
                str(key_path),
            ),
            runner=runner,
            env=environment,
        )
        if imported.returncode or (
            f"IMPORT_OK 0 {FLATCAR_PRIMARY_FINGERPRINT}" not in imported.stdout
            and f"IMPORT_OK 1 {FLATCAR_PRIMARY_FINGERPRINT}" not in imported.stdout
        ):
            raise ProvenanceError("GnuPG did not import the exact Flatcar signing key")
        verified = _run(
            (
                str(executable),
                "--homedir",
                str(homedir),
                "--no-options",
                "--batch",
                "--no-tty",
                "--no-auto-key-retrieve",
                "--status-fd=1",
                "--verify",
                str(signature),
                str(archive),
            ),
            runner=runner,
            env=environment,
        )
        if verified.returncode:
            raise ProvenanceError("Flatcar detached signature verification failed")
        signature_evidence = _parse_valid_signature(verified.stdout)
    version = _run(
        (str(executable), "--no-options", "--version"),
        runner=runner,
        env=environment,
    )
    if version.returncode or not version.stdout.splitlines():
        raise ProvenanceError("GnuPG version could not be recorded")
    return {
        "archive": {
            "version": vm.FLATCAR_VERSION,
            "url": vm.FLATCAR_ARCHIVE_URL,
            "bytes": archive.stat().st_size,
            **archive_digests,
        },
        "signature": {
            "url": vm.FLATCAR_SIGNATURE_URL,
            "bytes": signature.stat().st_size,
            "sha256": signature_sha256,
            **signature_evidence,
        },
        "key": key_evidence,
        "gpg": {
            "path": str(executable),
            "sha256": _digests(executable, ("sha256",))["sha256"],
            "version": version.stdout.splitlines()[0],
        },
    }


def _package_value(value: str, pattern: re.Pattern[str], label: str) -> str:
    if pattern.fullmatch(value) is None:
        raise ProvenanceError(f"SeaBIOS {label} is not a bounded package value")
    return value


def attest_seabios(
    path: Path = SEABIOS_PATH,
    *,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Attest the explicit Ubuntu SeaBIOS file used by the locked q35 machine."""

    if path != SEABIOS_PATH:
        raise ProvenanceError(f"SeaBIOS must use the explicit path {SEABIOS_PATH}")
    information = _regular_file(
        path,
        "SeaBIOS firmware",
        minimum=MIN_FIRMWARE_BYTES,
        maximum=MAX_FIRMWARE_BYTES,
    )
    if information.st_uid != 0:
        raise ProvenanceError("SeaBIOS firmware must be root-owned")
    if information.st_mode & 0o022:
        raise ProvenanceError("SeaBIOS firmware must not be group/other-writable")
    environment = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    owner = _run(("dpkg-query", "-S", str(path)), runner=runner, env=environment)
    if owner.returncode or owner.stdout.strip() != f"{SEABIOS_PACKAGE}: {path}":
        raise ProvenanceError("SeaBIOS firmware is not owned by the expected package")
    package = _run(
        (
            "dpkg-query",
            "-W",
            "-f=${binary:Package}\t${Version}\n",
            SEABIOS_PACKAGE,
        ),
        runner=runner,
        env=environment,
    )
    if package.returncode:
        raise ProvenanceError("SeaBIOS package version could not be recorded")
    fields = package.stdout.rstrip("\n").split("\t")
    if len(fields) != 2:
        raise ProvenanceError("SeaBIOS package metadata is malformed")
    package_name = _package_value(fields[0], _PACKAGE_VALUE, "package")
    package_version = _package_value(fields[1], _VERSION_VALUE, "version")
    digests = _digests(path, ("sha256", "sha512"))
    return {
        "path": str(path),
        "bytes": information.st_size,
        "uid": information.st_uid,
        "gid": information.st_gid,
        "mode": f"{stat.S_IMODE(information.st_mode):04o}",
        "package": package_name,
        "package_version": package_version,
        **digests,
    }


def require_unchanged_seabios(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> None:
    """Fail if any retained SeaBIOS provenance field changed during the VM run."""

    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        raise ProvenanceError("SeaBIOS attestations must be objects")
    if dict(before) != dict(after):
        raise ProvenanceError("SeaBIOS firmware changed during the VM run")
