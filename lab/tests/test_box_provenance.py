from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

from bluefire_lab.box import provenance


def test_embedded_flatcar_key_matches_exact_lock() -> None:
    key = provenance.FLATCAR_IMAGE_SIGNING_KEY_ASCII

    assert key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    assert key.endswith(b"-----END PGP PUBLIC KEY BLOCK-----\n")
    assert hashlib.sha256(key).hexdigest() == provenance.FLATCAR_SIGNING_KEY_SHA256
    assert (
        provenance.FLATCAR_PRIMARY_FINGERPRINT
        == "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A"  # pragma: allowlist secret
    )
    assert provenance.FLATCAR_RELEASE_SIGNER_FINGERPRINT == (
        "52F145DFD00BBDCD928CBB5A32DA80F91EF52974"  # pragma: allowlist secret
    )


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg is not installed")
def test_embedded_flatcar_key_contains_locked_primary_and_release_subkey() -> None:
    evidence = provenance.inspect_flatcar_signing_key(gpg=shutil.which("gpg"))

    assert evidence["primary_fingerprint"] == provenance.FLATCAR_PRIMARY_FINGERPRINT
    assert evidence["release_signer_fingerprint"] == provenance.FLATCAR_RELEASE_SIGNER_FINGERPRINT
    assert evidence["identity"] == provenance.FLATCAR_SIGNING_IDENTITY


def test_key_inspection_uses_fresh_homedir_and_ignores_user_options() -> None:
    calls: list[list[str]] = []
    materialized: dict[str, object] = {}
    listing = (
        "pub:-:4096:1:E25D9AED0593B34A:0:::-:::scSC::::::23::0:\n"
        f"fpr:::::::::{provenance.FLATCAR_PRIMARY_FINGERPRINT}:\n"
        f"uid:-::::0::::{provenance.FLATCAR_SIGNING_IDENTITY}::::::::::0:\n"
        "sub:-:4096:1:32DA80F91EF52974:0:0:::::s::::::23:\n"
        f"fpr:::::::::{provenance.FLATCAR_RELEASE_SIGNER_FINGERPRINT}:\n"
    )

    def run(arguments, **_kwargs):
        calls.append(arguments)
        homedir = Path(arguments[arguments.index("--homedir") + 1])
        key = Path(arguments[-1])
        materialized.update(
            parent_is_homedir=key.parent == homedir,
            mode=key.stat().st_mode & 0o777,
            sha256=hashlib.sha256(key.read_bytes()).hexdigest(),
        )
        return subprocess.CompletedProcess(arguments, 0, listing, "")

    provenance.inspect_flatcar_signing_key(gpg="/usr/bin/gpg", runner=run)

    assert len(calls) == 1
    assert "--no-options" in calls[0]
    homedir = calls[0][calls[0].index("--homedir") + 1]
    assert "bluefire-flatcar-key-" in homedir
    assert homedir != str(Path.home() / ".gnupg")
    assert materialized == {
        "parent_is_homedir": True,
        "mode": 0o600,
        "sha256": provenance.FLATCAR_SIGNING_KEY_SHA256,
    }


def test_external_key_override_must_match_exact_lock(tmp_path: Path) -> None:
    key = tmp_path / "untrusted.asc"
    key.write_bytes(b"not the official Flatcar key")

    with pytest.raises(provenance.ProvenanceError, match="SHA-256"):
        provenance.inspect_flatcar_signing_key(key, gpg="/usr/bin/gpg")


def _valid_status() -> str:
    return (
        "[GNUPG:] NEWSIG\n"
        "[GNUPG:] GOODSIG 32DA80F91EF52974 Flatcar Buildbot (Official Builds)\n"
        "[GNUPG:] VALIDSIG "
        "52F145DFD00BBDCD928CBB5A32DA80F91EF52974 "
        "2026-11-21 1795227144 0 4 0 1 8 00 "
        "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A\n"
    )


def test_validsig_requires_exact_signer_primary_and_timestamp() -> None:
    evidence = provenance._parse_valid_signature(_valid_status())

    assert evidence == {
        "primary_fingerprint": provenance.FLATCAR_PRIMARY_FINGERPRINT,
        "signer_fingerprint": provenance.FLATCAR_RELEASE_SIGNER_FINGERPRINT,
        "signer_key_id": provenance.FLATCAR_RELEASE_SIGNER_KEY_ID,
        "created_unix": provenance.FLATCAR_SIGNATURE_CREATED_UNIX,
    }


@pytest.mark.parametrize(
    "changed",
    [
        _valid_status().replace(
            "52F145DFD00BBDCD928CBB5A32DA80F91EF52974",  # pragma: allowlist secret
            "A" * 40,
        ),
        _valid_status().replace(
            "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A",  # pragma: allowlist secret
            "B" * 40,
        ),
        _valid_status().replace("1795227144", "1795227145"),
        _valid_status() + "[GNUPG:] BADSIG 32DA80F91EF52974 bad\n",
        _valid_status() + _valid_status(),
    ],
)
def test_validsig_rejects_any_release_lock_drift(changed: str) -> None:
    with pytest.raises(provenance.ProvenanceError):
        provenance._parse_valid_signature(changed)


def test_key_listing_parser_rejects_malformed_fingerprint() -> None:
    with pytest.raises(provenance.ProvenanceError, match="fingerprint"):
        provenance._parse_key_listing("fpr:::::::::not-a-fingerprint:\n")


def test_seabios_requires_exact_path_before_running_package_commands(tmp_path: Path) -> None:
    firmware = tmp_path / "bios-256k.bin"
    firmware.write_bytes(b"x" * provenance.MIN_FIRMWARE_BYTES)
    called = False

    def run(*_args, **_kwargs):
        nonlocal called
        called = True
        return subprocess.CompletedProcess([], 0, "", "")

    with pytest.raises(provenance.ProvenanceError, match="explicit path"):
        provenance.attest_seabios(firmware, runner=run)

    assert called is False


def test_seabios_must_be_identical_before_and_after_vm() -> None:
    evidence = {
        "path": str(provenance.SEABIOS_PATH),
        "sha256": "a" * 64,
        "sha512": "b" * 128,
    }
    provenance.require_unchanged_seabios(evidence, dict(evidence))

    with pytest.raises(provenance.ProvenanceError, match="changed"):
        provenance.require_unchanged_seabios(
            evidence,
            {**evidence, "sha256": "c" * 64},
        )


def test_q35_and_firmware_contract_is_version_locked() -> None:
    assert provenance.QEMU_MACHINE == "pc-q35-8.2,smm=off"
    assert provenance.SEABIOS_PATH == Path("/usr/share/seabios/bios-256k.bin")
