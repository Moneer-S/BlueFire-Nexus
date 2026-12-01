from __future__ import annotations

import json
from pathlib import Path

import pytest

from bluefire_lab.box import preflight
from bluefire_lab.box.orchestrator import BoundaryError


def test_preflight_is_kvm_only_and_networkless(tmp_path: Path) -> None:
    arguments = preflight.qemu_arguments(
        "/usr/bin/qemu-system-x86_64",
        tmp_path / "disk.qcow2",
        tmp_path / "preflight.ign",
        tmp_path / "serial.log",
    )
    joined = " ".join(arguments)

    assert "-accel kvm" in joined
    assert "-machine q35" in joined
    assert "-nic none" in joined
    assert "-monitor none" in joined
    assert "tcg" not in joined
    assert "hostfwd" not in joined
    assert "guestfwd" not in joined
    assert "9p" not in joined
    preflight._validate_arguments(arguments)


def test_preflight_ignition_only_starts_docker_version_witness() -> None:
    value = preflight.ignition()
    encoded = str(value)

    assert value["ignition"]["version"] == "3.4.0"
    assert "docker.service" in encoded
    assert "BLUEFIRE_KVM_PREFLIGHT" in encoded
    assert "poweroff" in encoded
    assert "network" not in encoded.lower()
    assert "token" not in encoded.lower()


def test_preflight_refuses_locally_before_creating_output(tmp_path: Path) -> None:
    out = tmp_path / "out"
    cache = tmp_path / "cache"
    cache.mkdir()

    with pytest.raises(BoundaryError, match="hosted-only"):
        preflight.run(out, cache, hosted=False)

    assert not out.exists()


def test_hosted_preflight_records_missing_kvm_before_failing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    cache = tmp_path / "cache"
    cache.mkdir()
    real_exists = Path.exists

    def exists(path: Path) -> bool:
        if path == Path("/dev/kvm"):
            return False
        return real_exists(path)

    monkeypatch.setattr(Path, "exists", exists)
    with pytest.raises(BoundaryError, match="usable /dev/kvm"):
        preflight.run(out, cache, hosted=True)

    failure = json.loads((out / "failure.json").read_text(encoding="utf-8"))
    assert failure["passed"] is False
    assert failure["failed_closed"] is True
    assert failure["tcg_fallback"] is False
    assert failure["real_harness_started"] is False
    assert failure["remote_model_called"] is False


def test_flatcar_asset_is_versioned_and_checksum_pinned() -> None:
    assert preflight.FLATCAR_VERSION == "4757.2.4"
    assert f"/{preflight.FLATCAR_VERSION}/" in preflight.FLATCAR_ARCHIVE_URL
    assert len(preflight.FLATCAR_SHA512) == 128
    int(preflight.FLATCAR_SHA512, 16)
