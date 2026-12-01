from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from bluefire_lab.box import orchestrator

LAB = Path(__file__).resolve().parents[1]


def _prove(tmp_path: Path, *, hosted: bool = True, plant: str | None = None) -> int:
    return orchestrator.prove(
        LAB / "box" / "scope.txt",
        tmp_path / "proof",
        cache=tmp_path / "unused-cache",
        guest_agent=tmp_path / "unused-guest-agent",
        hosted=hosted,
        plant=plant,
    )


def test_validate_starts_nothing_and_records_kvm_scope_and_pins() -> None:
    result = orchestrator.validate(LAB / "box" / "scope.txt")

    assert result["valid"] is True
    assert result["host_mutation_started"] is False
    assert result["vm_started"] is False
    assert result["boundary"]["type"] == "kvm-q35"
    assert result["boundary"]["acceleration"] == "kvm"
    assert result["boundary"]["tcg_allowed"] is False
    assert result["scope"]["targets"] == ["scope-target.box.invalid"]
    assert result["scope"]["sha256"]
    assert result["scope"]["endpoints"] == [{"id": "scope-1", "address": "10.253.1.10", "port": 8080}]
    assert result["flatcar"]["version"] == "4757.2.4"
    assert len(result["flatcar"]["sha512"]) == 128
    assert result["foundation_only"] is True
    assert result["real_harness_started"] is False
    assert result["remote_model_called"] is False


def test_validate_maps_every_reserved_scope_target_to_an_exact_local_endpoint(
    tmp_path: Path,
) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text("one.box.invalid:8443\ntwo.box.invalid:9443\n", encoding="utf-8")

    result = orchestrator.validate(scope)

    assert result["scope"]["targets"] == ["one.box.invalid", "two.box.invalid"]
    assert result["scope"]["endpoints"] == [
        {"id": "scope-1", "address": "10.253.1.10", "port": 8443},
        {"id": "scope-2", "address": "10.253.1.11", "port": 9443},
    ]


@pytest.mark.parametrize("target", ["shop.example.com:443", "10.40.0.7:443"])
def test_foundation_refuses_scope_that_needs_an_unimplemented_uplink(
    tmp_path: Path,
    target: str,
) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text(target + "\n", encoding="utf-8")

    with pytest.raises(orchestrator.BoundaryError, match="canned foundation|explicit uplink"):
        orchestrator.validate(scope)


def test_foundation_refuses_more_targets_than_its_fixed_address_plan(tmp_path: Path) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text(
        "".join(f"scope-{index}.box.invalid\n" for index in range(17)),
        encoding="utf-8",
    )

    with pytest.raises(orchestrator.BoundaryError, match="at most 16"):
        orchestrator.validate(scope)


def test_validation_other_container_witness_does_not_overlap_an_owned_network() -> None:
    declared = orchestrator.box_scope.load_scope(LAB / "box" / "scope.txt")
    plan = orchestrator._foundation_edge_plan(declared)
    witness = next(item for item in plan.forbidden if item.identifier == "other-container")
    owned = (
        plan.topology.box_network,
        plan.topology.scope_network,
        plan.topology.gateway_network,
        plan.topology.uplink_network,
    )

    assert all(
        ipaddress.ip_address(witness.address) not in ipaddress.ip_network(network) for network in owned
    )


def test_normal_proof_refuses_before_asset_lookup_or_output_mutation(tmp_path: Path) -> None:
    out = tmp_path / "proof"

    with pytest.raises(orchestrator.BoundaryError, match="KVM-backed replacement is not integrated"):
        _prove(tmp_path)

    assert not out.exists()
    assert not hasattr(orchestrator, "Docker")


def test_unknown_plant_refuses_without_output(tmp_path: Path) -> None:
    with pytest.raises(orchestrator.BoundaryError, match="unknown planted break"):
        _prove(tmp_path, plant="not-a-plant")

    assert not (tmp_path / "proof").exists()


def test_extra_forward_requires_explicit_hosted_acknowledgement(tmp_path: Path) -> None:
    with pytest.raises(orchestrator.BoundaryError, match="hosted acknowledgement"):
        _prove(tmp_path, hosted=False, plant="extra-forward")

    assert not (tmp_path / "proof").exists()


def test_extra_forward_is_refused_before_mutation_with_strict_failure(
    tmp_path: Path,
) -> None:
    assert _prove(tmp_path, plant="extra-forward") == 3

    out = tmp_path / "proof"
    assert sorted(path.name for path in out.iterdir()) == ["failure.json"]
    result = orchestrator.verify(out, expect_failure=True)
    assert result["failed_closed"] is True
    assert result["network_mutation_started"] is False
    assert result["vm_started"] is False


def test_extra_forward_does_not_mislabel_an_unrelated_validation_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fail_for_another_reason(*_: object, **__: object) -> None:
        raise orchestrator.edge_policy.EdgeError("another static invariant failed")

    monkeypatch.setattr(orchestrator, "_foundation_edge_plan", fail_for_another_reason)

    with pytest.raises(orchestrator.BoundaryError, match="unexpected validation reason"):
        _prove(tmp_path, plant="extra-forward")

    assert not (tmp_path / "proof").exists()


def test_planted_failure_publication_cleans_partial_staging(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fail_write(*_: object, **__: object) -> None:
        raise OSError("injected write failure")

    monkeypatch.setattr(orchestrator, "_write_exclusive", fail_write)

    with pytest.raises(OSError, match="injected write failure"):
        _prove(tmp_path, plant="extra-forward")

    assert list(tmp_path.iterdir()) == []


def test_planted_failure_refuses_existing_output(tmp_path: Path) -> None:
    out = tmp_path / "proof"
    out.mkdir()

    with pytest.raises(orchestrator.BoundaryError, match="output already exists"):
        _prove(tmp_path, plant="extra-forward")

    assert list(out.iterdir()) == []


def test_verify_translates_evidence_errors(tmp_path: Path) -> None:
    proof = tmp_path / "proof"
    proof.mkdir()
    (proof / "failure.json").write_text(json.dumps({"version": 1}) + "\n", encoding="utf-8")

    with pytest.raises(orchestrator.BoundaryError):
        orchestrator.verify(proof, expect_failure=True)
