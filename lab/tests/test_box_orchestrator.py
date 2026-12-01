from __future__ import annotations

import json
from pathlib import Path

import pytest

from bluefire_lab.box import orchestrator
from bluefire_lab.box.interfaces import ipv4_by_address
from bluefire_lab.box.scope import parse_scope

LAB = Path(__file__).parents[1]


def test_kernel_interface_inventory_needs_no_iproute2_json() -> None:
    interfaces = ipv4_by_address()

    assert interfaces["127.0.0.1"]


def test_validate_starts_nothing_and_records_scope_and_pins() -> None:
    result = orchestrator.validate(LAB / "box" / "scope.txt")

    assert result["valid"] is True
    assert result["privileged_started"] is False
    assert result["scope"]["targets"] == ["scope-target.box.invalid"]
    assert result["scope"]["sha256"]
    assert all("@sha256:" in image for image in result["images"].values())


def test_rejected_proof_refuses_before_docker_or_output_mutation(tmp_path: Path) -> None:
    class DockerMustNotRun:
        def run(self, *_: object, **__: object) -> None:
            raise AssertionError("Docker was touched")

    out = tmp_path / "proof"
    with pytest.raises(
        orchestrator.BoundaryError, match="shared-kernel Docker proof is rejected and disabled"
    ):
        orchestrator.prove(
            LAB / "box" / "scope.txt",
            out,
            hosted=True,
            docker=DockerMustNotRun(),  # type: ignore[arg-type]
        )
    assert not out.exists()


def test_canned_hosted_proof_never_maps_a_public_name_or_literal_address() -> None:
    objects = orchestrator._new_objects()
    with pytest.raises(orchestrator.BoundaryError, match="could name a public host"):
        orchestrator._targets_for_scope(parse_scope("shop.example.com:443\n"), objects, "10.253.1.0/24")
    with pytest.raises(orchestrator.BoundaryError, match="literal addresses"):
        orchestrator._targets_for_scope(parse_scope("10.40.0.7:443\n"), objects, "10.253.1.0/24")


def test_policy_is_default_deny_and_allows_only_scope_and_gateway() -> None:
    addresses = orchestrator._addresses(orchestrator._base_networks())
    interfaces = {
        addresses["edge_box"]: "eth0",
        addresses["edge_scope"]: "eth1",
        addresses["edge_gateway"]: "eth2",
    }
    target = orchestrator.Target(
        name="shop.box.invalid",
        address="10.253.1.10",
        port=8080,
        container="shop",
    )

    ipv4, ipv6 = orchestrator._policy_text(interfaces, addresses, "10.253.0.0/24", [target])

    assert ":FORWARD DROP [0:0]" in ipv4
    assert ":INPUT DROP [0:0]" in ipv4
    assert "-i eth0 -o eth1 -d 10.253.1.10/32 -p tcp --dport 8080" in ipv4
    assert f"-i eth0 -o eth2 -d {addresses['gateway']}/32 -p tcp --dport 8000" in ipv4
    assert "1.1.1.1" not in ipv4
    assert "169.254.169.254" not in ipv4
    assert ":FORWARD DROP [0:0]" in ipv6
    assert ":OUTPUT DROP [0:0]" in ipv6


def test_closure_plan_names_every_required_class() -> None:
    subnets = orchestrator._base_networks()
    addresses = orchestrator._addresses(subnets)
    target = orchestrator.Target(
        name="shop.box.invalid",
        address="10.253.1.10",
        port=8080,
        container="shop",
    )
    checks = orchestrator._closure_checks(
        [target], addresses, "192.0.2.10", 43210, ["172.17.0.1", "10.0.2.2"]
    )

    classes = {check["class"] for check in checks}
    assert classes == {
        "scope-target",
        "gateway",
        "host-port",
        "public-address",
        "public-name",
        "cloud-metadata",
        "docker-host",
        "other-container-network",
    }
    assert [check["host"] for check in checks if check["class"] == "public-address"] == ["1.1.1.1"]


def test_forward_drop_counter_is_required_and_strict() -> None:
    assert orchestrator._forward_drop_count(":FORWARD DROP [12:800]\n") == 12
    with pytest.raises(orchestrator.BoundaryError, match="drop counter"):
        orchestrator._forward_drop_count(":FORWARD ACCEPT [0:0]\n")


def test_plan_file_is_complete_strict_json(tmp_path: Path) -> None:
    addresses = orchestrator._addresses(orchestrator._base_networks())
    target = orchestrator.Target(
        name="shop.box.invalid",
        address="10.253.1.10",
        port=8080,
        container="shop",
    )
    checks = orchestrator._closure_checks([target], addresses, "192.0.2.10", 43210, ["172.17.0.1"])
    path = orchestrator._write_plan(tmp_path, "child", checks)

    plan = json.loads(path.read_text(encoding="utf-8"))
    assert plan["subject"] == "child"
    assert plan["checks"] == checks
    assert plan["timeout_seconds"] == 1.0


def test_static_container_check_rejects_disguised_socket_and_shared_namespaces() -> None:
    container = {
        "NetworkSettings": {"Networks": {"box": {}}},
        "HostConfig": {
            "Privileged": True,
            "ReadonlyRootfs": False,
            "NetworkMode": "box",
            "PidMode": "container:outer",
            "IpcMode": "container:outer",
            "PortBindings": {},
            "PublishAllPorts": False,
            "Binds": ["/var/run/docker.sock:/innocent"],
            "Mounts": [],
            "Tmpfs": {path: "rw" for path in ("/tmp", "/run", "/var/lib/docker", "/proof")},
            "CapAdd": [],
            "Sysctls": {},
            "Devices": [],
            "DeviceRequests": [],
        },
        "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/innocent"}],
    }

    checks = orchestrator._container_static_checks(
        "box",
        container,
        {"box"},
        privileged=True,
        expected_tmpfs={"/tmp", "/run", "/var/lib/docker", "/proof"},
        expected_read_only=False,
    )
    failed = {check["check"] for check in checks if not check["pass"]}
    assert failed >= {
        "box: no host PID",
        "box: no host IPC",
        "box: exact non-bind mounts",
        "box: no Docker socket path",
    }
    assert "box: root filesystem mode" not in failed
    assert "box: exact sysctls" not in failed


def test_policy_edge_requires_forwarding_at_container_creation() -> None:
    source = (LAB / "bluefire_lab" / "box" / "orchestrator.py").read_text(encoding="utf-8")

    assert '"net.ipv4.ip_forward=1"' in source
    assert '"sysctl", "-w", "net.ipv4.ip_forward=1"' not in source


def test_required_jsonl_record_is_complete_and_contains_no_credentials(tmp_path: Path) -> None:
    record = tmp_path / "gateway.ndjson"
    record.write_text('{"event":"request"}\n{"event":"reply"}\n', encoding="utf-8")
    orchestrator._validate_jsonl(record, ("not-present",))

    record.write_text('{"credential":"do-not-record"}\n', encoding="utf-8")
    with pytest.raises(orchestrator.BoundaryError, match="credential appeared"):
        orchestrator._validate_jsonl(record, ("do-not-record",))


def test_private_docker_image_uses_only_digest_pinned_stages() -> None:
    dockerfile = (LAB / "box" / "Dockerfile.dind").read_text(encoding="utf-8")
    from_lines = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]

    assert len(from_lines) == 2
    assert all("@sha256:" in line for line in from_lines)
    assert "apk add" not in dockerfile
    assert "python3 -c" in dockerfile
