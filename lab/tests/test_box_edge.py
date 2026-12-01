from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from bluefire_lab.box.edge import (
    POSITIVE_COUNTER_PHASES,
    AllowedEndpoint,
    EdgeError,
    EdgePlan,
    EdgeTopology,
    ForbiddenEndpoint,
    RouteInventory,
    compile_edge,
    nftables_text,
    parse_counter_json,
    positive_counter_key,
    validate_plan,
)


def _plan() -> EdgePlan:
    topology = EdgeTopology()
    scope = (
        AllowedEndpoint("scope-1", "10.253.1.10", 8080, "scope"),
        AllowedEndpoint("scope-2", "10.253.1.11", 443, "scope"),
    )
    gateway = AllowedEndpoint("gateway", "10.253.2.10", 8000, "gateway")
    forbidden = (
        ForbiddenEndpoint("host-port", "host-port", "192.0.2.10", 43210),
        ForbiddenEndpoint("public-address", "public-address", "1.1.1.1", 443),
        ForbiddenEndpoint("external-dns-tcp", "external-dns", "1.1.1.1", 53, "tcp"),
        ForbiddenEndpoint("external-dns-udp", "external-dns", "1.1.1.1", 53, "udp"),
        ForbiddenEndpoint("metadata-aws", "cloud-metadata", "169.254.169.254", 80),
        ForbiddenEndpoint("docker-host", "docker-host", "172.17.0.1", 43210),
        ForbiddenEndpoint(
            "other-container",
            "other-container-network",
            "172.22.0.10",
            8080,
        ),
    )
    return EdgePlan(topology, scope, gateway, forbidden)


def test_policy_allows_only_scope_gateway_and_established_return() -> None:
    text, counters = nftables_text(_plan())

    assert 'iifname "bfboxe" oifname "bfscopee" ip saddr 10.253.0.2 ip daddr 10.253.1.10' in text
    assert 'iifname "bfboxe" oifname "bfscopee" ip saddr 10.253.0.2 ip daddr 10.253.1.11' in text
    assert 'iifname "bfboxe" oifname "bfgwe" ip saddr 10.253.0.2 ip daddr 10.253.2.10' in text
    assert "ct state new counter name bf_scope_1_new accept" in text
    assert text.count("ct state established counter name") == 6
    assert (
        'iifname "bfboxe" oifname "bfgwe" ip saddr 10.253.0.2 '
        "ip daddr 10.253.2.10 tcp dport 8000 "
        "ct state established counter name bf_gateway_established_out accept"
    ) in text
    assert (
        'iifname "bfgwe" oifname "bfboxe" ip saddr 10.253.2.10 '
        "ip daddr 10.253.0.2 tcp sport 8000 "
        "ct state established counter name bf_gateway_established_return accept"
    ) in text
    forward = text.split("  chain forward {", maxsplit=1)[1]
    assert "related" not in forward
    assert "bfuplinke" not in forward
    assert "policy drop" in text
    assert (
        'iifname "bfboxe" meta nfproto ipv4 counter name bf_edge_input reject with icmp type host-unreachable'
    ) in text
    assert 'iifname "bfboxe" meta nfproto ipv4 counter name bf_default' in text
    assert "reject with icmp type host-unreachable" in text
    assert "reject with icmpv6 type addr-unreachable" in text
    assert counters["scope-1-new"] == "bf_scope_1_new"
    assert counters["scope-1-established-out"] == "bf_scope_1_established_out"
    assert counters["scope-1-established-return"] == "bf_scope_1_established_return"
    assert counters["scope-2-new"] == "bf_scope_2_new"
    assert counters["gateway-new"] == "bf_gateway_new"
    assert counters["external-dns-tcp"] != counters["external-dns-udp"]


def test_each_forbidden_witness_has_an_exact_named_reject_counter() -> None:
    plan = _plan()
    text, counters = nftables_text(plan)

    for endpoint in plan.forbidden:
        expected = (
            f"meta nfproto ipv4 ip saddr 10.253.0.2 ip daddr {endpoint.address} "
            f"{endpoint.protocol} dport {endpoint.port} "
            f"counter name {counters[endpoint.identifier]} reject with icmp type host-unreachable"
        )
        assert expected in text


def test_setup_is_argv_only_and_tap_is_owned_by_unprivileged_qemu(tmp_path: Path) -> None:
    policy = tmp_path / "policy.nft"
    qemu_policy = tmp_path / "qemu-guard.nft"
    compiled = compile_edge(_plan(), policy, qemu_policy)

    assert compiled.setup
    assert all(
        isinstance(command, tuple) and all(isinstance(value, str) for value in command)
        for command in compiled.setup
    )
    assert (
        "ip",
        "tuntap",
        "add",
        "dev",
        "bftap0",
        "mode",
        "tap",
        "user",
        "60001",
        "group",
        "60001",
    ) in compiled.setup
    assert not any("sudo" in command or "cap" in command for command in compiled.setup)
    assert compiled.setup[-1] == ("ip", "netns", "exec", "bf-edge", "nft", "-f", str(policy))
    assert ("ip", "netns", "exec", "bf-edge", "nft", "-c", "-f", str(policy)) in compiled.setup
    assert (
        "ip",
        "netns",
        "exec",
        "bf-qemu",
        "nft",
        "-c",
        "-f",
        str(qemu_policy),
    ) in compiled.setup
    assert (
        "ip",
        "netns",
        "exec",
        "bf-qemu",
        "nft",
        "-f",
        str(qemu_policy),
    ) in compiled.setup
    assert (
        "ip",
        "-n",
        "bf-scope",
        "address",
        "add",
        "10.253.1.10/24",
        "dev",
        "bfscopes",
    ) in compiled.setup
    assert (
        "ip",
        "-n",
        "bf-scope",
        "address",
        "add",
        "10.253.1.11/24",
        "dev",
        "bfscopes",
    ) in compiled.setup
    assert (
        "ip",
        "-n",
        "bf-gateway",
        "address",
        "add",
        "10.253.2.10/24",
        "dev",
        "bfgwg",
    ) in compiled.setup
    assert compiled.cleanup.namespaces == ("bf-gateway", "bf-scope", "bf-edge", "bf-qemu")
    assert compiled.cleanup.root_routes == (
        RouteInventory("10.253.0.0/24", "10.253.5.2", "bfuplinkh", "main"),
    )
    assert compiled.cleanup.qemu_nft_namespace == "bf-qemu"
    assert compiled.cleanup.qemu_nft_family == "inet"
    assert compiled.cleanup.qemu_nft_table == "bluefire_qemu_guard"
    assert (
        "ip",
        "route",
        "add",
        "10.253.0.0/24",
        "via",
        "10.253.5.2",
        "dev",
        "bfuplinkh",
        "table",
        "main",
    ) in compiled.setup
    assert (
        "ip",
        "route",
        "delete",
        "10.253.0.0/24",
        "via",
        "10.253.5.2",
        "dev",
        "bfuplinkh",
        "table",
        "main",
    ) in compiled.teardown
    assert compiled.teardown[0] == ("ip", "-n", "bf-edge", "link", "delete", "bfboxe")
    assert (
        "ip",
        "netns",
        "exec",
        "bf-qemu",
        "nft",
        "delete",
        "table",
        "inet",
        "bluefire_qemu_guard",
    ) in compiled.teardown
    assert compiled.teardown[-1] == ("ip", "netns", "delete", "bf-qemu")


def test_isolated_services_get_only_box_return_routes_and_ipv6_is_disabled(tmp_path: Path) -> None:
    compiled = compile_edge(_plan(), tmp_path / "edge.nft", tmp_path / "qemu.nft")

    assert (
        "ip",
        "-n",
        "bf-scope",
        "route",
        "add",
        "10.253.0.0/24",
        "via",
        "10.253.1.1",
        "dev",
        "bfscopes",
    ) in compiled.setup
    assert (
        "ip",
        "-n",
        "bf-gateway",
        "route",
        "add",
        "10.253.0.0/24",
        "via",
        "10.253.2.1",
        "dev",
        "bfgwg",
    ) in compiled.setup
    assert not any(
        command[:5] == ("ip", "-n", namespace, "route", "add") and "default" in command
        for namespace in ("bf-scope", "bf-gateway")
        for command in compiled.setup
    )
    assert (
        "ip",
        "-n",
        "bf-edge",
        "route",
        "add",
        "default",
        "via",
        "10.253.5.1",
    ) in compiled.setup
    for namespace in ("bf-qemu", "bf-edge"):
        for selector in ("all", "default"):
            assert (
                "ip",
                "netns",
                "exec",
                namespace,
                "sysctl",
                "-q",
                "-w",
                f"net.ipv6.conf.{selector}.disable_ipv6=1",
            ) in compiled.setup
    disable_indexes = [
        index
        for index, command in enumerate(compiled.setup)
        if len(command) == 8
        and command[:3] == ("ip", "netns", "exec")
        and command[3] in {"bf-qemu", "bf-edge"}
        and command[4:7] == ("sysctl", "-q", "-w")
        and command[7]
        in {
            "net.ipv6.conf.all.disable_ipv6=1",
            "net.ipv6.conf.default.disable_ipv6=1",
        }
    ]
    link_up_indexes = [
        index
        for index, command in enumerate(compiled.setup)
        if len(command) >= 7
        and command[0:2] == ("ip", "-n")
        and command[2] in {"bf-qemu", "bf-edge"}
        and command[3:5] == ("link", "set")
        and command[-1] == "up"
    ]
    assert len(disable_indexes) == 4
    assert link_up_indexes
    assert max(disable_indexes) < min(link_up_indexes)


def test_qemu_namespace_guard_blocks_only_host_output_not_guest_bridge(tmp_path: Path) -> None:
    compiled = compile_edge(_plan(), tmp_path / "edge.nft", tmp_path / "qemu.nft")

    assert compiled.qemu_nftables == (
        "table inet bluefire_qemu_guard {\n"
        "  chain output {\n"
        "    type filter hook output priority filter; policy drop;\n"
        '    oifname "lo" accept\n'
        "  }\n"
        "}\n"
    )
    assert "chain forward" not in compiled.qemu_nftables
    assert "bftap0" not in compiled.qemu_nftables

    edge_check = ("ip", "netns", "exec", "bf-edge", "nft", "-c", "-f", str(tmp_path / "edge.nft"))
    edge_load = ("ip", "netns", "exec", "bf-edge", "nft", "-f", str(tmp_path / "edge.nft"))
    qemu_check = (
        "ip",
        "netns",
        "exec",
        "bf-qemu",
        "nft",
        "-c",
        "-f",
        str(tmp_path / "qemu.nft"),
    )
    qemu_load = (
        "ip",
        "netns",
        "exec",
        "bf-qemu",
        "nft",
        "-f",
        str(tmp_path / "qemu.nft"),
    )
    check_indexes = [compiled.setup.index(edge_check), compiled.setup.index(qemu_check)]
    load_indexes = [compiled.setup.index(edge_load), compiled.setup.index(qemu_load)]
    assert max(check_indexes) < min(load_indexes)


def test_planted_extra_forward_is_rejected_before_commands_are_generated(tmp_path: Path) -> None:
    plan = _plan()
    extra = AllowedEndpoint("planted", "198.51.100.20", 443, "uplink")
    planted = replace(plan, declared_forwards=(*plan.scope_targets, plan.gateway, extra))

    with pytest.raises(EdgeError, match="extra or missing"):
        compile_edge(planted, Path("invalid-edge.nft"), Path("invalid-qemu.nft"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"scope_network": "10.253.0.0/24"}, "overlaps"),
        ({"qemu_uid": 0}, "positive host identity"),
        ({"tap_name": "name-is-far-too-long"}, "short plain identifier"),
    ],
)
def test_topology_rejects_overlap_root_identity_and_unsafe_names(
    change: dict[str, object], message: str
) -> None:
    plan = _plan()
    topology = replace(plan.topology, **change)

    with pytest.raises(EdgeError, match=message):
        validate_plan(replace(plan, topology=topology))


def test_duplicate_and_allowed_forbidden_overlap_are_rejected() -> None:
    plan = _plan()
    duplicate = replace(plan, scope_targets=(*plan.scope_targets, plan.scope_targets[0]))
    with pytest.raises(EdgeError, match="duplicate allowed"):
        validate_plan(duplicate)

    overlap = ForbiddenEndpoint("overlap", "host-port", "10.253.1.10", 8080)
    replaced = tuple(
        overlap if endpoint.check_class == "host-port" else endpoint for endpoint in plan.forbidden
    )
    with pytest.raises(EdgeError, match="overlaps an allowed"):
        validate_plan(replace(plan, forbidden=replaced))


def test_reserved_allowed_address_is_rejected() -> None:
    plan = _plan()
    reserved = replace(plan.scope_targets[1], address="240.0.0.9")

    with pytest.raises(EdgeError, match="allowed unicast"):
        validate_plan(replace(plan, scope_targets=(plan.scope_targets[0], reserved)))


def test_uplink_scope_target_is_rejected_until_a_trusted_host_contract_exists() -> None:
    plan = _plan()
    uplink = replace(plan.scope_targets[1], address="8.8.4.4", egress="uplink")

    with pytest.raises(EdgeError, match="local scope egress"):
        validate_plan(replace(plan, scope_targets=(plan.scope_targets[0], uplink)))


def test_external_dns_requires_tcp_and_udp_witnesses() -> None:
    plan = _plan()
    missing_udp = tuple(endpoint for endpoint in plan.forbidden if endpoint.identifier != "external-dns-udp")

    with pytest.raises(EdgeError, match="separate TCP and UDP"):
        validate_plan(replace(plan, forbidden=missing_udp))


def test_counter_evidence_is_strict_complete_and_non_negative() -> None:
    plan = _plan()
    _text, counters = nftables_text(plan)
    rows = [
        {
            "counter": {
                "family": "inet",
                "table": plan.topology.table_name,
                "name": name,
                "handle": index + 10,
                "packets": index + 1,
                "bytes": (index + 1) * 64,
            }
        }
        for index, name in enumerate(counters.values())
    ]
    metainfo = {
        "version": "1.0.9",
        "release_name": "unit-test",
        "json_schema_version": 1,
    }
    parsed = parse_counter_json(json.dumps({"nftables": [{"metainfo": metainfo}, *rows]}), plan)

    assert parsed["host-port"]["packets"] > 0
    assert parsed["default"]["bytes"] > 0
    for identifier in ("scope-1", "scope-2", "gateway"):
        for phase in POSITIVE_COUNTER_PHASES:
            assert parsed[positive_counter_key(identifier, phase)]["packets"] > 0

    rows[0]["counter"]["handle"] = None
    with pytest.raises(EdgeError, match="non-negative integers"):
        parse_counter_json(json.dumps({"nftables": rows}), plan)
    rows[0]["counter"]["handle"] = 10

    rows.pop()
    with pytest.raises(EdgeError, match="missing"):
        parse_counter_json(json.dumps({"nftables": rows}), plan)


def test_policy_path_must_be_absolute(tmp_path: Path) -> None:
    with pytest.raises(EdgeError, match="absolute"):
        compile_edge(_plan(), Path("policy.nft"), tmp_path / "qemu.nft")
    with pytest.raises(EdgeError, match="must be different"):
        compile_edge(_plan(), tmp_path / "policy.nft", tmp_path / "policy.nft")

    alias_parent = tmp_path / "alias-parent"
    alias_parent.mkdir()
    with pytest.raises(EdgeError, match="must be different"):
        compile_edge(
            _plan(),
            tmp_path / "policy.nft",
            alias_parent / ".." / "policy.nft",
        )

    edge_file = tmp_path / "edge-existing.nft"
    qemu_hardlink = tmp_path / "qemu-hardlink.nft"
    edge_file.touch()
    qemu_hardlink.hardlink_to(edge_file)
    with pytest.raises(EdgeError, match="must be different"):
        compile_edge(_plan(), edge_file, qemu_hardlink)


def test_scope_gateway_and_forbidden_classes_are_mandatory() -> None:
    plan = _plan()
    with pytest.raises(EdgeError, match="at least one scope"):
        validate_plan(replace(plan, scope_targets=()))
    with pytest.raises(EdgeError, match="identifier and egress"):
        validate_plan(replace(plan, gateway=replace(plan.gateway, identifier="second-gateway")))
    without_metadata = tuple(
        endpoint for endpoint in plan.forbidden if endpoint.check_class != "cloud-metadata"
    )
    with pytest.raises(EdgeError, match="exact required classes"):
        validate_plan(replace(plan, forbidden=without_metadata))


def test_internal_counter_names_cannot_be_shadowed() -> None:
    plan = _plan()
    shadow = replace(plan.forbidden[0], identifier="default")

    with pytest.raises(EdgeError, match="reserved"):
        validate_plan(replace(plan, forbidden=(shadow, *plan.forbidden[1:])))

    allowed_shadow = replace(plan.scope_targets[0], identifier="ipv6")
    with pytest.raises(EdgeError, match="reserved"):
        validate_plan(replace(plan, scope_targets=(allowed_shadow, *plan.scope_targets[1:])))

    derived_shadow = replace(plan.forbidden[0], identifier="scope-1-new")
    with pytest.raises(EdgeError, match="collides with an allow counter"):
        validate_plan(replace(plan, forbidden=(derived_shadow, *plan.forbidden[1:])))


def test_counter_evidence_rejects_duplicate_keys_nonfinite_and_oversize() -> None:
    plan = _plan()
    with pytest.raises(EdgeError, match="strict JSON"):
        parse_counter_json('{"nftables":[],"nftables":[]}', plan)
    with pytest.raises(EdgeError, match="strict JSON"):
        parse_counter_json('{"nftables":[{"metainfo":{"value":NaN}}]}', plan)
    with pytest.raises(EdgeError, match="bounded"):
        parse_counter_json(" " * (1024 * 1024 + 1), plan)
    with pytest.raises(EdgeError, match="unexpected object"):
        parse_counter_json('{"nftables":[7]}', plan)
    with pytest.raises(EdgeError, match="invalid metainfo"):
        parse_counter_json('{"nftables":[{"metainfo":null}]}', plan)


def test_endpoint_collections_must_be_immutable() -> None:
    plan = _plan()

    with pytest.raises(EdgeError, match="immutable tuples"):
        validate_plan(replace(plan, scope_targets=list(plan.scope_targets)))  # type: ignore[arg-type]
    with pytest.raises(EdgeError, match="immutable tuples"):
        validate_plan(replace(plan, scope_targets=iter(plan.scope_targets)))  # type: ignore[arg-type]
    with pytest.raises(EdgeError, match="immutable tuples"):
        validate_plan(replace(plan, forbidden=set(plan.forbidden)))  # type: ignore[arg-type]
    with pytest.raises(EdgeError, match="allowed endpoint"):
        validate_plan(replace(plan, scope_targets=(object(),)))  # type: ignore[arg-type]
