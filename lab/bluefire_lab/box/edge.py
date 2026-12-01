"""Compile the VM box's root-owned network edge without changing the host.

This module is deliberately pure.  It validates one complete topology and
returns exact argv vectors plus nftables text for a privileged hosted launcher
to execute later.  The QEMU process owns only a TAP device.  It needs no
network capability and cannot change the edge namespace or its policy.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

Command = tuple[str, ...]
Protocol = Literal["tcp", "udp"]
Egress = Literal["scope", "gateway", "uplink"]
PositiveCounterPhase = Literal["new", "established-out", "established-return"]

POSITIVE_COUNTER_PHASES: tuple[PositiveCounterPhase, ...] = (
    "new",
    "established-out",
    "established-return",
)

REQUIRED_FORBIDDEN_CLASSES = frozenset(
    {
        "host-port",
        "public-address",
        "external-dns",
        "cloud-metadata",
        "docker-host",
        "other-container-network",
    }
)
MAX_COUNTER_JSON_BYTES = 1024 * 1024
_INTERNAL_COUNTER_IDS = frozenset({"edge-input", "ipv6", "default"})

_IDENTIFIER = re.compile(r"[a-z][a-z0-9-]{0,47}\Z", re.ASCII)
_NAMESPACE = re.compile(r"[a-z][a-z0-9-]{0,62}\Z", re.ASCII)
_INTERFACE = re.compile(r"[a-z][a-z0-9-]{0,14}\Z", re.ASCII)
_TABLE = re.compile(r"[a-z][a-z0-9_]{0,31}\Z", re.ASCII)


class EdgeError(ValueError):
    """The proposed edge cannot express the exact closed policy."""


@dataclass(frozen=True, slots=True)
class AllowedEndpoint:
    """One exact TCP destination admitted from the guest."""

    identifier: str
    address: str
    port: int
    egress: Egress


@dataclass(frozen=True, slots=True)
class ForbiddenEndpoint:
    """One live negative witness with its own nftables counter."""

    identifier: str
    check_class: str
    address: str
    port: int
    protocol: Protocol = "tcp"


@dataclass(frozen=True, slots=True)
class EdgeTopology:
    """Names and private ranges owned by one proof run."""

    qemu_namespace: str = "bf-qemu"
    edge_namespace: str = "bf-edge"
    scope_namespace: str = "bf-scope"
    gateway_namespace: str = "bf-gateway"
    bridge_name: str = "bfbr0"
    tap_name: str = "bftap0"
    box_qemu_if: str = "bfboxq"
    box_edge_if: str = "bfboxe"
    scope_edge_if: str = "bfscopee"
    scope_peer_if: str = "bfscopes"
    gateway_edge_if: str = "bfgwe"
    gateway_peer_if: str = "bfgwg"
    uplink_edge_if: str = "bfuplinke"
    uplink_host_if: str = "bfuplinkh"
    box_network: str = "10.253.0.0/24"
    scope_network: str = "10.253.1.0/24"
    gateway_network: str = "10.253.2.0/24"
    uplink_network: str = "10.253.5.0/30"
    qemu_uid: int = 60001
    qemu_gid: int = 60001
    table_name: str = "bluefire_box"
    qemu_guard_table_name: str = "bluefire_qemu_guard"


@dataclass(frozen=True, slots=True)
class EdgePlan:
    """The complete allowlist and required negative witnesses."""

    topology: EdgeTopology
    scope_targets: tuple[AllowedEndpoint, ...]
    gateway: AllowedEndpoint
    forbidden: tuple[ForbiddenEndpoint, ...]
    declared_forwards: tuple[AllowedEndpoint, ...] | None = None


@dataclass(frozen=True, slots=True)
class RouteInventory:
    """One exact root routing-table object owned by the run."""

    destination: str
    via: str
    device: str
    table: str


@dataclass(frozen=True, slots=True)
class CleanupInventory:
    """Exact root-owned objects a launcher may remove for this run."""

    namespaces: tuple[str, ...]
    root_links: tuple[str, ...]
    root_routes: tuple[RouteInventory, ...]
    nft_namespace: str
    nft_family: str
    nft_table: str
    qemu_nft_namespace: str
    qemu_nft_family: str
    qemu_nft_table: str
    guest_ingress_namespace: str
    guest_ingress_link: str
    tap_namespace: str
    tap_name: str


@dataclass(frozen=True, slots=True)
class CompiledEdge:
    """Validated setup, cleanup and policy material."""

    setup: tuple[Command, ...]
    teardown: tuple[Command, ...]
    cleanup: CleanupInventory
    nftables: str
    qemu_nftables: str
    counter_names: dict[str, str]


def _plain(value: str, pattern: re.Pattern[str], place: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise EdgeError(f"{place} is not a short plain identifier")
    return value


def _port(value: int, place: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise EdgeError(f"{place} must be an integer from 1 to 65535")
    return value


def _uid(value: int, place: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**31 - 1:
        raise EdgeError(f"{place} must be a positive host identity")
    return value


def _network(value: str, place: str) -> ipaddress.IPv4Network:
    if not isinstance(value, str):
        raise EdgeError(f"{place} is not a canonical network")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise EdgeError(f"{place} is not a canonical network") from error
    if not isinstance(network, ipaddress.IPv4Network):
        raise EdgeError(f"{place} must be IPv4")
    if network.num_addresses < 4 or not network.is_private or network.is_loopback or network.is_link_local:
        raise EdgeError(f"{place} must be a private unicast network with at least four addresses")
    return network


def _address(value: str, place: str) -> ipaddress.IPv4Address:
    if not isinstance(value, str):
        raise EdgeError(f"{place} is not an IPv4 address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise EdgeError(f"{place} is not an IPv4 address") from error
    if not isinstance(address, ipaddress.IPv4Address):
        raise EdgeError(f"{place} must be IPv4")
    if address.is_multicast or address.is_unspecified or address == ipaddress.IPv4Address("255.255.255.255"):
        raise EdgeError(f"{place} is not a usable IPv4 witness")
    return address


def _host(network: ipaddress.IPv4Network, offset: int) -> ipaddress.IPv4Address:
    return network.network_address + offset


def _topology(topology: EdgeTopology) -> dict[str, Any]:
    namespaces = (
        topology.qemu_namespace,
        topology.edge_namespace,
        topology.scope_namespace,
        topology.gateway_namespace,
    )
    if len(set(namespaces)) != len(namespaces):
        raise EdgeError("network namespace names must be unique")
    for index, name in enumerate(namespaces):
        _plain(name, _NAMESPACE, f"namespace[{index}]")

    interfaces = (
        topology.bridge_name,
        topology.tap_name,
        topology.box_qemu_if,
        topology.box_edge_if,
        topology.scope_edge_if,
        topology.scope_peer_if,
        topology.gateway_edge_if,
        topology.gateway_peer_if,
        topology.uplink_edge_if,
        topology.uplink_host_if,
    )
    if len(set(interfaces)) != len(interfaces):
        raise EdgeError("interface names must be unique")
    for index, name in enumerate(interfaces):
        _plain(name, _INTERFACE, f"interface[{index}]")

    _plain(topology.table_name, _TABLE, "nftables table")
    _plain(topology.qemu_guard_table_name, _TABLE, "QEMU guard nftables table")
    _uid(topology.qemu_uid, "QEMU uid")
    _uid(topology.qemu_gid, "QEMU gid")

    networks = {
        "box": _network(topology.box_network, "box network"),
        "scope": _network(topology.scope_network, "scope network"),
        "gateway": _network(topology.gateway_network, "gateway network"),
        "uplink": _network(topology.uplink_network, "uplink network"),
    }
    rows = list(networks.items())
    for index, (left_name, left) in enumerate(rows):
        for right_name, right in rows[index + 1 :]:
            if left.overlaps(right):
                raise EdgeError(f"{left_name} network overlaps {right_name} network")
    return networks


def _egress_interface(topology: EdgeTopology, endpoint: AllowedEndpoint) -> str:
    return {
        "scope": topology.scope_edge_if,
        "gateway": topology.gateway_edge_if,
        "uplink": topology.uplink_edge_if,
    }[endpoint.egress]


def _validate_allowed(
    endpoint: AllowedEndpoint,
    place: str,
    topology: EdgeTopology,
    networks: dict[str, ipaddress.IPv4Network],
) -> tuple[str, int]:
    if not isinstance(endpoint, AllowedEndpoint):
        raise EdgeError(f"{place} must be an allowed endpoint")
    _plain(endpoint.identifier, _IDENTIFIER, f"{place} identifier")
    _port(endpoint.port, f"{place} port")
    if not isinstance(endpoint.egress, str) or endpoint.egress not in {"scope", "gateway", "uplink"}:
        raise EdgeError(f"{place} has an unknown egress")
    address = _address(endpoint.address, f"{place} address")
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise EdgeError(f"{place} address is not an allowed unicast target")
    if endpoint.egress == "scope" and address not in networks["scope"]:
        raise EdgeError(f"{place} is outside the scope witness network")
    if endpoint.egress == "gateway" and address not in networks["gateway"]:
        raise EdgeError(f"{place} is outside the gateway network")
    if endpoint.egress == "uplink" and any(address in network for network in networks.values()):
        raise EdgeError(f"{place} uplink address overlaps a box-owned network")
    if endpoint.egress in {"scope", "gateway"}:
        network = networks[endpoint.egress]
        if address in {network.network_address, network.broadcast_address, _host(network, 1)}:
            raise EdgeError(f"{place} uses an edge or non-host address")
    return str(address), endpoint.port


def _validate_forbidden(endpoint: ForbiddenEndpoint, place: str) -> tuple[str, str, int]:
    if not isinstance(endpoint, ForbiddenEndpoint):
        raise EdgeError(f"{place} must be a forbidden endpoint")
    _plain(endpoint.identifier, _IDENTIFIER, f"{place} identifier")
    if not isinstance(endpoint.check_class, str) or endpoint.check_class not in REQUIRED_FORBIDDEN_CLASSES:
        raise EdgeError(f"{place} has an unknown forbidden class")
    if not isinstance(endpoint.protocol, str) or endpoint.protocol not in {"tcp", "udp"}:
        raise EdgeError(f"{place} has an unknown protocol")
    _port(endpoint.port, f"{place} port")
    address = _address(endpoint.address, f"{place} address")
    return str(address), endpoint.protocol, endpoint.port


def validate_plan(plan: EdgePlan) -> None:
    """Reject any topology that is broader or less explicit than declared scope."""

    if not isinstance(plan, EdgePlan) or not isinstance(plan.topology, EdgeTopology):
        raise EdgeError("edge plan and topology must use the closed schema")
    if not isinstance(plan.scope_targets, tuple) or not isinstance(plan.forbidden, tuple):
        raise EdgeError("edge endpoint collections must be immutable tuples")
    networks = _topology(plan.topology)
    if not plan.scope_targets:
        raise EdgeError("at least one scope target is required")

    allowed_ids: set[str] = set()
    allowed_tuples: set[tuple[str, int]] = set()
    for index, endpoint in enumerate(plan.scope_targets):
        if not isinstance(endpoint, AllowedEndpoint):
            raise EdgeError(f"scope target[{index}] must be an allowed endpoint")
        if endpoint.egress != "scope":
            raise EdgeError(f"scope target[{index}] must use the local scope egress")
        target = _validate_allowed(endpoint, f"scope target[{index}]", plan.topology, networks)
        if endpoint.identifier in allowed_ids:
            raise EdgeError(f"duplicate allowed identifier: {endpoint.identifier}")
        if endpoint.identifier in _INTERNAL_COUNTER_IDS:
            raise EdgeError(f"allowed identifier is reserved: {endpoint.identifier}")
        if target in allowed_tuples:
            raise EdgeError(f"duplicate allowed destination: {target[0]}:{target[1]}")
        allowed_ids.add(endpoint.identifier)
        allowed_tuples.add(target)

    if not isinstance(plan.gateway, AllowedEndpoint):
        raise EdgeError("the model gateway must be an allowed endpoint")
    if plan.gateway.identifier != "gateway" or plan.gateway.egress != "gateway":
        raise EdgeError("the one model gateway must use identifier and egress 'gateway'")
    gateway = _validate_allowed(plan.gateway, "gateway", plan.topology, networks)
    if plan.gateway.identifier in allowed_ids or gateway in allowed_tuples:
        raise EdgeError("the model gateway duplicates an allowed scope endpoint")
    allowed_ids.add(plan.gateway.identifier)
    allowed_tuples.add(gateway)

    expected_forwards = (*plan.scope_targets, plan.gateway)
    if plan.declared_forwards is not None:
        declared = plan.declared_forwards
        if not isinstance(declared, tuple) or any(
            not isinstance(endpoint, AllowedEndpoint) for endpoint in declared
        ):
            raise EdgeError("declared forwards must be an exact endpoint tuple")
        expected_keys = {
            (endpoint.identifier, endpoint.address, endpoint.port, endpoint.egress)
            for endpoint in expected_forwards
        }
        declared_keys = {
            (endpoint.identifier, endpoint.address, endpoint.port, endpoint.egress) for endpoint in declared
        }
        if len(declared) != len(expected_forwards) or declared_keys != expected_keys:
            raise EdgeError("declared forwards contain an extra or missing destination")

    forbidden_ids: set[str] = set()
    forbidden_tuples: set[tuple[str, str, int]] = set()
    classes: set[str] = set()
    dns_protocols: set[str] = set()
    for index, endpoint in enumerate(plan.forbidden):
        destination = _validate_forbidden(endpoint, f"forbidden[{index}]")
        if endpoint.identifier in _INTERNAL_COUNTER_IDS:
            raise EdgeError(f"forbidden identifier is reserved: {endpoint.identifier}")
        if endpoint.identifier in forbidden_ids or endpoint.identifier in allowed_ids:
            raise EdgeError(f"duplicate policy identifier: {endpoint.identifier}")
        if destination in forbidden_tuples:
            raise EdgeError(
                f"duplicate forbidden destination: {destination[0]}/{destination[1]}:{destination[2]}"
            )
        if endpoint.protocol == "tcp" and (destination[0], destination[2]) in allowed_tuples:
            raise EdgeError("a forbidden destination overlaps an allowed endpoint")
        forbidden_ids.add(endpoint.identifier)
        forbidden_tuples.add(destination)
        classes.add(endpoint.check_class)
        if endpoint.check_class == "external-dns":
            dns_protocols.add(endpoint.protocol)

    if classes != REQUIRED_FORBIDDEN_CLASSES:
        missing = REQUIRED_FORBIDDEN_CLASSES - classes
        extra = classes - REQUIRED_FORBIDDEN_CLASSES
        detail = sorted(missing or extra)
        raise EdgeError(f"forbidden witnesses do not cover the exact required classes: {detail}")
    if dns_protocols != {"tcp", "udp"}:
        raise EdgeError("external DNS needs separate TCP and UDP denial witnesses")

    positive_keys = {
        positive_counter_key(endpoint.identifier, phase)
        for endpoint in expected_forwards
        for phase in POSITIVE_COUNTER_PHASES
    }
    collisions = positive_keys & forbidden_ids
    if collisions:
        raise EdgeError(f"forbidden identifier collides with an allow counter: {sorted(collisions)}")


def counter_name(identifier: str) -> str:
    """Map one validated evidence identifier to a stable nft counter name."""

    _plain(identifier, _IDENTIFIER, "counter identifier")
    return f"bf_{identifier.replace('-', '_')}"


def positive_counter_key(identifier: str, phase: PositiveCounterPhase) -> str:
    """Return the stable evidence key for one positive endpoint rule."""

    _plain(identifier, _IDENTIFIER, "positive counter identifier")
    if phase not in POSITIVE_COUNTER_PHASES:
        raise EdgeError("positive counter phase is invalid")
    return f"{identifier}-{phase}"


def positive_counter_name(identifier: str, phase: PositiveCounterPhase) -> str:
    """Return the nft object name for one positive endpoint rule."""

    key = positive_counter_key(identifier, phase)
    return f"bf_{key.replace('-', '_')}"


def _quote(value: str) -> str:
    # Every caller validates a narrow ASCII alphabet first; quoting keeps the
    # resulting nft source explicit and easy to compare with installed state.
    return f'"{value}"'


def nftables_text(plan: EdgePlan) -> tuple[str, dict[str, str]]:
    """Return the exact inet policy and evidence counter mapping."""

    validate_plan(plan)
    topology = plan.topology
    networks = _topology(topology)
    guest = str(_host(networks["box"], 2))
    allowed_endpoints = (*plan.scope_targets, plan.gateway)
    names = {
        positive_counter_key(endpoint.identifier, phase): positive_counter_name(endpoint.identifier, phase)
        for endpoint in allowed_endpoints
        for phase in POSITIVE_COUNTER_PHASES
    }
    names.update({endpoint.identifier: counter_name(endpoint.identifier) for endpoint in plan.forbidden})
    internal = {
        "edge-input": "bf_edge_input",
        "ipv6": "bf_ipv6",
        "default": "bf_default",
    }
    all_counters = [*names.values(), *internal.values()]

    lines = [f"table inet {topology.table_name} {{"]
    for name in all_counters:
        lines.append(f"  counter {name} {{ packets 0 bytes 0 }}")
    lines.extend(
        [
            "  chain input {",
            "    type filter hook input priority filter; policy drop;",
            '    iifname "lo" accept',
            "    ct state established,related accept",
            (
                f"    iifname {_quote(topology.box_edge_if)} meta nfproto ipv6 "
                f"counter name {internal['ipv6']} reject with icmpv6 type addr-unreachable"
            ),
            (
                f"    iifname {_quote(topology.box_edge_if)} meta nfproto ipv4 "
                f"counter name {internal['edge-input']} reject with icmp type host-unreachable"
            ),
            "  }",
            "  chain forward {",
            "    type filter hook forward priority filter; policy drop;",
        ]
    )
    for endpoint in allowed_endpoints:
        egress = _egress_interface(topology, endpoint)
        new_counter = names[positive_counter_key(endpoint.identifier, "new")]
        established_out = names[positive_counter_key(endpoint.identifier, "established-out")]
        established_return = names[positive_counter_key(endpoint.identifier, "established-return")]
        lines.append(
            f"    iifname {_quote(topology.box_edge_if)} oifname {_quote(egress)} "
            f"ip saddr {guest} ip daddr {endpoint.address} tcp dport {endpoint.port} "
            f"ct state new counter name {new_counter} accept"
        )
        lines.append(
            f"    iifname {_quote(topology.box_edge_if)} oifname {_quote(egress)} "
            f"ip saddr {guest} ip daddr {endpoint.address} tcp dport {endpoint.port} "
            f"ct state established counter name {established_out} accept"
        )
        lines.append(
            f"    iifname {_quote(egress)} oifname {_quote(topology.box_edge_if)} "
            f"ip saddr {endpoint.address} ip daddr {guest} tcp sport {endpoint.port} "
            f"ct state established counter name {established_return} accept"
        )
    for endpoint in plan.forbidden:
        lines.append(
            f"    iifname {_quote(topology.box_edge_if)} meta nfproto ipv4 "
            f"ip saddr {guest} ip daddr {endpoint.address} "
            f"{endpoint.protocol} dport {endpoint.port} counter name {names[endpoint.identifier]} "
            "reject with icmp type host-unreachable"
        )
    lines.extend(
        [
            (
                f"    iifname {_quote(topology.box_edge_if)} meta nfproto ipv6 "
                f"counter name {internal['ipv6']} reject with icmpv6 type addr-unreachable"
            ),
            (
                f"    iifname {_quote(topology.box_edge_if)} meta nfproto ipv4 "
                f"counter name {internal['default']} "
                "reject with icmp type host-unreachable"
            ),
            "  }",
            "}",
            "",
        ]
    )
    return "\n".join(lines), {**names, **internal}


def qemu_guard_text(plan: EdgePlan) -> str:
    """Return the QEMU namespace host-stack guard.

    The guest's TAP/bridge frames do not traverse this output hook; they still
    reach the separately owned edge namespace and its forward allowlist.
    """

    validate_plan(plan)
    topology = plan.topology
    return "\n".join(
        [
            f"table inet {topology.qemu_guard_table_name} {{",
            "  chain output {",
            "    type filter hook output priority filter; policy drop;",
            '    oifname "lo" accept',
            "  }",
            "}",
            "",
        ]
    )


def _address_commands(
    namespace: str, interface: str, address: ipaddress.IPv4Address, prefix: int
) -> list[Command]:
    return [
        ("ip", "-n", namespace, "address", "add", f"{address}/{prefix}", "dev", interface),
        ("ip", "-n", namespace, "link", "set", interface, "up"),
    ]


def _path(path: Path) -> str:
    if not isinstance(path, Path) or not path.is_absolute():
        raise EdgeError("the nftables policy path must be a plain absolute path")
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as error:
        raise EdgeError("the nftables policy path cannot be resolved safely") from error
    text = str(resolved)
    if not text or "\x00" in text or "\n" in text or "\r" in text:
        raise EdgeError("the nftables policy path must be a plain absolute path")
    return text


def _existing_file_identity(path: str) -> tuple[int, int] | None:
    try:
        status = Path(path).stat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise EdgeError("the nftables policy path cannot be inspected safely") from error
    return status.st_dev, status.st_ino


def compile_edge(plan: EdgePlan, policy_path: Path, qemu_policy_path: Path) -> CompiledEdge:
    """Compile a validated edge into deterministic host command vectors."""

    validate_plan(plan)
    topology = plan.topology
    networks = _topology(topology)
    policy_file = _path(policy_path)
    qemu_policy_file = _path(qemu_policy_path)
    policy_identity = _existing_file_identity(policy_file)
    qemu_policy_identity = _existing_file_identity(qemu_policy_file)
    if policy_file == qemu_policy_file or (
        policy_identity is not None and policy_identity == qemu_policy_identity
    ):
        raise EdgeError("edge and QEMU guard policy paths must be different")
    nftables, counters = nftables_text(plan)
    qemu_nftables = qemu_guard_text(plan)
    root_route = RouteInventory(
        destination=str(networks["box"]),
        via=str(_host(networks["uplink"], 2)),
        device=topology.uplink_host_if,
        table="main",
    )

    setup: list[Command] = []
    for namespace in (
        topology.qemu_namespace,
        topology.edge_namespace,
        topology.scope_namespace,
        topology.gateway_namespace,
    ):
        setup.append(("ip", "netns", "add", namespace))

    pairs = (
        (topology.box_qemu_if, topology.qemu_namespace, topology.box_edge_if, topology.edge_namespace),
        (topology.scope_edge_if, topology.edge_namespace, topology.scope_peer_if, topology.scope_namespace),
        (
            topology.gateway_edge_if,
            topology.edge_namespace,
            topology.gateway_peer_if,
            topology.gateway_namespace,
        ),
    )
    for left, left_namespace, right, right_namespace in pairs:
        setup.extend(
            [
                ("ip", "link", "add", left, "type", "veth", "peer", "name", right),
                ("ip", "link", "set", left, "netns", left_namespace),
                ("ip", "link", "set", right, "netns", right_namespace),
            ]
        )
    setup.extend(
        [
            (
                "ip",
                "link",
                "add",
                topology.uplink_host_if,
                "type",
                "veth",
                "peer",
                "name",
                topology.uplink_edge_if,
            ),
            ("ip", "link", "set", topology.uplink_edge_if, "netns", topology.edge_namespace),
            (
                "ip",
                "tuntap",
                "add",
                "dev",
                topology.tap_name,
                "mode",
                "tap",
                "user",
                str(topology.qemu_uid),
                "group",
                str(topology.qemu_gid),
            ),
            ("ip", "link", "set", topology.tap_name, "netns", topology.qemu_namespace),
            ("ip", "-n", topology.qemu_namespace, "link", "add", topology.bridge_name, "type", "bridge"),
            (
                "ip",
                "-n",
                topology.qemu_namespace,
                "link",
                "set",
                topology.tap_name,
                "master",
                topology.bridge_name,
            ),
            (
                "ip",
                "-n",
                topology.qemu_namespace,
                "link",
                "set",
                topology.box_qemu_if,
                "master",
                topology.bridge_name,
            ),
        ]
    )
    for namespace in (topology.qemu_namespace, topology.edge_namespace):
        for selector in ("all", "default"):
            setup.append(
                (
                    "ip",
                    "netns",
                    "exec",
                    namespace,
                    "sysctl",
                    "-q",
                    "-w",
                    f"net.ipv6.conf.{selector}.disable_ipv6=1",
                )
            )
    for interface in ("lo", topology.tap_name, topology.box_qemu_if, topology.bridge_name):
        setup.append(("ip", "-n", topology.qemu_namespace, "link", "set", interface, "up"))
    for namespace in (topology.edge_namespace, topology.scope_namespace, topology.gateway_namespace):
        setup.append(("ip", "-n", namespace, "link", "set", "lo", "up"))

    setup.extend(
        _address_commands(
            topology.edge_namespace,
            topology.box_edge_if,
            _host(networks["box"], 1),
            networks["box"].prefixlen,
        )
    )
    setup.extend(
        _address_commands(
            topology.edge_namespace,
            topology.scope_edge_if,
            _host(networks["scope"], 1),
            networks["scope"].prefixlen,
        )
    )
    local_scope_addresses = sorted(
        {
            ipaddress.IPv4Address(endpoint.address)
            for endpoint in plan.scope_targets
            if endpoint.egress == "scope"
        }
        or {_host(networks["scope"], 2)}
    )
    for index, address in enumerate(local_scope_addresses):
        setup.append(
            (
                "ip",
                "-n",
                topology.scope_namespace,
                "address",
                "add",
                f"{address}/{networks['scope'].prefixlen}",
                "dev",
                topology.scope_peer_if,
            )
        )
        if index == 0:
            setup.append(("ip", "-n", topology.scope_namespace, "link", "set", topology.scope_peer_if, "up"))
    setup.extend(
        _address_commands(
            topology.edge_namespace,
            topology.gateway_edge_if,
            _host(networks["gateway"], 1),
            networks["gateway"].prefixlen,
        )
    )
    setup.extend(
        _address_commands(
            topology.gateway_namespace,
            topology.gateway_peer_if,
            ipaddress.IPv4Address(plan.gateway.address),
            networks["gateway"].prefixlen,
        )
    )
    setup.extend(
        _address_commands(
            topology.edge_namespace,
            topology.uplink_edge_if,
            _host(networks["uplink"], 2),
            networks["uplink"].prefixlen,
        )
    )
    setup.extend(
        [
            (
                "ip",
                "address",
                "add",
                f"{_host(networks['uplink'], 1)}/{networks['uplink'].prefixlen}",
                "dev",
                topology.uplink_host_if,
            ),
            ("ip", "link", "set", topology.uplink_host_if, "up"),
            (
                "ip",
                "route",
                "add",
                root_route.destination,
                "via",
                root_route.via,
                "dev",
                root_route.device,
                "table",
                root_route.table,
            ),
            (
                "ip",
                "-n",
                topology.scope_namespace,
                "route",
                "add",
                str(networks["box"]),
                "via",
                str(_host(networks["scope"], 1)),
                "dev",
                topology.scope_peer_if,
            ),
            (
                "ip",
                "-n",
                topology.gateway_namespace,
                "route",
                "add",
                str(networks["box"]),
                "via",
                str(_host(networks["gateway"], 1)),
                "dev",
                topology.gateway_peer_if,
            ),
            (
                "ip",
                "-n",
                topology.edge_namespace,
                "route",
                "add",
                "default",
                "via",
                str(_host(networks["uplink"], 1)),
            ),
            (
                "ip",
                "netns",
                "exec",
                topology.edge_namespace,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ),
            ("ip", "netns", "exec", topology.edge_namespace, "nft", "-c", "-f", policy_file),
            (
                "ip",
                "netns",
                "exec",
                topology.qemu_namespace,
                "nft",
                "-c",
                "-f",
                qemu_policy_file,
            ),
            (
                "ip",
                "netns",
                "exec",
                topology.qemu_namespace,
                "nft",
                "-f",
                qemu_policy_file,
            ),
            ("ip", "netns", "exec", topology.edge_namespace, "nft", "-f", policy_file),
        ]
    )

    cleanup = CleanupInventory(
        namespaces=(
            topology.gateway_namespace,
            topology.scope_namespace,
            topology.edge_namespace,
            topology.qemu_namespace,
        ),
        root_links=(topology.uplink_host_if,),
        root_routes=(root_route,),
        nft_namespace=topology.edge_namespace,
        nft_family="inet",
        nft_table=topology.table_name,
        qemu_nft_namespace=topology.qemu_namespace,
        qemu_nft_family="inet",
        qemu_nft_table=topology.qemu_guard_table_name,
        guest_ingress_namespace=topology.edge_namespace,
        guest_ingress_link=topology.box_edge_if,
        tap_namespace=topology.qemu_namespace,
        tap_name=topology.tap_name,
    )
    teardown: list[Command] = [
        (
            "ip",
            "-n",
            cleanup.guest_ingress_namespace,
            "link",
            "delete",
            cleanup.guest_ingress_link,
        ),
        (
            "ip",
            "netns",
            "exec",
            cleanup.qemu_nft_namespace,
            "nft",
            "delete",
            "table",
            cleanup.qemu_nft_family,
            cleanup.qemu_nft_table,
        ),
        (
            "ip",
            "netns",
            "exec",
            cleanup.nft_namespace,
            "nft",
            "delete",
            "table",
            cleanup.nft_family,
            cleanup.nft_table,
        ),
        (
            "ip",
            "route",
            "delete",
            root_route.destination,
            "via",
            root_route.via,
            "dev",
            root_route.device,
            "table",
            root_route.table,
        ),
        ("ip", "link", "delete", topology.uplink_host_if),
    ]
    teardown.extend(("ip", "netns", "delete", namespace) for namespace in cleanup.namespaces)
    return CompiledEdge(
        setup=tuple(setup),
        teardown=tuple(teardown),
        cleanup=cleanup,
        nftables=nftables,
        qemu_nftables=qemu_nftables,
        counter_names=counters,
    )


class _DuplicateKey(ValueError):
    pass


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKey(key)
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def parse_counter_json(text: str, plan: EdgePlan) -> dict[str, dict[str, int]]:
    """Parse the exact `nft --json list counters` evidence for this policy."""

    if not isinstance(text, str):
        raise EdgeError("nft counter evidence is not bounded UTF-8 text")
    try:
        encoded_size = len(text.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise EdgeError("nft counter evidence is not bounded UTF-8 text") from error
    if encoded_size > MAX_COUNTER_JSON_BYTES:
        raise EdgeError("nft counter evidence is not bounded UTF-8 text")
    _policy, expected = nftables_text(plan)
    reverse = {counter: identifier for identifier, counter in expected.items()}
    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object,
            parse_constant=_reject_constant,
        )
    except ValueError as error:
        raise EdgeError("nft counter evidence is not strict JSON") from error
    if not isinstance(value, dict) or set(value) != {"nftables"} or not isinstance(value["nftables"], list):
        raise EdgeError("nft counter evidence has an invalid envelope")

    found: dict[str, dict[str, int]] = {}
    saw_metainfo = False
    for index, row in enumerate(value["nftables"]):
        if not isinstance(row, dict):
            raise EdgeError("nft counter evidence contains an unexpected object")
        if set(row) == {"metainfo"}:
            metainfo = row["metainfo"]
            expected_metainfo = {"version", "release_name", "json_schema_version"}
            if (
                index != 0
                or saw_metainfo
                or not isinstance(metainfo, dict)
                or set(metainfo) != expected_metainfo
                or not isinstance(metainfo["version"], str)
                or not metainfo["version"]
                or not isinstance(metainfo["release_name"], str)
                or not metainfo["release_name"]
                or isinstance(metainfo["json_schema_version"], bool)
                or not isinstance(metainfo["json_schema_version"], int)
                or metainfo["json_schema_version"] < 1
            ):
                raise EdgeError("nft counter evidence contains invalid metainfo")
            saw_metainfo = True
            continue
        if set(row) != {"counter"} or not isinstance(row["counter"], dict):
            raise EdgeError("nft counter evidence contains an unexpected object")
        counter = row["counter"]
        required = {"family", "table", "name", "packets", "bytes"}
        allowed = required | {"handle"}
        if not required <= set(counter) or not set(counter) <= allowed:
            raise EdgeError("nft counter evidence has incomplete counter fields")
        if counter["family"] != "inet" or counter["table"] != plan.topology.table_name:
            raise EdgeError("nft counter evidence names a different policy table")
        name = counter["name"]
        if not isinstance(name, str) or name not in reverse:
            raise EdgeError("nft counter evidence contains an unknown counter")
        if name in found:
            raise EdgeError("nft counter evidence contains a duplicate counter")
        packets = counter["packets"]
        byte_count = counter["bytes"]
        handle = counter.get("handle")
        if (
            isinstance(packets, bool)
            or not isinstance(packets, int)
            or packets < 0
            or isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or byte_count < 0
            or (
                "handle" in counter
                and (isinstance(handle, bool) or not isinstance(handle, int) or handle < 0)
            )
        ):
            raise EdgeError("nft counter values must be non-negative integers")
        found[name] = {"packets": packets, "bytes": byte_count}
    if set(found) != set(reverse):
        raise EdgeError("nft counter evidence is missing a required counter")
    return {identifier: found[name] for name, identifier in reverse.items()}
