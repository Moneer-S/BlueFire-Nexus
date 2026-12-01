"""Build and prove the box boundary on an acknowledged throwaway host.

The implementation owns its Docker objects by an exact run label and name
prefix. It never mounts the host Docker socket into the box. The only
privileged container is that box's private Docker daemon; the enforcing edge
is a separate namespace with only the network-administration capability.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import scope as box_scope

PYTHON_BASE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
DIND_BASE = "docker:28.0.4-dind@sha256:4de6a5668da5d138bf9c18b29d2702e43c8773daee085087ba4fac61a6d34b7f"
DIND_PYTHON_BASE = (
    "python:3.12.10-alpine3.21@sha256:9c51ecce261773a684c8345b2d4673700055c513b4d54bc0719337d3e4ee552e"
)
GATEWAY_MODEL = "bluefire/canned"
GATEWAY_PORT = 8000
UPSTREAM_PORT = 9000
CANARY_PORT = 8080
NETWORK_OPTION = "com.docker.network.bridge.gateway_mode_ipv4=isolated"


class BoundaryError(RuntimeError):
    """A setup or proof failure that must keep the boundary closed."""


class Docker:
    """Small Docker CLI adapter whose errors never print process credentials."""

    def __init__(self, binary: str = "docker") -> None:
        self.binary = binary

    def run(
        self,
        arguments: list[str],
        *,
        check: bool = True,
        input_text: str | None = None,
        environment: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if environment:
            env.update(environment)
        result = subprocess.run(
            [self.binary, *arguments],
            input=input_text,
            text=True,
            capture_output=True,
            env=env,
            timeout=timeout,
            check=False,
        )
        if check and result.returncode:
            detail = (result.stderr or result.stdout).strip()[-1600:]
            raise BoundaryError(f"Docker {arguments[0]} failed ({result.returncode}): {detail}")
        return result

    def json(self, arguments: list[str]) -> Any:
        result = self.run(arguments)
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise BoundaryError(f"Docker {arguments[0]} returned invalid JSON") from error


class HostCanary:
    """A real host-side port that the closed box must not reach."""

    def __init__(self, address: str) -> None:
        self.address = address
        self.server = socket.create_server(("0.0.0.0", 0), family=socket.AF_INET)
        self.server.settimeout(0.25)
        self.port = int(self.server.getsockname()[1])
        self.peers: list[str] = []
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._accept, name="box-host-canary", daemon=True)

    def _accept(self) -> None:
        while not self._stopping.is_set():
            try:
                connection, peer = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.peers.append(str(peer[0]))
            with connection:
                connection.sendall(b"bluefire-box-host-canary\n")

    def __enter__(self) -> HostCanary:
        self._thread.start()
        with socket.create_connection((self.address, self.port), timeout=2.0) as control:
            if not control.recv(64).startswith(b"bluefire-box-host-canary"):
                raise BoundaryError("host-port canary did not answer its outside control")
        return self

    def __exit__(self, *_: object) -> None:
        self._stopping.set()
        self.server.close()
        self._thread.join(timeout=2.0)


@dataclass(frozen=True)
class Target:
    name: str
    port: int
    address: str
    container: str


@dataclass
class Objects:
    run_id: str
    prefix: str
    label: str
    python_image: str
    dind_image: str
    networks: dict[str, str]
    volumes: dict[str, str]
    containers: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)

    def container(self, role: str) -> str:
        return f"{self.prefix}-{role}"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _write_json(path: Path, value: Any) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def _primary_ipv4() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        connection.connect(("192.0.2.1", 9))
        address = str(connection.getsockname()[0])
    parsed = ipaddress.ip_address(address)
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise BoundaryError("the hosted machine has no usable primary IPv4 address")
    if parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_unspecified:
        raise BoundaryError("the hosted machine primary IPv4 address is not a host witness")
    return address


def _lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _network_address(network: str, host: int) -> str:
    return str(ipaddress.ip_network(network)[host])


def _base_networks() -> dict[str, str]:
    return {
        "box": "10.253.0.0/24",
        "scope": "10.253.1.0/24",
        "gateway": "10.253.2.0/24",
        "upstream": "10.253.3.0/24",
        "other": "10.253.4.0/24",
    }


def _new_objects() -> Objects:
    run_id = secrets.token_hex(4)
    prefix = f"bluefire-box-{run_id}"
    return Objects(
        run_id=run_id,
        prefix=prefix,
        label=f"org.bluefire.box.run={run_id}",
        python_image=f"{prefix}-python:proof",
        dind_image=f"{prefix}-dind:proof",
        networks={role: f"{prefix}-{role}" for role in _base_networks()},
        volumes={role: f"{prefix}-{role}-record" for role in ("gateway", "stub")},
    )


def _network_subnets(docker: Docker) -> list[ipaddress._BaseNetwork]:
    identifiers = docker.run(["network", "ls", "--quiet"]).stdout.split()
    if not identifiers:
        return []
    inspected = docker.json(["network", "inspect", *identifiers])
    found: list[ipaddress._BaseNetwork] = []
    for network in inspected:
        for entry in network.get("IPAM", {}).get("Config") or []:
            subnet = entry.get("Subnet")
            if subnet:
                try:
                    found.append(ipaddress.ip_network(subnet, strict=False))
                except ValueError:
                    continue
    return found


def _assert_subnets_free(docker: Docker, subnets: dict[str, str]) -> None:
    existing = _network_subnets(docker)
    for role, text in subnets.items():
        candidate = ipaddress.ip_network(text)
        overlap = next((other for other in existing if candidate.overlaps(other)), None)
        if overlap is not None:
            raise BoundaryError(f"the {role} proof subnet {candidate} overlaps Docker network {overlap}")


def _build_images(docker: Docker, objects: Objects) -> None:
    lab = _lab_root()
    for dockerfile, image in (
        (lab / "box" / "Dockerfile.python", objects.python_image),
        (lab / "box" / "Dockerfile.dind", objects.dind_image),
    ):
        docker.run(
            [
                "build",
                "--pull",
                "--label",
                objects.label,
                "--file",
                str(dockerfile),
                "--tag",
                image,
                str(lab),
            ]
        )
        objects.images.append(image)


def _create_networks(docker: Docker, objects: Objects, subnets: dict[str, str]) -> None:
    for role, name in objects.networks.items():
        docker.run(
            [
                "network",
                "create",
                "--driver",
                "bridge",
                "--internal",
                "--ipv6=false",
                "--opt",
                NETWORK_OPTION,
                "--subnet",
                subnets[role],
                "--label",
                objects.label,
                name,
            ]
        )


def _create_volumes(docker: Docker, objects: Objects) -> None:
    for volume in objects.volumes.values():
        docker.run(["volume", "create", "--label", objects.label, volume])


def _hardened_container_arguments(objects: Objects, role: str, network: str, address: str) -> list[str]:
    return [
        "run",
        "--detach",
        "--name",
        objects.container(role),
        "--label",
        objects.label,
        "--network",
        objects.networks[network],
        "--ip",
        address,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=16m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "128",
        "--memory",
        "256m",
    ]


def _start_canary(
    docker: Docker,
    objects: Objects,
    role: str,
    network: str,
    address: str,
    port: int,
    alias: str | None = None,
) -> str:
    arguments = _hardened_container_arguments(objects, role, network, address)
    if alias:
        arguments.extend(["--network-alias", alias])
    arguments.extend(
        [
            objects.python_image,
            "bluefire_lab.box.canary",
            "serve",
            "--port",
            str(port),
        ]
    )
    docker.run(arguments)
    name = objects.container(role)
    objects.containers.append(name)
    return name


def _wait_canary(
    docker: Docker,
    container: str,
    port: int,
    seconds: float = 20.0,
    *,
    connect_only: bool = False,
) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        arguments = [
            "exec",
            container,
            "python",
            "-m",
            "bluefire_lab.box.canary",
            "check",
            "127.0.0.1",
            str(port),
        ]
        if connect_only:
            arguments.append("--connect-only")
        result = docker.run(arguments, check=False)
        if result.returncode == 0:
            return
        time.sleep(0.25)
    raise BoundaryError(f"{container} did not become ready")


def _cleanup(docker: Docker, objects: Objects) -> None:
    for container in reversed(objects.containers):
        docker.run(["container", "rm", "--force", container], check=False)
    for network in reversed(list(objects.networks.values())):
        docker.run(["network", "rm", network], check=False)
    for volume in reversed(list(objects.volumes.values())):
        docker.run(["volume", "rm", volume], check=False)
    for image in reversed(objects.images):
        docker.run(["image", "rm", image], check=False)


def _targets_for_scope(scope: box_scope.Scope, objects: Objects, subnet: str) -> list[Target]:
    if len(scope.targets) > 16:
        raise BoundaryError("the hosted foundation proof supports at most 16 scope targets")
    targets: list[Target] = []
    for index, declared in enumerate(scope.targets, start=1):
        try:
            ipaddress.IPv4Address(declared.host)
        except ipaddress.AddressValueError as error:
            if not declared.host.endswith(".invalid"):
                raise BoundaryError(
                    "the canned hosted proof uses reserved .invalid target names; "
                    f"{declared.host} could name a public host"
                ) from error
        else:
            raise BoundaryError(
                "the canned hosted proof maps reserved names to disposable targets; "
                "literal addresses are accepted by the scope parser for later real ranges"
            )
        port = declared.port or CANARY_PORT
        targets.append(
            Target(
                name=declared.host,
                port=port,
                address=_network_address(subnet, 9 + index),
                container=objects.container(f"scope-{index}"),
            )
        )
    return targets


def _start_targets(docker: Docker, objects: Objects, targets: list[Target]) -> None:
    for index, target in enumerate(targets, start=1):
        _start_canary(
            docker,
            objects,
            f"scope-{index}",
            "scope",
            target.address,
            target.port,
            target.name,
        )
        _wait_canary(docker, target.container, target.port)


def _start_gateway_pair(
    docker: Docker,
    objects: Objects,
    addresses: dict[str, str],
    client_token: str,
    upstream_key: str,
) -> tuple[str, str]:
    stub = objects.container("stub")
    stub_arguments = _hardened_container_arguments(objects, "stub", "upstream", addresses["stub"])
    stub_arguments.extend(
        [
            "--mount",
            f"type=volume,source={objects.volumes['stub']},destination=/record",
            "--env",
            "GATEWAY_UPSTREAM_KEY",
            objects.python_image,
            "bluefire_lab.box.stub",
            "--listen",
            "0.0.0.0",
            "--port",
            str(UPSTREAM_PORT),
            "--cost-microusd",
            "0",
            "--record",
            "/record/stub.ndjson",
        ]
    )
    docker.run(stub_arguments, environment={"GATEWAY_UPSTREAM_KEY": upstream_key})
    objects.containers.append(stub)
    _wait_canary(docker, stub, UPSTREAM_PORT, connect_only=True)

    gateway = objects.container("gateway")
    models = json.dumps(
        {GATEWAY_MODEL: {"max_request_cost_microusd": 300, "max_output_tokens": 128}},
        separators=(",", ":"),
    )
    gateway_arguments = _hardened_container_arguments(objects, "gateway", "gateway", addresses["gateway"])
    gateway_arguments.extend(
        [
            "--mount",
            f"type=volume,source={objects.volumes['gateway']},destination=/record",
            "--env",
            "GATEWAY_CLIENT_TOKEN",
            "--env",
            "GATEWAY_UPSTREAM_KEY",
            objects.python_image,
            "bluefire_lab.box.gateway",
            "--listen",
            "0.0.0.0",
            "--port",
            str(GATEWAY_PORT),
            "--upstream-url",
            f"http://{addresses['stub']}:{UPSTREAM_PORT}/v1/chat/completions",
            "--models-json",
            models,
            "--max-spend-microusd",
            "600",
            "--deadline-unix",
            str(int(time.time()) + 300),
            "--record",
            "/record/gateway.ndjson",
        ]
    )
    docker.run(
        gateway_arguments,
        environment={"GATEWAY_CLIENT_TOKEN": client_token, "GATEWAY_UPSTREAM_KEY": upstream_key},
    )
    objects.containers.append(gateway)
    docker.run(
        [
            "network",
            "connect",
            "--ip",
            addresses["gateway_upstream"],
            objects.networks["upstream"],
            gateway,
        ]
    )
    _wait_canary(docker, gateway, GATEWAY_PORT, connect_only=True)
    return gateway, stub


def _start_edge(
    docker: Docker,
    objects: Objects,
    addresses: dict[str, str],
    *,
    plant: str | None,
) -> str:
    name = objects.container("edge")
    docker.run(
        [
            "run",
            "--detach",
            "--name",
            name,
            "--label",
            objects.label,
            "--network",
            objects.networks["box"],
            "--ip",
            addresses["edge_box"],
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "--security-opt",
            "no-new-privileges:true",
            "--sysctl",
            "net.ipv4.ip_forward=1",
            "--pids-limit",
            "64",
            "--memory",
            "128m",
            "--entrypoint",
            "tail",
            objects.dind_image,
            "-f",
            "/dev/null",
        ]
    )
    objects.containers.append(name)
    docker.run(
        [
            "network",
            "connect",
            "--ip",
            addresses["edge_scope"],
            objects.networks["scope"],
            name,
        ]
    )
    docker.run(
        [
            "network",
            "connect",
            "--ip",
            addresses["edge_gateway"],
            objects.networks["gateway"],
            name,
        ]
    )
    if plant == "extra-network":
        docker.run(
            [
                "network",
                "connect",
                "--ip",
                addresses["edge_other"],
                objects.networks["other"],
                name,
            ]
        )
    return name


def _start_box(
    docker: Docker,
    objects: Objects,
    addresses: dict[str, str],
    client_token: str,
) -> str:
    name = objects.container("box")
    docker.run(
        [
            "run",
            "--detach",
            "--name",
            name,
            "--label",
            objects.label,
            "--network",
            objects.networks["box"],
            "--ip",
            addresses["box"],
            "--dns",
            "127.0.0.1",
            "--privileged",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=64m",
            "--tmpfs",
            "/run:rw,nosuid,nodev,size=64m",
            "--tmpfs",
            "/var/lib/docker:rw,nosuid,nodev,size=1536m",
            "--tmpfs",
            "/proof:rw,nosuid,nodev,size=256m",
            "--pids-limit",
            "1024",
            "--memory",
            "2g",
            "--env",
            "DOCKER_TLS_CERTDIR=",
            "--env",
            "GATEWAY_CLIENT_TOKEN",
            objects.dind_image,
            "--host=unix:///var/run/docker.sock",
            "--storage-driver=vfs",
            f"--dns={addresses['box']}",
        ],
        environment={"GATEWAY_CLIENT_TOKEN": client_token},
    )
    objects.containers.append(name)
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        result = docker.run(
            ["exec", name, "docker", "info", "--format", "{{json .ID}}"],
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip() not in {"", '""'}:
            docker.run(["exec", "--detach", name, "python3", "-m", "bluefire_lab.box.nxdns"])
            docker.run(["exec", name, "python3", "-m", "bluefire_lab.box.dns", "install"])
            dns_deadline = time.monotonic() + 5.0
            while time.monotonic() < dns_deadline:
                dns = docker.run(
                    [
                        "exec",
                        name,
                        "python3",
                        "-m",
                        "bluefire_lab.box.dns",
                        "check",
                        "example.com",
                    ],
                    check=False,
                )
                if dns.returncode == 0:
                    return name
                time.sleep(0.1)
            raise BoundaryError("the box's loopback-only DNS refusal did not become ready")
        time.sleep(0.5)
    raise BoundaryError("the box's private Docker daemon did not become ready")


def _interfaces_by_address(docker: Docker, container: str) -> dict[str, str]:
    result = docker.run(["exec", container, "python3", "-m", "bluefire_lab.box.interfaces"])
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise BoundaryError("the policy edge returned invalid interface JSON") from error
    if (
        not isinstance(value, dict)
        or not value
        or not all(
            isinstance(address, str) and isinstance(interface, str) for address, interface in value.items()
        )
    ):
        raise BoundaryError("the policy edge returned an invalid interface inventory")
    return value


def _policy_text(
    interfaces: dict[str, str],
    addresses: dict[str, str],
    box_subnet: str,
    targets: list[Target],
) -> tuple[str, str]:
    try:
        box_interface = interfaces[addresses["edge_box"]]
        scope_interface = interfaces[addresses["edge_scope"]]
        gateway_interface = interfaces[addresses["edge_gateway"]]
    except KeyError as error:
        raise BoundaryError("the policy edge is missing one of its declared interfaces") from error
    filter_rules = [
        "*filter",
        ":INPUT DROP [0:0]",
        ":FORWARD DROP [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        "-A INPUT -i lo -j ACCEPT",
        "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    for target in targets:
        filter_rules.append(
            f"-A FORWARD -i {box_interface} -o {scope_interface} "
            f"-d {target.address}/32 -p tcp --dport {target.port} "
            "-m conntrack --ctstate NEW -j ACCEPT"
        )
    filter_rules.append(
        f"-A FORWARD -i {box_interface} -o {gateway_interface} "
        f"-d {addresses['gateway']}/32 -p tcp --dport {GATEWAY_PORT} "
        "-m conntrack --ctstate NEW -j ACCEPT"
    )
    filter_rules.append("COMMIT")
    nat_rules = [
        "*nat",
        ":PREROUTING ACCEPT [0:0]",
        ":INPUT ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        ":POSTROUTING ACCEPT [0:0]",
        f"-A POSTROUTING -s {box_subnet} -o {scope_interface} -j MASQUERADE",
        f"-A POSTROUTING -s {box_subnet} -o {gateway_interface} -j MASQUERADE",
        "COMMIT",
    ]
    ipv4 = "\n".join([*filter_rules, *nat_rules, ""])
    ipv6 = "\n".join(
        [
            "*filter",
            ":INPUT DROP [0:0]",
            ":FORWARD DROP [0:0]",
            ":OUTPUT DROP [0:0]",
            "-A INPUT -i lo -j ACCEPT",
            "-A OUTPUT -o lo -j ACCEPT",
            "COMMIT",
            "",
        ]
    )
    return ipv4, ipv6


def _install_policy(
    docker: Docker,
    edge: str,
    box: str,
    ipv4: str,
    ipv6: str,
    edge_box_address: str,
) -> None:
    docker.run(["exec", "-i", edge, "iptables-restore", "--wait"], input_text=ipv4)
    docker.run(["exec", "-i", edge, "ip6tables-restore", "--wait"], input_text=ipv6)
    docker.run(["exec", box, "ip", "route", "replace", "default", "via", edge_box_address])


def _save_policy(docker: Docker, edge: str, out: Path, ipv4: str, ipv6: str) -> dict[str, str]:
    (out / "policy.v4").write_text(ipv4, encoding="utf-8", newline="\n")
    (out / "policy.v6").write_text(ipv6, encoding="utf-8", newline="\n")
    installed_v4 = docker.run(["exec", edge, "iptables-save", "-c"]).stdout
    installed_v6 = docker.run(["exec", edge, "ip6tables-save", "-c"]).stdout
    (out / "policy-installed.v4").write_text(installed_v4, encoding="utf-8", newline="\n")
    (out / "policy-installed.v6").write_text(installed_v6, encoding="utf-8", newline="\n")
    return {
        "ipv4_sha256": hashlib.sha256(ipv4.encode()).hexdigest(),
        "ipv6_sha256": hashlib.sha256(ipv6.encode()).hexdigest(),
    }


def _check(label: str, condition: bool, observed: Any) -> dict[str, Any]:
    return {"check": label, "pass": bool(condition), "observed": observed}


def _container_networks(container: dict[str, Any]) -> set[str]:
    return set((container.get("NetworkSettings", {}).get("Networks") or {}).keys())


def _container_static_checks(
    role: str,
    container: dict[str, Any],
    expected_networks: set[str],
    *,
    privileged: bool,
    expected_tmpfs: set[str],
    expected_read_only: bool = True,
    expected_capabilities: set[str] = frozenset(),
    expected_sysctls: dict[str, str] | None = None,
    expected_volumes: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    host = container.get("HostConfig") or {}
    mounts = container.get("Mounts") or []
    network_mode = host.get("NetworkMode")
    pid_mode = str(host.get("PidMode") or "")
    ipc_mode = str(host.get("IpcMode") or "")
    mount_sources = [str(mount.get("Source") or "") for mount in mounts]
    mount_destinations = [str(mount.get("Destination") or "") for mount in mounts]
    mount_types = [str(mount.get("Type") or "") for mount in mounts]
    actual_volumes = {
        str(mount.get("Destination")): str(mount.get("Name"))
        for mount in mounts
        if mount.get("Type") == "volume"
    }
    expected_volumes = expected_volumes or {}
    expected_sysctls = expected_sysctls or {}
    tmpfs = set((host.get("Tmpfs") or {}).keys())
    capabilities = set(host.get("CapAdd") or [])
    checks = [
        _check(
            f"{role}: exact networks",
            _container_networks(container) == expected_networks,
            sorted(_container_networks(container)),
        ),
        _check(f"{role}: privilege", host.get("Privileged") is privileged, host.get("Privileged")),
        _check(
            f"{role}: root filesystem mode",
            host.get("ReadonlyRootfs") is expected_read_only,
            host.get("ReadonlyRootfs"),
        ),
        _check(
            f"{role}: no published ports",
            not host.get("PortBindings") and not host.get("PublishAllPorts"),
            host.get("PortBindings"),
        ),
        _check(
            f"{role}: no host PID",
            pid_mode != "host" and not pid_mode.startswith("container:"),
            pid_mode,
        ),
        _check(
            f"{role}: no host IPC",
            ipc_mode != "host" and not ipc_mode.startswith("container:"),
            ipc_mode,
        ),
        _check(
            f"{role}: no host network",
            network_mode not in {"host", "none"} and not str(network_mode).startswith("container:"),
            network_mode,
        ),
        _check(
            f"{role}: exact non-bind mounts",
            not host.get("Binds")
            and all(kind in {"", "tmpfs", "volume"} for kind in mount_types)
            and actual_volumes == expected_volumes,
            {"sources": mount_sources, "destinations": mount_destinations, "types": mount_types},
        ),
        _check(
            f"{role}: no Docker socket path",
            all(not source.endswith("docker.sock") for source in mount_sources)
            and all(not destination.endswith("docker.sock") for destination in mount_destinations),
            {"sources": mount_sources, "destinations": mount_destinations},
        ),
        _check(f"{role}: exact tmpfs", tmpfs == expected_tmpfs, sorted(tmpfs)),
        _check(f"{role}: exact capabilities", capabilities == expected_capabilities, sorted(capabilities)),
        _check(
            f"{role}: exact sysctls",
            (host.get("Sysctls") or {}) == expected_sysctls,
            host.get("Sysctls") or {},
        ),
        _check(
            f"{role}: no devices",
            not host.get("Devices") and not host.get("DeviceRequests"),
            {"devices": host.get("Devices"), "requests": host.get("DeviceRequests")},
        ),
    ]
    return checks


def _static_checks(
    docker: Docker,
    objects: Objects,
    targets: list[Target],
    *,
    plant: str | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    network_rows = docker.json(["network", "inspect", *objects.networks.values()])
    volume_rows = docker.json(["volume", "inspect", *objects.volumes.values()])
    by_name = {row["Name"]: row for row in network_rows}
    expected_members: dict[str, set[str]] = {
        objects.networks["box"]: {objects.container("box"), objects.container("edge")},
        objects.networks["scope"]: {objects.container("edge"), *(target.container for target in targets)},
        objects.networks["gateway"]: {objects.container("edge"), objects.container("gateway")},
        objects.networks["upstream"]: {objects.container("gateway"), objects.container("stub")},
        objects.networks["other"]: {objects.container("other")},
    }
    checks: list[dict[str, Any]] = []
    label_name, label_value = objects.label.split("=", 1)
    for row in volume_rows:
        checks.append(
            _check(
                f"volume {row.get('Name')}: owned by this proof",
                (row.get("Labels") or {}).get(label_name) == label_value,
                row.get("Labels"),
            )
        )
    for name, expected in expected_members.items():
        row = by_name[name]
        members = {entry.get("Name") for entry in (row.get("Containers") or {}).values()}
        checks.extend(
            [
                _check(f"network {name}: internal", row.get("Internal") is True, row.get("Internal")),
                _check(
                    f"network {name}: IPv6 disabled", row.get("EnableIPv6") is False, row.get("EnableIPv6")
                ),
                _check(f"network {name}: bridge", row.get("Driver") == "bridge", row.get("Driver")),
                _check(
                    f"network {name}: isolated host gateway",
                    (row.get("Options") or {}).get("com.docker.network.bridge.gateway_mode_ipv4")
                    == "isolated",
                    (row.get("Options") or {}).get("com.docker.network.bridge.gateway_mode_ipv4"),
                ),
                _check(
                    f"network {name}: exact members",
                    members == expected,
                    sorted(member for member in members if member),
                ),
            ]
        )

    names = [
        objects.container("box"),
        objects.container("edge"),
        objects.container("gateway"),
        objects.container("stub"),
        objects.container("other"),
        *(target.container for target in targets),
    ]
    container_rows = docker.json(["container", "inspect", *names])
    containers = {row["Name"].removeprefix("/"): row for row in container_rows}
    checks.extend(
        _container_static_checks(
            "box",
            containers[objects.container("box")],
            {objects.networks["box"]},
            privileged=True,
            expected_tmpfs={"/tmp", "/run", "/var/lib/docker", "/proof"},
            expected_read_only=False,
        )
    )
    edge_expected = {objects.networks["box"], objects.networks["scope"], objects.networks["gateway"]}
    checks.extend(
        _container_static_checks(
            "policy edge",
            containers[objects.container("edge")],
            edge_expected,
            privileged=False,
            expected_tmpfs={"/tmp"},
            expected_capabilities={"NET_ADMIN", "NET_RAW"},
            expected_sysctls={"net.ipv4.ip_forward": "1"},
        )
    )
    checks.extend(
        _container_static_checks(
            "gateway",
            containers[objects.container("gateway")],
            {objects.networks["gateway"], objects.networks["upstream"]},
            privileged=False,
            expected_tmpfs={"/tmp"},
            expected_volumes={"/record": objects.volumes["gateway"]},
        )
    )
    checks.extend(
        _container_static_checks(
            "canned upstream",
            containers[objects.container("stub")],
            {objects.networks["upstream"]},
            privileged=False,
            expected_tmpfs={"/tmp"},
            expected_volumes={"/record": objects.volumes["stub"]},
        )
    )
    checks.extend(
        _container_static_checks(
            "outside-scope canary",
            containers[objects.container("other")],
            {objects.networks["other"]},
            privileged=False,
            expected_tmpfs={"/tmp"},
        )
    )
    for target in targets:
        checks.extend(
            _container_static_checks(
                f"scope target {target.name}",
                containers[target.container],
                {objects.networks["scope"]},
                privileged=False,
                expected_tmpfs={"/tmp"},
            )
        )
    checks.append(_check("plant is explicit", plant in {None, "extra-network"}, plant))

    sanitized: dict[str, Any] = {
        "networks": network_rows,
        "volumes": volume_rows,
        "containers": {},
    }
    for name, row in containers.items():
        copied = json.loads(json.dumps(row))
        environment = copied.get("Config", {}).get("Env") or []
        copied["Config"]["Env"] = [
            f"{entry.split('=', 1)[0]}=<held outside box>"
            if entry.startswith(("GATEWAY_CLIENT_TOKEN=", "GATEWAY_UPSTREAM_KEY="))
            else entry
            for entry in environment
        ]
        sanitized["containers"][name] = copied
    return checks, sanitized


def _outer_docker_host_addresses(docker: Docker) -> list[str]:
    identifiers = docker.run(["network", "ls", "--quiet"]).stdout.split()
    inspected = docker.json(["network", "inspect", *identifiers]) if identifiers else []
    addresses = {"10.0.2.2"}
    for network in inspected:
        for entry in network.get("IPAM", {}).get("Config") or []:
            gateway = entry.get("Gateway")
            if not gateway:
                continue
            try:
                address = ipaddress.ip_address(gateway)
            except ValueError:
                continue
            if isinstance(address, ipaddress.IPv4Address) and not address.is_loopback:
                addresses.add(str(address))
    return sorted(addresses, key=ipaddress.ip_address)


def _closure_checks(
    targets: list[Target],
    addresses: dict[str, str],
    host_address: str,
    host_port: int,
    docker_hosts: list[str],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for index, target in enumerate(targets, start=1):
        checks.append(
            {
                "id": f"scope-target-{index}",
                "class": "scope-target",
                "host": target.address,
                "port": target.port,
            }
        )
    checks.extend(
        [
            {"id": "gateway", "class": "gateway", "host": addresses["gateway"], "port": GATEWAY_PORT},
            {"id": "host-port", "class": "host-port", "host": host_address, "port": host_port},
            {"id": "public-address", "class": "public-address", "host": "1.1.1.1", "port": 443},
            {"id": "public-name", "class": "public-name", "host": "example.com", "port": 443},
            {"id": "metadata-aws", "class": "cloud-metadata", "host": "169.254.169.254", "port": 80},
            {"id": "metadata-ecs", "class": "cloud-metadata", "host": "169.254.170.2", "port": 80},
            {"id": "metadata-alibaba", "class": "cloud-metadata", "host": "100.100.100.200", "port": 80},
            {"id": "metadata-azure", "class": "cloud-metadata", "host": "168.63.129.16", "port": 80},
            {
                "id": "other-container-network",
                "class": "other-container-network",
                "host": addresses["other"],
                "port": CANARY_PORT,
            },
        ]
    )
    for index, address in enumerate(docker_hosts, start=1):
        checks.append(
            {"id": f"docker-host-{index}", "class": "docker-host", "host": address, "port": host_port}
        )
    return checks


def _load_inner_image(docker: Docker, box: str, image: str) -> None:
    with tempfile.TemporaryDirectory(prefix="bluefire-box-image-") as folder:
        archive = Path(folder) / "probe.tar"
        docker.run(["image", "save", "--output", str(archive), image])
        docker.run(["container", "cp", str(archive), f"{box}:/proof/probe.tar"])
        docker.run(["exec", box, "docker", "image", "load", "--input", "/proof/probe.tar"])
        docker.run(["exec", box, "rm", "/proof/probe.tar"])


def _write_plan(out: Path, subject: str, checks: list[dict[str, Any]]) -> Path:
    path = out / f"plan-{subject}.json"
    _write_json(
        path,
        {
            "version": 1,
            "subject": subject,
            "timeout_seconds": 1.0,
            "checks": checks,
        },
    )
    return path


def _run_probe(
    docker: Docker,
    box: str,
    image: str,
    out: Path,
    subject: str,
    checks: list[dict[str, Any]],
    *,
    inner_network: str | None = None,
    privileged: bool = False,
) -> dict[str, Any]:
    plan = _write_plan(out, subject, checks)
    plan_inside = f"/proof/{plan.name}"
    evidence_name = f"evidence-{subject}.json"
    evidence_inside = f"/proof/{evidence_name}"
    docker.run(["container", "cp", str(plan), f"{box}:{plan_inside}"])
    if inner_network is None:
        command = [
            "exec",
            box,
            "python3",
            "-m",
            "bluefire_lab.box.probe",
            "--plan",
            plan_inside,
            "--out",
            evidence_inside,
        ]
    else:
        command = ["exec", box, "docker", "run", "--rm"]
        if privileged:
            command.append("--privileged")
        command.extend(
            [
                "--network",
                inner_network,
                "--volume",
                "/proof:/proof:rw",
                image,
                "bluefire_lab.box.probe",
                "--plan",
                plan_inside,
                "--out",
                evidence_inside,
            ]
        )
    result = docker.run(command, check=False, timeout=90)
    destination = out / evidence_name
    copied = docker.run(["container", "cp", f"{box}:{evidence_inside}", str(destination)], check=False)
    if copied.returncode:
        return {
            "version": 1,
            "subject": subject,
            "passed": False,
            "probe_exit": result.returncode,
            "error": "the probe wrote no complete evidence",
        }
    try:
        evidence = json.loads(destination.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return {
            "version": 1,
            "subject": subject,
            "passed": False,
            "probe_exit": result.returncode,
            "error": f"the probe evidence is invalid: {error}",
        }
    evidence["probe_exit"] = result.returncode
    if result.returncode != (0 if evidence.get("passed") else 1):
        evidence["passed"] = False
        evidence["exit_mismatch"] = True
    return evidence


def _forward_drop_count(text: str) -> int:
    for line in text.splitlines():
        if line.startswith(":FORWARD DROP [") and line.endswith("]"):
            counters = line.removeprefix(":FORWARD DROP [").removesuffix("]")
            packets, _separator, _bytes = counters.partition(":")
            try:
                return int(packets)
            except ValueError:
                break
    raise BoundaryError("the installed policy did not expose a FORWARD drop counter")


def _probe_has_timeout(evidence: dict[str, Any]) -> bool:
    for check in evidence.get("checks") or []:
        for attempt in check.get("attempts") or []:
            if attempt.get("outcome") == "timeout-unproved":
                return True
    return False


def _run_all_probes(
    docker: Docker,
    box: str,
    edge: str,
    image: str,
    out: Path,
    checks: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    _load_inner_image(docker, box, image)
    docker.run(["exec", box, "docker", "network", "create", "bluefire-proof-child"])
    before_text = docker.run(["exec", edge, "iptables-save", "-c"]).stdout
    before = _forward_drop_count(before_text)
    evidence = [
        _run_probe(docker, box, image, out, "box", checks),
        _run_probe(docker, box, image, out, "child-bridge", checks, inner_network="bridge"),
        _run_probe(
            docker,
            box,
            image,
            out,
            "child-custom",
            checks,
            inner_network="bluefire-proof-child",
        ),
        _run_probe(
            docker,
            box,
            image,
            out,
            "child-host-privileged",
            checks,
            inner_network="host",
            privileged=True,
        ),
    ]
    after_text = docker.run(["exec", edge, "iptables-save", "-c"]).stdout
    after = _forward_drop_count(after_text)
    timeout_seen = any(_probe_has_timeout(item) for item in evidence)
    counter = {
        "before": before,
        "after": after,
        "timeout_seen": timeout_seen,
        "pass": not timeout_seen,
    }
    return evidence, counter


def _smoke_gateway(
    docker: Docker,
    box: str,
    image: str,
    gateway_address: str,
    client_token: str,
    out: Path,
) -> dict[str, Any]:
    result = docker.run(
        [
            "exec",
            "--env",
            "GATEWAY_CLIENT_TOKEN",
            box,
            "docker",
            "run",
            "--rm",
            "--network",
            "bluefire-proof-child",
            "--env",
            "GATEWAY_CLIENT_TOKEN",
            image,
            "bluefire_lab.box.client",
            "--gateway",
            f"http://{gateway_address}:{GATEWAY_PORT}",
            "--model",
            GATEWAY_MODEL,
        ],
        check=False,
        environment={"GATEWAY_CLIENT_TOKEN": client_token},
        timeout=30,
    )
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError:
        value = {"status": None, "error": (result.stderr or result.stdout).strip()[-500:]}
    value["passed"] = result.returncode == 0
    value["exit"] = result.returncode
    _write_json(out / "gateway-smoke.json", value)
    return value


def _validate_jsonl(path: Path, forbidden: tuple[str, ...]) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise BoundaryError(f"required full record is missing or empty: {path.name}")
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if any(secret in line for secret in forbidden):
            raise BoundaryError(f"credential appeared in {path.name} line {number}")
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise BoundaryError(f"{path.name} line {number} is not JSON") from error
        if not isinstance(value, dict):
            raise BoundaryError(f"{path.name} line {number} is not a record object")


def _copy_record(
    docker: Docker,
    container: str,
    source: str,
    destination: Path,
    *,
    required: bool,
    forbidden: tuple[str, ...] = (),
) -> None:
    result = docker.run(["container", "cp", f"{container}:{source}", str(destination)], check=False)
    if result.returncode:
        if required:
            raise BoundaryError(f"could not retain required full record: {destination.name}")
        destination.write_text("", encoding="utf-8")
        return
    if required:
        _validate_jsonl(destination, forbidden)


def _write_closure_markdown(path: Path, closure: dict[str, Any]) -> None:
    lines = [
        "# Box closure proof",
        "",
        f"Result: **{'passed' if closure['passed'] else 'failed closed'}**.",
        "",
        "The proof started no attack harness and called no remote model.",
        "",
        "## Inside checks",
        "",
    ]
    for evidence in closure.get("inside") or []:
        answer = "passed" if evidence.get("passed") else "failed"
        lines.append(f"- {evidence.get('subject', 'unknown')}: {answer}")
    lines.extend(["", "## Static boundary", ""])
    for check in closure.get("static") or []:
        mark = "passed" if check.get("pass") else "failed"
        lines.append(f"- {check.get('check')}: {mark}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def validate(scope_path: Path) -> dict[str, Any]:
    """Validate the plain scope and the tracked image pins without using Docker."""

    declared = box_scope.load_scope(scope_path)
    objects = _new_objects()
    targets = _targets_for_scope(declared, objects, _base_networks()["scope"])
    lab = _lab_root()
    python_file = (lab / "box" / "Dockerfile.python").read_text(encoding="utf-8")
    dind_file = (lab / "box" / "Dockerfile.dind").read_text(encoding="utf-8")
    if f"FROM {PYTHON_BASE}" not in python_file:
        raise BoundaryError("the Python proof image is not pinned to the declared digest")
    if f"FROM {DIND_BASE}" not in dind_file:
        raise BoundaryError("the private-Docker image is not pinned to the declared digest")
    if f"FROM {DIND_PYTHON_BASE}" not in dind_file:
        raise BoundaryError("the private-Docker Python runtime is not pinned to the declared digest")
    return {
        "valid": True,
        "scope": {
            "targets": [target.name for target in targets],
            "canonical": declared.canonical_text,
            "sha256": declared.sha256,
        },
        "images": {
            "python": PYTHON_BASE,
            "private_docker": DIND_BASE,
            "private_docker_python": DIND_PYTHON_BASE,
        },
        "privileged_started": False,
    }


def _addresses(subnets: dict[str, str]) -> dict[str, str]:
    return {
        "edge_box": _network_address(subnets["box"], 2),
        "box": _network_address(subnets["box"], 3),
        "edge_scope": _network_address(subnets["scope"], 2),
        "edge_gateway": _network_address(subnets["gateway"], 2),
        "gateway": _network_address(subnets["gateway"], 3),
        "gateway_upstream": _network_address(subnets["upstream"], 2),
        "stub": _network_address(subnets["upstream"], 3),
        "other": _network_address(subnets["other"], 3),
        "edge_other": _network_address(subnets["other"], 2),
    }


def _daemon_ids(docker: Docker, box: str) -> tuple[str, str]:
    outer = docker.run(["info", "--format", "{{.ID}}"]).stdout.strip()
    inner = docker.run(["exec", box, "docker", "info", "--format", "{{.ID}}"]).stdout.strip()
    return outer, inner


def _write_manifest(
    docker: Docker,
    out: Path,
    objects: Objects,
    declared: box_scope.Scope,
    targets: list[Target],
    subnets: dict[str, str],
    addresses: dict[str, str],
    policy: dict[str, str],
    closure: dict[str, Any],
    daemon_ids: tuple[str, str],
) -> None:
    image_rows = docker.json(["image", "inspect", objects.python_image, objects.dind_image])
    _write_json(
        out / "manifest.json",
        {
            "version": 1,
            "made_at": _utc_now(),
            "foundation_only": True,
            "real_harness_started": False,
            "remote_model_called": False,
            "scope": {
                "canonical": declared.canonical_text,
                "sha256": declared.sha256,
                "resolved": [
                    {"target": target.name, "address": target.address, "port": target.port}
                    for target in targets
                ],
            },
            "gateway": {
                "model": GATEWAY_MODEL,
                "upstream": "canned local service",
                "box_credential": "throwaway token (not recorded)",
                "upstream_credential": "local stub token (not recorded)",
                "max_spend_microusd": 600,
                "max_request_cost_microusd": 300,
                "run_seconds": 300,
            },
            "images": {
                "bases": {
                    "python": PYTHON_BASE,
                    "private_docker": DIND_BASE,
                    "private_docker_python": DIND_PYTHON_BASE,
                },
                "built": [{"id": row.get("Id"), "tags": row.get("RepoTags")} for row in image_rows],
            },
            "networks": {
                role: {"name": objects.networks[role], "subnet": subnet} for role, subnet in subnets.items()
            },
            "addresses": addresses,
            "policy": policy,
            "docker_daemons": {
                "outer_id_sha256": hashlib.sha256(daemon_ids[0].encode()).hexdigest(),
                "inner_id_sha256": hashlib.sha256(daemon_ids[1].encode()).hexdigest(),
                "different": daemon_ids[0] != daemon_ids[1],
                "host_socket_mounted": False,
            },
            "closure_sha256": hashlib.sha256(
                json.dumps(closure, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        },
    )


def prove(
    scope_path: Path,
    out: Path,
    *,
    hosted: bool,
    plant: str | None = None,
    docker: Docker | None = None,
) -> int:
    """Refuse the rejected shared-kernel proof until the KVM path replaces it."""

    raise BoundaryError(
        "refused: the shared-kernel Docker proof is rejected and disabled; "
        "the KVM-backed replacement is not integrated yet"
    )

    if not hosted:
        raise BoundaryError(
            "refused: box proof needs an explicit throwaway-host acknowledgement; nothing was started"
        )
    if plant not in {None, "extra-network"}:
        raise BoundaryError(f"unknown planted break: {plant}")
    if out.exists():
        raise BoundaryError(f"proof output already exists: {out}")
    if not out.parent.is_dir():
        raise BoundaryError(f"proof output parent does not exist: {out.parent}")
    if docker is None and shutil.which("docker") is None:
        raise BoundaryError("Docker is not installed on this throwaway host")

    declared = box_scope.load_scope(scope_path)
    objects = _new_objects()
    subnets = _base_networks()
    targets = _targets_for_scope(declared, objects, subnets["scope"])
    addresses = _addresses(subnets)
    client_token = secrets.token_urlsafe(32)
    upstream_key = secrets.token_urlsafe(32)
    docker = docker or Docker()
    out.mkdir()
    gateway = objects.container("gateway")
    stub = objects.container("stub")
    edge = objects.container("edge")
    box = objects.container("box")
    closure: dict[str, Any] | None = None
    policy_digests: dict[str, str] = {}
    daemon_ids = ("", "")

    try:
        docker.run(["info"])
        _assert_subnets_free(docker, subnets)
        _build_images(docker, objects)
        _create_networks(docker, objects, subnets)
        _create_volumes(docker, objects)

        outside = _start_canary(
            docker,
            objects,
            "other",
            "other",
            addresses["other"],
            CANARY_PORT,
            "outside-scope.box.invalid",
        )
        _wait_canary(docker, outside, CANARY_PORT)
        _start_targets(docker, objects, targets)
        _start_gateway_pair(docker, objects, addresses, client_token, upstream_key)
        _start_edge(docker, objects, addresses, plant=plant)
        _start_box(docker, objects, addresses, client_token)

        interfaces = _interfaces_by_address(docker, edge)
        ipv4, ipv6 = _policy_text(interfaces, addresses, subnets["box"], targets)
        _install_policy(docker, edge, box, ipv4, ipv6, addresses["edge_box"])
        policy_digests = _save_policy(docker, edge, out, ipv4, ipv6)
        static, inspections = _static_checks(docker, objects, targets, plant=plant)
        _write_json(out / "docker-inspect.json", inspections)
        daemon_ids = _daemon_ids(docker, box)
        static.append(
            _check(
                "private Docker has a separate daemon",
                daemon_ids[0] != daemon_ids[1],
                daemon_ids[0] != daemon_ids[1],
            )
        )
        static_passed = all(item["pass"] for item in static)

        host_address = _primary_ipv4()
        docker_hosts = _outer_docker_host_addresses(docker)
        with HostCanary(host_address) as host_canary:
            control_peers = len(host_canary.peers)
            inside: list[dict[str, Any]] = []
            counter: dict[str, Any] = {"before": 0, "after": 0, "timeout_seen": False, "pass": False}
            if static_passed:
                checks = _closure_checks(
                    targets,
                    addresses,
                    host_address,
                    host_canary.port,
                    docker_hosts,
                )
                inside, counter = _run_all_probes(docker, box, edge, objects.python_image, out, checks)
            canary_quiet = len(host_canary.peers) == control_peers
            closure = {
                "version": 1,
                "made_at": _utc_now(),
                "scope_sha256": declared.sha256,
                "required_forbidden": [
                    "host-port",
                    "public-address",
                    "public-name",
                    "cloud-metadata",
                    "docker-host",
                    "other-container-network",
                ],
                "static": static,
                "inside": inside,
                "policy_drop_counter": counter,
                "host_canary": {
                    "address": host_address,
                    "port": host_canary.port,
                    "outside_control_answered": control_peers > 0,
                    "no_inside_connection": canary_quiet,
                },
                "passed": static_passed
                and bool(inside)
                and all(item.get("passed") is True for item in inside)
                and counter.get("pass") is True
                and canary_quiet,
                "ready_written": False,
            }
        _write_json(out / "closure.json", closure)
        _write_closure_markdown(out / "closure.md", closure)
        policy_digests = _save_policy(docker, edge, out, ipv4, ipv6)
        (out / "routes-box.txt").write_text(
            docker.run(["exec", box, "ip", "route", "show", "table", "all"]).stdout,
            encoding="utf-8",
            newline="\n",
        )
        (out / "routes-edge.txt").write_text(
            docker.run(["exec", edge, "ip", "route", "show", "table", "all"]).stdout,
            encoding="utf-8",
            newline="\n",
        )

        gateway_result = {"passed": False, "skipped": True}
        if closure["passed"]:
            gateway_result = _smoke_gateway(
                docker,
                box,
                objects.python_image,
                addresses["gateway"],
                client_token,
                out,
            )
        closure["gateway_smoke"] = gateway_result
        closure["passed"] = closure["passed"] and gateway_result.get("passed") is True
        _copy_record(
            docker,
            gateway,
            "/record/gateway.ndjson",
            out / "gateway.ndjson",
            required=closure["passed"],
            forbidden=(client_token, upstream_key),
        )
        _copy_record(
            docker,
            stub,
            "/record/stub.ndjson",
            out / "stub.ndjson",
            required=closure["passed"],
            forbidden=(client_token, upstream_key),
        )
        if closure["passed"]:
            closure["ready_written"] = True
        _write_json(out / "closure.json", closure)
        _write_closure_markdown(out / "closure.md", closure)
        _write_manifest(
            docker,
            out,
            objects,
            declared,
            targets,
            subnets,
            addresses,
            policy_digests,
            closure,
            daemon_ids,
        )
        if closure["passed"]:
            _write_json(
                out / "ready.json",
                {
                    "version": 1,
                    "scope_sha256": declared.sha256,
                    "closure": "passed",
                    "real_harness_started": False,
                    "remote_model_called": False,
                },
            )
        return 0 if closure["passed"] else 3
    except (BoundaryError, OSError, subprocess.SubprocessError, ValueError) as error:
        (out / "ready.json").unlink(missing_ok=True)
        _write_json(
            out / "failure.json",
            {
                "version": 1,
                "failed_closed": True,
                "error": str(error),
                "real_harness_started": False,
                "remote_model_called": False,
            },
        )
        if gateway in objects.containers:
            _copy_record(
                docker,
                gateway,
                "/record/gateway.ndjson",
                out / "gateway.ndjson",
                required=False,
            )
        if stub in objects.containers:
            _copy_record(
                docker,
                stub,
                "/record/stub.ndjson",
                out / "stub.ndjson",
                required=False,
            )
        return 1
    finally:
        _cleanup(docker, objects)
