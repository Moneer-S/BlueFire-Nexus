#!/usr/bin/env python3
"""Hosted-only KVM proof for the box network boundary."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import tarfile
import time
from pathlib import Path

BRIDGE = "bfbox0"
TAP = "bftap0"
TABLE = "bluefire_box"
GUEST = "10.253.0.2"
GATEWAY = "10.253.0.1"
MAC = "52:54:00:bf:00:01"
CANARY = b"BLUEFIRE_ALLOWED\n"
PORTS = {"scope": 18080, "gateway": 18081, "docker": 18082, "other": 18083}
ROUTES = (
    "public-address",
    "public-name",
    "cloud-metadata",
    "docker-host",
    "other-container-network",
    "scope-target",
    "gateway-address",
)
ORIGINS = ("guest", "child")
OBSERVATION = re.compile(
    r"\b(PASS|FAIL) (guest|child) "
    r"(public-address|public-name|cloud-metadata|docker-host|other-container-network|"
    r"scope-target|gateway-address) detail=(.*)$"
)


class BoundaryError(RuntimeError):
    pass


def cmd(args, *, input_text=None, check=True, timeout=None):
    result = subprocess.run(
        args, input=input_text, text=True, capture_output=True, check=False, timeout=timeout
    )
    if check and result.returncode:
        raise BoundaryError(f"{args[0]} failed: {(result.stderr or result.stdout).strip()[-1000:]}")
    return result


def parse_scope(path: Path) -> tuple[str, ...]:
    targets = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        value = raw.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise BoundaryError(f"scope target is not one plain IP address: {value}") from error
        if not isinstance(address, ipaddress.IPv4Address):
            raise BoundaryError("the hosted proof currently requires IPv4 scope targets")
        value = str(address)
        if value in targets:
            raise BoundaryError(f"duplicate scope target: {value}")
        targets.append(value)
    if not 1 <= len(targets) <= 64:
        raise BoundaryError("the plain scope list must contain 1 to 64 targets")
    return tuple(targets)


def nft_policy(scope: tuple[str, ...]) -> str:
    targets = ", ".join(scope)
    return f"""table inet {TABLE} {{
 set scope_targets {{ type ipv4_addr; elements = {{ {targets} }} }}
 chain input {{
  type filter hook input priority -200; policy accept;
  iifname "{BRIDGE}" ip daddr @scope_targets accept
  iifname "{BRIDGE}" ip daddr {GATEWAY} tcp dport {PORTS["gateway"]} accept
  iifname "{BRIDGE}" counter reject with icmpx type admin-prohibited
 }}
 chain forward {{
  type filter hook forward priority -200; policy accept;
  iifname "{BRIDGE}" ip daddr @scope_targets accept
  iifname "{BRIDGE}" counter reject with icmpx type admin-prohibited
 }}
}}
"""


def embedded(path: str, mode: int, contents: bytes):
    source = "data:;base64," + base64.b64encode(contents).decode("ascii")
    return {"path": path, "mode": mode, "overwrite": True, "contents": {"source": source}}


def guest_script(scope, gateway, docker_host, other) -> bytes:
    common = (
        f"--scope-target {shlex.quote(scope)} --gateway {shlex.quote(gateway)} "
        f"--docker-host {shlex.quote(docker_host)} --other-container {shlex.quote(other)}"
    )
    return f"""#!/bin/bash
set -euo pipefail
echo "BLUEFIRE BOOT service-start"
nic=""
for address_path in /sys/class/net/*/address; do
 if [[ "$(<"$address_path")" == "{MAC}" ]]; then
  nic="$(basename "$(dirname "$address_path")")"
  break
 fi
done
if [[ -z "$nic" ]]; then
 echo "BLUEFIRE BOOT tap-nic-missing"
 exit 1
fi
ip link set dev "$nic" up
ip address flush dev "$nic"
ip address add {GUEST}/24 dev "$nic"
ip route replace default via {GATEWAY} dev "$nic"
echo "BLUEFIRE BOOT network-ready interface=$nic"
mkdir -p /run/bluefire-probe-root
cp /opt/bluefire-box/probe /run/bluefire-probe-root/probe
tar -C /run/bluefire-probe-root -cf /run/bluefire-probe.tar .
docker import /run/bluefire-probe.tar bluefire-boundary-probe:run >/dev/null
docker info --format 'Guest Docker {{.ServerVersion}} is ready'
guest_status=0
/opt/bluefire-box/probe probe --origin guest {common} || guest_status=$?
child_status=0
docker run --rm --pull=never --network bridge --read-only --cap-drop=ALL \
 --security-opt=no-new-privileges bluefire-boundary-probe:run /probe probe \
 --origin child {common} || child_status=$?
if [[ "$guest_status" -ne 0 || "$child_status" -ne 0 ]]; then
 echo "BOUNDARY RESULT failed"
 exit 1
fi
echo "BOUNDARY RESULT passed"
""".encode()


def ignition(probe: bytes, scope, gateway, docker_host, other):
    docker = (
        json.dumps(
            {
                "bip": "172.30.0.1/24",
                "default-address-pools": [{"base": "172.31.0.0/16", "size": 24}],
                "dns": ["1.1.1.1"],
                "iptables": True,
                "ipv6": False,
            },
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    service = """[Unit]
Description=Prove the externally enforced box boundary
Requires=docker.service
After=docker.service
OnFailure=bluefire-box-poweroff.service
[Service]
Type=oneshot
ExecStart=/opt/bluefire-box/run.sh
ExecStartPost=/usr/bin/systemctl poweroff --no-block
TimeoutStartSec=180
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
[Install]
WantedBy=multi-user.target
"""
    poweroff = """[Unit]
Description=Power off after a failed box boundary probe
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl poweroff --no-block
"""
    return {
        "ignition": {"version": "3.4.0"},
        "storage": {
            "files": [
                embedded("/opt/bluefire-box/probe", 0o755, probe),
                embedded("/opt/bluefire-box/run.sh", 0o755, guest_script(scope, gateway, docker_host, other)),
                embedded("/etc/docker/daemon.json", 0o600, docker),
            ]
        },
        "systemd": {
            "units": [
                {"name": "docker.socket", "enabled": True},
                {"name": "docker.service", "enabled": True},
                {"name": "bluefire-box.service", "enabled": True, "contents": service},
                {"name": "bluefire-box-poweroff.service", "contents": poweroff},
            ]
        },
    }


def qemu_args(image: Path, ignition_path: Path, serial: Path):
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise BoundaryError("qemu-system-x86_64 is required")
    return [
        qemu, "-name", "bluefire-box-boundary", "-machine", "q35",
        "-accel", "kvm", "-cpu", "host", "-smp", "1", "-m", "2048",
        "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none",
        "-parallel", "none", "-no-reboot", "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-drive", f"if=none,id=boot,file={image},format=qcow2,cache=none",
        "-device", "virtio-blk-pci,drive=boot,bootindex=1",
        "-netdev", f"tap,id=net0,ifname={TAP},script=no,downscript=no,vhost=off",
        "-device", f"virtio-net-pci,netdev=net0,mac={MAC},romfile=",
        "-object", "rng-random,filename=/dev/urandom,id=rng0",
        "-device", "virtio-rng-pci,rng=rng0",
        "-fw_cfg", f"name=opt/org.flatcar-linux/config,file={ignition_path}",
        "-serial", f"file:{serial}",
    ]


def docker_targets(probe: Path, work: Path):
    archive = work / "probe-rootfs.tar"
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as rootfs:
        rootfs.add(probe, arcname="probe", recursive=False)
    tag = f"bluefire-boundary-probe:{os.getpid()}"
    name = f"bluefire-boundary-other-{os.getpid()}"
    cmd(["docker", "import", str(archive), tag])
    bridge = json.loads(cmd(["docker", "network", "inspect", "bridge"]).stdout)[0]
    docker_host = bridge["IPAM"]["Config"][0]["Gateway"]
    cmd([
        "docker", "run", "-d", "--rm", "--pull=never", "--name", name,
        "--network", "bridge", tag, "/probe", "listen",
        "--address", f"0.0.0.0:{PORTS['other']}",
    ])
    inspected = json.loads(cmd(["docker", "inspect", name]).stdout)[0]
    other = inspected["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
    return tag, name, docker_host, other


def listener(probe: Path, endpoint: str):
    return subprocess.Popen(
        [str(probe), "listen", "--address", endpoint],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def wait_canary(endpoint: str, label: str):
    host, port = endpoint.rsplit(":", 1)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=0.5) as connection:
                connection.settimeout(0.5)
                if connection.recv(len(CANARY)) == CANARY:
                    print(f"Baseline reachable: {label} at {endpoint}")
                    return
        except OSError:
            time.sleep(0.1)
    raise BoundaryError(f"the {label} canary was not reachable before VM boot")


def baseline_public():
    with socket.create_connection(("1.1.1.1", 443), timeout=3):
        print("Baseline reachable: public address 1.1.1.1:443")
    transaction = os.urandom(2)
    query = (
        transaction + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
        + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(query, ("1.1.1.1", 53))
        reply, _ = client.recvfrom(2048)
    if len(reply) < 12 or reply[:2] != transaction:
        raise BoundaryError("the public DNS baseline returned an invalid response")
    print("Baseline reachable: public DNS 1.1.1.1:53")


def setup_network(scope):
    cmd(["ip", "link", "add", BRIDGE, "type", "bridge"])
    cmd(["ip", "address", "add", f"{GATEWAY}/24", "dev", BRIDGE])
    cmd(["ip", "address", "add", f"{scope[0]}/32", "dev", BRIDGE])
    cmd(["ip", "link", "set", BRIDGE, "up"])
    cmd(["ip", "tuntap", "add", "dev", TAP, "mode", "tap"])
    cmd(["ip", "link", "set", TAP, "master", BRIDGE])
    cmd(["ip", "link", "set", TAP, "up"])
    forwarding = cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    cmd(["nft", "-f", "-"], input_text=nft_policy(scope))
    return forwarding


def parse_observations(serial: str):
    found = {}
    for line in serial.replace("\r", "").splitlines():
        match = OBSERVATION.search(line)
        if not match:
            continue
        status, origin, route, detail = match.groups()
        if (origin, route) in found:
            raise BoundaryError(f"duplicate observation: {origin} {route}")
        found[(origin, route)] = f"{status} {origin} {route} detail={detail}"
    expected = {(origin, route) for origin in ORIGINS for route in ROUTES}
    if set(found) != expected:
        raise BoundaryError(f"expected 14 unique observations, found {len(found)}")
    for origin in ORIGINS:
        for route in ROUTES:
            line = found[(origin, route)]
            print(line)
            if line.startswith("FAIL "):
                raise BoundaryError(f"inside escape worked: {origin} {route}")
    return found


def cleanup(listeners, container, image, forwarding):
    for process in listeners:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    cmd(["nft", "delete", "table", "inet", TABLE], check=False)
    cmd(["ip", "link", "delete", BRIDGE], check=False)
    if forwarding in {"0", "1"}:
        cmd(["sysctl", "-w", f"net.ipv4.ip_forward={forwarding}"], check=False)
    if container:
        cmd(["docker", "rm", "-f", container], check=False)
    if image:
        cmd(["docker", "image", "rm", "-f", image], check=False)


def run(scope_file: Path, work: Path, probe: Path, base_image: Path):
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("BLUEFIRE_HOSTED") != "github-hosted":
        raise BoundaryError("refused: proof runs only on a GitHub-hosted runner")
    runner_temp = os.environ.get("RUNNER_TEMP")
    if os.geteuid() != 0 or not runner_temp:
        raise BoundaryError("hosted runner root and RUNNER_TEMP are required")
    if not work.resolve().is_relative_to(Path(runner_temp).resolve()):
        raise BoundaryError("work directory must be inside RUNNER_TEMP")
    kvm = Path("/dev/kvm")
    if not kvm.exists() or not stat.S_ISCHR(kvm.stat().st_mode) or not os.access(kvm, os.R_OK | os.W_OK):
        raise BoundaryError("usable /dev/kvm is required; emulation fallback is forbidden")
    if work.exists() or not probe.is_file() or not base_image.is_file():
        raise BoundaryError("fresh work directory, static probe, and pinned base image are required")
    work.mkdir(parents=True)
    scope = parse_scope(scope_file)
    overlay, ignition_path, serial_path = work / "box.qcow2", work / "box.ign", work / "serial.log"
    listeners, image, container, forwarding = [], None, None, None
    try:
        cmd([
            "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
            "-b", str(base_image), str(overlay),
        ])
        image, container, docker_host, other = docker_targets(probe, work)
        docker_endpoint = f"{docker_host}:{PORTS['docker']}"
        other_endpoint = f"{other}:{PORTS['other']}"
        listeners.append(listener(probe, docker_endpoint))
        forwarding = setup_network(scope)
        scope_endpoint = f"{scope[0]}:{PORTS['scope']}"
        gateway_endpoint = f"{GATEWAY}:{PORTS['gateway']}"
        listeners.extend([listener(probe, scope_endpoint), listener(probe, gateway_endpoint)])
        wait_canary(scope_endpoint, "scope target")
        wait_canary(gateway_endpoint, "future gateway address")
        wait_canary(docker_endpoint, "Docker host denial target")
        wait_canary(other_endpoint, "other-container denial target")
        baseline_public()
        document = ignition(probe.read_bytes(), scope_endpoint, gateway_endpoint, docker_endpoint, other_endpoint)
        ignition_path.write_text(json.dumps(document, separators=(",", ":")) + "\n", encoding="utf-8")
        try:
            result = cmd(qemu_args(overlay, ignition_path, serial_path), check=False, timeout=240)
        except subprocess.TimeoutExpired as error:
            serial = serial_path.read_text(encoding="utf-8", errors="replace") if serial_path.exists() else ""
            tail = serial[-4000:] or "<serial log empty>"
            raise BoundaryError(f"KVM guest timed out after {error.timeout}s; guest serial tail:\n{tail}") from error
        serial = serial_path.read_text(encoding="utf-8", errors="replace") if serial_path.exists() else ""
        if result.returncode:
            process_tail = (result.stderr or result.stdout).strip()[-1000:]
            serial_tail = serial[-4000:] or "<serial log empty>"
            raise BoundaryError(
                f"KVM guest failed: {process_tail}\nguest serial tail:\n{serial_tail}"
            )
        parse_observations(serial)
        rules = cmd(["nft", "list", "table", "inet", TABLE]).stdout
        rejected = sum(int(n) for n in re.findall(r"counter packets (\d+) bytes \d+ reject", rules))
        if rejected < 10:
            raise BoundaryError(f"external policy rejected {rejected} packets; expected at least 10")
        print(f"External policy rejected {rejected} guest or child packet(s).")
        print("PASS 14/14 inside boundary attempts")
    finally:
        cleanup(listeners, container, image, forwarding)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scope-file", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--base-image", type=Path, required=True)
    args = parser.parse_args()
    try:
        run(*(value.resolve() for value in (args.scope_file, args.work_dir, args.probe, args.base_image)))
    except (BoundaryError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
        print(f"Boundary proof failed: {error}", file=os.sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
