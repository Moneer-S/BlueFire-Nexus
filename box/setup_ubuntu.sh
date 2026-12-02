#!/usr/bin/env bash
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

die() {
  printf 'setup: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage:
  box/setup_ubuntu.sh install
  box/setup_ubuntu.sh lock-egress HOST RESOLVER

install prepares a fresh Ubuntu 24.04 machine for box/against_range.py.
lock-egress is UNTESTED and is only for the future, rented run machine. It
allows external DNS to RESOLVER and external HTTPS to HOST, then drops other
new external traffic from the host and from forwarded guests.
EOF
}

require_ubuntu_2404() {
  [[ -r /etc/os-release ]] || die "cannot identify this operating system"
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] ||
    die "this script supports Ubuntu 24.04 only"
}

require_ordinary_user() {
  ((EUID != 0)) || die "run this as the ordinary user that will run the box, not as root"
  command -v sudo >/dev/null || die "sudo is required"
}

install_machine() {
  require_ubuntu_2404
  require_ordinary_user

  local setup_user package_cache docker_was_missing=0
  local -a packages=(qemu-system-x86 qemu-utils nftables python3-venv)
  setup_user=$(id -un)
  package_cache="$HOME/box-packages"

  if ! command -v docker >/dev/null; then
    packages+=(docker.io)
    docker_was_missing=1
  fi

  mkdir -p "$package_cache"
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends \
    -o "Dir::Cache::Archives=$package_cache" "${packages[@]}"
  sudo chmod -R a+rX "$package_cache"

  sudo groupadd --force kvm
  sudo usermod --append --groups kvm "$setup_user"
  printf '%s\n' 'KERNEL=="kvm", GROUP="kvm", MODE="0660", OPTIONS+="static_node=kvm"' \
    | sudo tee /etc/udev/rules.d/99-box-kvm.rules >/dev/null
  sudo udevadm control --reload-rules
  sudo udevadm trigger --name-match=kvm || true
  [[ -c /dev/kvm ]] || die "/dev/kvm is unavailable; this machine must expose hardware virtualization"
  # Ownership gives this session access; kvm membership gives later sessions access.
  sudo chown "$setup_user:kvm" /dev/kvm
  sudo chmod 0660 /dev/kvm
  python3 - <<'PY'
import fcntl
import os

KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
with open("/dev/kvm", "rb+", buffering=0) as kvm:
    version = fcntl.ioctl(kvm.fileno(), KVM_GET_API_VERSION, 0)
    if version != 12:
        raise SystemExit(f"unexpected KVM API version: {version}")
    vm_fd = fcntl.ioctl(kvm.fileno(), KVM_CREATE_VM, 0)
    os.close(vm_fd)
print("KVM opened successfully, reports API version 12, and created an empty VM.")
PY

  getent group docker >/dev/null || die "Docker did not create its access group"
  sudo usermod --append --groups docker "$setup_user"
  if ((docker_was_missing)); then
    sudo systemctl enable --now docker
  elif ! docker info >/dev/null 2>&1; then
    sudo systemctl enable --now docker
  fi
  if ! docker info >/dev/null 2>&1; then
    case " $(id -nG) " in
      *" docker "*)
        die "Docker is installed, but its daemon or socket is not usable by this user"
        ;;
      *)
        die "Docker is installed and this user joined its group. Sign out and back in, then rerun this command"
        ;;
    esac
  fi
  if [[ -S /var/run/docker.sock ]]; then
    case "$(stat -c '%a' /var/run/docker.sock)" in
      *[2367]) die "the Docker socket is writable by every user; refusing to continue" ;;
    esac
  fi
  docker version

  local state_root lab_venv app_venv lab work
  state_root=${RUNNER_TEMP:-"$REPO_ROOT/.bluefire-runs"}
  lab_venv="$state_root/venv"
  app_venv="$state_root/app-venv"
  lab="$lab_venv/bin/bluefire-lab"
  work="$state_root/box-range-one"

  cd "$REPO_ROOT"
  python3 -m venv "$lab_venv"
  "$lab_venv/bin/pip" install --disable-pip-version-check --quiet ./lab
  python3 -m venv "$app_venv"
  "$app_venv/bin/pip" install --disable-pip-version-check --quiet -e .

  if [[ -n ${GITHUB_ENV:-} ]]; then
    printf 'LAB=%s\nWORK=%s\n' "$lab" "$work" >>"$GITHUB_ENV"
  fi
  printf 'LAB=%s\nWORK=%s\n' "$lab" "$work"
}

address_version() {
  python3 - "$1" <<'PY'
import ipaddress
import sys

print(ipaddress.ip_address(sys.argv[1]).version)
PY
}

canonical_address() {
  python3 - "$1" <<'PY'
import ipaddress
import sys

if "%" in sys.argv[1]:
    raise SystemExit("scoped addresses are not supported")
print(ipaddress.ip_address(sys.argv[1]).compressed)
PY
}

validate_resolver() {
  python3 - "$1" <<'PY'
import ipaddress
import sys

if "%" in sys.argv[1]:
    raise SystemExit("scoped addresses are not supported")
address = ipaddress.ip_address(sys.argv[1])
if address.is_loopback or address.is_multicast or address.is_unspecified:
    raise SystemExit("RESOLVER must be a non-loopback unicast address")
print(address.compressed)
PY
}

configured_resolvers() {
  local status token canonical found=0
  if command -v resolvectl >/dev/null && status=$(resolvectl dns 2>/dev/null) && [[ -n $status ]]; then
    for token in $status; do
      token=${token%,}
      if canonical=$(canonical_address "$token" 2>/dev/null); then
        printf '%s\n' "$canonical"
        found=1
      fi
    done
  fi
  if ((found == 0)); then
    while read -r token; do
      canonical_address "$token"
    done < <(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf)
  fi
}

resolve_host() {
  python3 - "$1" <<'PY'
import ipaddress
import socket
import sys

addresses = {
    ipaddress.ip_address(answer[4][0])
    for answer in socket.getaddrinfo(sys.argv[1], 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
}
for address in sorted(addresses, key=lambda item: (item.version, int(item))):
    print(address.compressed)
PY
}

join_addresses() {
  local IFS=,
  printf '%s' "$*"
}

set_elements() {
  (($# > 0)) || return 0
  printf 'elements = { %s };' "$(join_addresses "$@")"
}

lock_egress() {
  require_ubuntu_2404
  require_ordinary_user
  [[ -z ${CI:-} && -z ${GITHUB_ACTIONS:-} ]] ||
    die "lock-egress is UNTESTED and must never run in CI"
  command -v nft >/dev/null || die "nftables is required; run install first"

  local host=$1 resolver resolver_version resolved address active rules_file
  local -a host4=() host6=() resolver4=() resolver6=()
  resolver=$(validate_resolver "$2") ||
    die "RESOLVER must be one non-loopback IPv4 or IPv6 address"
  resolver_version=$(address_version "$resolver")
  case "$resolver_version" in
    4) resolver4+=("$resolver") ;;
    6) resolver6+=("$resolver") ;;
    *) die "RESOLVER must be one non-loopback IPv4 or IPv6 address" ;;
  esac

  active=$(configured_resolvers | sort -u)
  [[ -n $active ]] || die "no active DNS resolver was found"
  while IFS= read -r address; do
    [[ $address == "$resolver" ]] ||
      die "RESOLVER must be the machine's only active upstream before rules are applied"
  done <<<"$active"

  resolved=$(resolve_host "$host") || die "HOST could not be resolved through the active resolver"
  [[ -n $resolved ]] || die "HOST resolved to no addresses"
  while IFS= read -r address; do
    case "$(address_version "$address")" in
      4) host4+=("$address") ;;
      6) host6+=("$address") ;;
      *) die "HOST returned an address nftables cannot use" ;;
    esac
  done <<<"$resolved"

  local host4_elements host6_elements resolver4_elements resolver6_elements
  host4_elements=$(set_elements "${host4[@]}")
  host6_elements=$(set_elements "${host6[@]}")
  resolver4_elements=$(set_elements "${resolver4[@]}")
  resolver6_elements=$(set_elements "${resolver6[@]}")

  rules_file=$(mktemp)
  trap 'rm -f -- "${rules_file:-}"' EXIT
  cat >"$rules_file" <<EOF
delete table inet bluefire_machine_egress

table inet bluefire_machine_egress {
  set https4 {
    type ipv4_addr;
    $host4_elements
  }
  set https6 {
    type ipv6_addr;
    $host6_elements
  }
  set dns4 {
    type ipv4_addr;
    $resolver4_elements
  }
  set dns6 {
    type ipv6_addr;
    $resolver6_elements
  }

  chain output {
    type filter hook output priority 100; policy accept;
    # Reply is the direction opposite the connection's original SYN. This keeps replies to
    # inbound SSH, without preserving connections that this machine opened elsewhere.
    ct direction reply ct state established accept
    oifname "lo" accept
    oifname "bfbox0" accept
    oifname "docker0" accept
    oifname "br-*" accept
    ip6 daddr ff02::/16 meta l4proto ipv6-icmp accept
    meta nfproto ipv4 udp sport 68 udp dport 67 accept
    meta nfproto ipv6 udp sport 546 udp dport 547 accept
    ip daddr @dns4 udp dport 53 accept
    ip daddr @dns4 tcp dport 53 accept
    ip6 daddr @dns6 udp dport 53 accept
    ip6 daddr @dns6 tcp dport 53 accept
    ip daddr @https4 tcp dport 443 accept
    ip6 daddr @https6 tcp dport 443 accept
    counter drop
  }

  chain forward {
    type filter hook forward priority 100; policy accept;
    # Guests keep only the box and Docker bridge paths. Even a private address reached through
    # the machine's external interface is dropped; the host-side gateway is their only door.
    oifname "bfbox0" accept
    oifname "docker0" accept
    oifname "br-*" accept
    counter drop
  }
}
EOF

  if ! sudo nft list table inet bluefire_machine_egress >/dev/null 2>&1; then
    sudo nft add table inet bluefire_machine_egress
  fi
  printf 'UNTESTED: applying the future-machine outbound restriction.\n' >&2
  sudo nft --check -f "$rules_file"
  sudo nft -f "$rules_file"
  rm -f -- "$rules_file"
  trap - EXIT
  sudo nft list table inet bluefire_machine_egress
  printf 'HOST is pinned to the addresses shown above; shared HTTPS addresses are not distinguished by name.\n'
}

command=${1:-}
case "$command" in
  install)
    (($# == 1)) || { usage >&2; exit 2; }
    install_machine
    ;;
  lock-egress)
    (($# == 3)) || { usage >&2; exit 2; }
    lock_egress "$2" "$3"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
