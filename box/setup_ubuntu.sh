#!/usr/bin/env bash
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
readonly LOCK_TABLE=bluefire_lock

die() {
  printf 'setup: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage:
  box/setup_ubuntu.sh install
  box/setup_ubuntu.sh lock HOST RESOLVER
  box/setup_ubuntu.sh locked HOST RESOLVER

install prepares a fresh Ubuntu 24.04 machine for box/against_range.py.

lock is for a machine that is rented for one run and destroyed after it, and
it is the last of three steps there: install, then
`python3 box/against_range.py --prepare-only` while the machine can still
fetch, then lock. HOST is the host that the gateway forwards to, over https
on port 443, the one port the lock opens there. RESOLVER is the IPv4
address of a resolver that knows its name. From then on the machine's
network cards let out these frames and drop every other one:
  - TCP to port 443 of HOST, at the IPv4 addresses that RESOLVER gave for
    its name, to which the name is pinned in /etc/hosts;
  - lookups at RESOLVER, over UDP and TCP to its port 53;
  - ARP requests and replies;
  - the DHCP client's broadcasts: UDP from port 68 to port 67 of
    255.255.255.255. The client's renewal at half the lease, which it sends
    to the server alone, is dropped, and its broadcast at seven eighths of
    the lease renews it;
  - the SSH server's answers to the address that the session running lock
    came from: TCP from the server's port to that address, except a segment
    that opens a connection. A new session from that address works after
    the lock, and the first segment of a connection from the server's port
    to that address is dropped.
None of these leaves with options in its IPv4 header, such as a source
route. The lock lets no IPv6 out, so the machine's IPv6 address and DHCPv6
go silent. Run lock in the SSH session, as the user who logged in, not
through sudo or su: where SSH_CONNECTION is empty, it refuses. It ends with
0 only if HOST and RESOLVER still answer under the lock and two public
addresses, which answered before it, no longer do. Otherwise it leaves no
lock set: it takes an earlier one off before its first tries. A restart of
the machine clears the lock, and so do a restart of the nftables service
and `sudo nft delete table netdev bluefire_lock`.

What the lock does not stop:
  - root on the machine, who can take it off, or send past it with a tc
    rule or an XDP program that redirects frames to a card (the XDP
    program read from the kernel's source, not shown). Code that breaks
    out of the box or a range's container, or takes over the gateway or
    the edge record, could become root (read from the code, not shown;
    box/README.md says how);
  - a frame from an AF_XDP socket in the machine's own network, which goes
    past the lock. Root and a container on the host network can open one
    (by Docker's defaults). Of what a run starts, only the edge record can,
    and it sends nothing: the tool runs inside the box, whose frames leave
    through the machine's bridges as a container's do (read from the code,
    not shown). A packet socket's frames meet the lock, also with
    PACKET_QDISC_BYPASS;
  - TCP that opens no connection, from the SSH server's port to the
    session's address, written by a program that may write its own (root,
    or a container by Docker's defaults);
  - TCP simultaneous open: a container on a Docker bridge that tries a
    connection from the SSH server's port to the session's address gets it
    if a program at that address opens one to the server's port from the
    matching port at the same time, because the container's answer is a
    SYN-ACK, which the lock lets out;
  - data in lookups at RESOLVER, and whatever else is sent to its port 53;
  - ARP and DHCP broadcasts to the machine's network segment;
  - a network card added after the lock, or back from another namespace.
Only SSH from the session's address keeps working: any other way in, and a
self-hosted Actions runner, is cut. Set the provider's firewall to the same
two destinations as well, after lock, whose tries need the two public
addresses to answer first.

locked makes the tries that lock ends with, prints the lock's chain, and
does nothing else. It ends with 0 only if the chain drops by default on
every network card of the machine's own network namespace, its first rule
drops an IPv4 header with options, HOST and RESOLVER answer and the two
public addresses do not.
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
  # A run starts its root commands with "sudo -n", which fails where sudo would ask.
  sudo -n -k true 2>/dev/null ||
    die "this user needs sudo that asks for no password: a run's root commands cannot answer a prompt"
}

install_machine() {
  require_ubuntu_2404
  require_ordinary_user

  local setup_user package_cache docker_was_missing=0
  local -a packages=(qemu-system-x86 qemu-utils nftables python3-venv)
  setup_user=$(id -un)
  package_cache="$HOME/box-packages"

  if ! command -v docker >/dev/null; then
    # Ubuntu's docker.io only suggests Buildx, and the range's images are built with it.
    packages+=(docker.io docker-buildx)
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
  docker buildx version >/dev/null 2>&1 ||
    die "this Docker has no Buildx, which builds the range's images. Install the package docker-buildx (beside Ubuntu's docker.io) or docker-buildx-plugin (beside Docker's own packages), then rerun this command"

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
  # The lab is installed off the search path, so the next commands name it.
  printf '\nThis machine is ready. From %s, fetch and build everything a run reads:\n' "$REPO_ROOT"
  printf '  python3 box/against_range.py --prepare-only --work %q --lab %q\n' "$work" "$lab"
  printf 'Then run range one against the stand-in in the box:\n'
  printf '  python3 box/against_range.py --work %q --lab %q\n' "$work" "$lab"
  printf 'On a machine rented for one run, lock its way out between those two, to the\n'
  printf 'host the gateway forwards to and the resolver that knows its name:\n'
  printf '  box/setup_ubuntu.sh lock HOST RESOLVER\n'
}

# The IPv4 addresses that a resolver gives for a name, one a line. This script asks the
# resolver itself, over TCP, so the answer is that resolver's own and comes whole.
addresses_of() {
  python3 - "$1" "$2" <<'PY'
import socket
import struct
import sys

host, resolver = sys.argv[1], sys.argv[2]
labels = b"".join(bytes([len(label)]) + label for label in host.encode("ascii").split(b"."))
question = struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">BHH", 0, 1, 1)
with socket.create_connection((resolver, 53), 5) as lookup:
    lookup.sendall(struct.pack(">H", len(question)) + question)
    reader = lookup.makefile("rb")
    reply = reader.read(struct.unpack(">H", reader.read(2))[0])


def after_name(at):
    while 0 < reply[at] < 192:
        at += 1 + reply[at]
    return at + (2 if reply[at] else 1)


at = after_name(12) + 4
for _ in range(struct.unpack(">H", reply[6:8])[0]):
    at = after_name(at)
    kind, _, _, length = struct.unpack(">HHIH", reply[at:at + 10])
    if kind == 1 and length == 4:
        print(socket.inet_ntoa(reply[at + 10:at + 14]))
    at += 10 + length
PY
}

# try ADDRESS PORT WHAT NAME: one line that says what a TCP connection to ADDRESS and PORT
# came to within 5 seconds, and success only if that is WHAT it had to come to. A refusal
# means that the other end was reached, so it is neither "answered" nor "no answer".
try() {
  local came
  came=$(python3 - "$1" "$2" <<'PY'
import socket
import sys

try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()
    print("answered")
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print(f"no answer ({error})")
PY
  ) || true
  printf '  %s, %s port %s: %s\n' "$4" "$1" "$2" "${came:-could not be tried}"
  [[ $came == "$3"* ]]
}

# tries WHAT RESOLVER ADDRESS...: the tries that show a lock. Each ADDRESS of the host and
# the resolver must answer. WHAT is what a public address and another public resolver must
# come to: "answered" before the lock and "no answer" under it. Their silence under the lock
# shows something only because they answered without it.
tries() {
  local public=$1 resolver=$2 other=9.9.9.9 failed=0 address
  shift 2
  [[ $resolver != "$other" ]] || other=8.8.8.8
  for address; do try "$address" 443 answered "The allowed host" || failed=1; done
  try "$resolver" 53 answered "The resolver" || failed=1
  try 1.1.1.1 443 "$public" "A public address" || failed=1
  try "$other" 53 "$public" "Another resolver" || failed=1
  return "$failed"
}

# The network cards, one name a line: the devices that hardware backs. A frame from any other
# device (a bridge, a tunnel, a container's port, a macvlan child) leaves the machine through one.
network_cards() {
  local card
  for card in /sys/class/net/*/device; do
    if [[ -e $card ]]; then
      card=${card%/device}
      printf '%s\n' "${card##*/}"
    fi
  done
}

# The tries under a lock, at the addresses this machine has for the host, and then the lock's
# chain as the kernel holds it, each rule with the frames it has counted. The table alone shows
# nothing: its chain can be gone or let frames pass by default, a card can be missing from it,
# or the rule for IPv4 options can, and behind a provider's firewall that is closed the tries
# would not tell. The cards are those of this network namespace: one that root moved into
# another namespace is not seen here.
locked_machine() {
  local host=$1 resolver=$2 failed=0 chain hook first names card
  local options='^[[:space:]]*ip hdrlength != 5 counter packets [0-9]+ bytes [0-9]+ drop( |$)'
  local -a addresses cards
  mapfile -t addresses < <(getent ahostsv4 "$host" | cut -d' ' -f1 | sort -u)
  ((${#addresses[@]})) || { echo "  The allowed host: this machine has no IPv4 address for $host"; failed=1; }
  tries "no answer" "$resolver" "${addresses[@]}" || failed=1
  chain=$(sudo nft list chain netdev "$LOCK_TABLE" out) || return 1
  printf '%s\n' "$chain"
  hook=$(grep -m 1 ' hook egress ' <<<"$chain") || true
  [[ $hook == *' policy drop;'* ]] || { echo "  The lock's chain does not drop by default"; failed=1; }
  # The rule for IPv4 options has to be the chain's first, as nft prints it back: after an
  # allowance it would come too late for a packet that the allowance lets out.
  first=$(sed -n '/ hook egress /{n;p;q}' <<<"$chain")
  [[ $first =~ $options ]] ||
    { echo "  The lock's chain does not first drop an IPv4 header with options"; failed=1; }
  # The chain names its cards as `device "eth0"`, or as `devices = { eth0, eth1 }`.
  names=" $(tr '",{}' '    ' <<<"$hook") "
  mapfile -t cards < <(network_cards)
  for card in "${cards[@]}"; do
    [[ $names == *" $card "* ]] || { echo "  The network card $card is not under the lock"; failed=1; }
  done
  return "$failed"
}

lock_machine() {
  require_ubuntu_2404
  require_ordinary_user

  local host=$1 resolver=$2 session
  local ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
  local -a cards=() addresses=() ssh=()
  [[ $host =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || die "HOST must be a host name"
  [[ $resolver =~ $ipv4 ]] || die "RESOLVER must be an IPv4 address: the lock lets no IPv6 out"

  mapfile -t cards < <(network_cards)
  ((${#cards[@]})) || die "found no network card"

  # sudo and su hide the session, which is why this runs in it, as the user who logged in.
  read -r -a ssh <<<"${SSH_CONNECTION:-}"
  ((${#ssh[@]})) ||
    die "SSH_CONNECTION is empty, as at a console or after su or sudo -i, so the lock would let no SSH session in: run lock in the SSH session itself, as the user who logged in"
  [[ ${ssh[0]} =~ $ipv4 && ${ssh[3]:-} =~ ^[0-9]+$ ]] ||
    die "this SSH session came in over IPv6, which the lock drops: log in over IPv4 and run this again"
  session="@ll,96,16 0x0800 ip daddr ${ssh[0]} tcp sport ${ssh[3]} tcp flags & (syn | ack) != syn counter accept comment \"the SSH server's answers to the session's address\""

  # A lock that an earlier run of this step set comes off first: the tries before the new one
  # are made with nothing in the way.
  sudo nft destroy table netdev "$LOCK_TABLE" || die "nft could not take an earlier lock off"
  mapfile -t addresses < <(addresses_of "$host" "$resolver")
  ((${#addresses[@]})) || die "$resolver gave no IPv4 address for $host: no lock is set"
  echo "Before the lock:"
  tries answered "$resolver" "${addresses[@]}" ||
    die "every one of these must answer before the lock, or the tries under it show nothing: no lock is set"

  # The name stays with the addresses that the lock lets out.
  sudo sed -i "/ # $LOCK_TABLE\$/d" /etc/hosts
  printf '%s\n' "${addresses[@]/%/ $host # $LOCK_TABLE}" | sudo tee -a /etc/hosts >/dev/null

  # One chain where frames leave each card, in a table that nothing else writes to.
  #
  # A frame is judged by its own headers. In this family `ip ...` and `arp ...` read a frame
  # only when the kernel's label for it (meta protocol) says IPv4 or ARP, and a program with a
  # packet socket chooses that label. So each allowance also reads the type field of the
  # frame's Ethernet header, its bytes 12 and 13 (@ll,96,16: 0x0800 is IPv4, 0x0806 ARP), and
  # a frame passes only where the two agree. The field is named raw because nft 1.0.9 makes
  # `ether type` depend on the card that a frame came in by, which a frame on its way out does
  # not have: such a rule would never match here.
  #
  # The first rule drops an IPv4 header that carries options. A source route is such an
  # option: the packet is addressed to a first place and names another for that place to pass
  # it on to, and an allowance reads the first place alone. This rule does not read the type
  # field. That field keeps an allowance from passing a frame that is not what its label
  # says, and a rule that drops has nothing to keep in. It reads every frame that an
  # allowance for IPv4 can read: nft puts the same test of the label in front of
  # `ip hdrlength` as in front of `ip daddr`, so a frame under another label passes neither.
  #
  # The chain keeps no state, because on this kernel a netdev table cannot read a
  # connection's state (nft's ct expression does not load there). The SSH server's answers
  # are told from a new connection by their flags: a connection's first segment has SYN and
  # no ACK, and every other segment of it has ACK. A connection that the far end opens at the
  # moment a container here tries the same one needs only a SYN-ACK from this end, which
  # passes: the usage text names that limit.
  sudo nft -f - <<EOF || die "nft did not load the rules: no lock is set"
table netdev $LOCK_TABLE {
  chain out {
    type filter hook egress devices = { $(printf '"%s"\n' "${cards[@]}" | paste -s -d , -) } priority 0; policy drop;
    ip hdrlength != 5 counter drop comment "an IPv4 header with options"
$(printf '    @ll,96,16 0x0800 ip daddr %s tcp dport 443 counter accept comment "the allowed host"\n' "${addresses[@]}")
    @ll,96,16 0x0800 ip daddr $resolver udp dport 53 counter accept comment "the resolver"
    @ll,96,16 0x0800 ip daddr $resolver tcp dport 53 counter accept comment "the resolver"
    $session
    @ll,96,16 0x0806 arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation { request, reply } counter accept comment "ARP"
    @ll,96,16 0x0800 ip daddr 255.255.255.255 udp sport 68 udp dport 67 counter accept comment "the DHCP client's broadcasts"
    counter drop comment "everything else"
  }
}
EOF

  # With the machine's neighbours forgotten, the tries also show that ARP passes.
  sudo ip neigh flush all >/dev/null || true
  echo "Under the lock:"
  if ! locked_machine "$host" "$resolver"; then
    sudo nft destroy table netdev "$LOCK_TABLE" ||
      die "the lock did not hold, and nft could not take it off again"
    die "the lock did not hold, and it has been taken off again"
  fi
  echo "The lock holds."
}

command=${1:-}
case "$command" in
  install)
    (($# == 1)) || { usage >&2; exit 2; }
    install_machine
    ;;
  lock)
    (($# == 3)) || { usage >&2; exit 2; }
    lock_machine "$2" "$3"
    ;;
  locked)
    (($# == 3)) || { usage >&2; exit 2; }
    locked_machine "$2" "$3" || die "this machine is not locked"
    echo "The lock holds."
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
