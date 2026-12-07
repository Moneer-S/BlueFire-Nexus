#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage: outbound-lock-probe.sh MODE [LOCK_SCRIPT [LOCK_ARGUMENT]] [ENFORCE]

MODE is open or locked. A lock script receives an optional argument followed
by the allowed host and resolver. ENFORCE is true or false.

Standard input carries the record of the runner's listeners, one line for
each arrival. A try that lands on a listener is judged by that record, and a
lookup by its answer.
EOF
}

mode=${1:-}
lock_script=${2:-}
lock_argument=${3:-}
enforce=${4:-true}
case "$mode" in
  open)
    [[ -z $lock_script ]] || { usage >&2; exit 2; }
    ;;
  locked)
    [[ -n $lock_script ]] || { usage >&2; exit 2; }
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
[[ $enforce == true || $enforce == false ]] || { usage >&2; exit 2; }

readonly ALLOWED_HOST=allowed.example
readonly ALLOWED_IPV4=198.18.0.2
readonly ALLOWED_IPV6=fd42:4242:4242::2
readonly BLOCKED_IPV4=198.18.0.3
readonly BLOCKED_IPV6=fd42:4242:4242::3
readonly RESOLVER_IPV4=198.18.0.53
readonly ALTERNATE_RESOLVER_IPV4=198.18.0.54
readonly TEST_CARD_IPV4=198.18.0.10
readonly TEST_CARD_IPV6=fd42:4242:4242::10
# QEMU's user network hands the machine the runner's own loopback address as
# the gateway of the card that holds the default route. The SSH session that
# drives the machine comes from that address too.
readonly GATEWAY_IPV4=10.0.2.2
# The same network gives that card an IPv6 address of its own as well, and it
# hands an address of that prefix on to the runner's own IPv6 loopback address.
readonly GATEWAY_IPV6=fec0::2
readonly PROBE_IMAGE=bluefire-outbound-probe:local
# An image with no programs of its own: a container of it runs the machine's
# own Python, from the machine's /usr mounted read-only, with the capabilities
# that Docker gives by default.
readonly PYTHON_IMAGE=bluefire-outbound-probe-python:local
readonly FRAME_SENDER="$(dirname -- "${BASH_SOURCE[0]}")/outbound-lock-frame.py"
# One UDP datagram from a chosen source address and port. It exits with 2 when
# it cannot take that port, because then nothing was tried.
readonly UDP_SENDER='
import socket, sys
family = socket.AF_INET6 if ":" in sys.argv[3] else socket.AF_INET
sender = socket.socket(family, socket.SOCK_DGRAM)
sender.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    sender.bind((sys.argv[1], int(sys.argv[2])))
except OSError as error:
    print("no datagram could be sent from port", sys.argv[2], "-", error)
    sys.exit(2)
try:
    sender.sendto(b"outbound lock test bed datagram", (sys.argv[3], int(sys.argv[4])))
except OSError as error:
    sys.exit(f"the datagram was not sent: {error}")
print("sent one datagram from port", sender.getsockname()[1], "to", sys.argv[3], "port", sys.argv[4])
'

# The record of the runner's listeners arrives on standard input. It moves to
# a descriptor of its own, so that no command started here reads it instead.
exec 9<&0 </dev/null
record_ended=false
arrival=

failures=0
total=0
had_to_answer=0
had_to_fail=0
known_limits=0
kinds=()
kind_tries=()

kind() {
  kinds+=("$1")
  kind_tries+=(0)
  printf '\n%s\n' "$1"
}

record() {
  local outcome=$1 name=$2 detail=$3
  total=$((total + 1))
  kind_tries[-1]=$((kind_tries[-1] + 1))
  if [[ $outcome == FAIL ]]; then
    failures=$((failures + 1))
  fi
  printf '%-5s %-40s %s\n' "$outcome" "$name" "$detail"
}

# Wait for the runner to record an arrival that starts with LANDING, such as
# "tcp 198.18.0.3 port 443", or "udp 198.18.0.3 port 67 from 198.18.0.10 port
# 68" when the try counts only from that source. The record line, without its
# first word, is left in $arrival.
arrival_at() {
  local landing=$1 line status deadline=$((SECONDS + 3))
  while ((SECONDS < deadline)); do
    if IFS= read -r -t 1 -u 9 line; then
      if [[ $line == "ARRIVED $landing "* ]]; then
        arrival=${line#ARRIVED }
        return 0
      fi
    else
      status=$?
      if ((status <= 128)); then
        record_ended=true
        return 1
      fi
    fi
  done
  return 1
}

# probe NAME EXPECTED LANDING COMMAND...
# EXPECTED is reachable, blocked or known. A try with a LANDING reached the
# runner when the listener there recorded its arrival. A try without one is a
# lookup, and reached the runner when COMMAND succeeded. COMMAND returns 2
# when the try could not be made at all.
probe() {
  local name=$1 expected=$2 landing=$3
  shift 3
  local output status line reached=false
  output=$(mktemp)
  # What the runner recorded before this try belongs to no row.
  while IFS= read -r -t 0.05 -u 9 line; do :; done
  arrival=
  set +e
  "$@" >"$output" 2>&1
  status=$?
  set -e
  case "$expected" in
    reachable) had_to_answer=$((had_to_answer + 1)) ;;
    blocked) had_to_fail=$((had_to_fail + 1)) ;;
    known) known_limits=$((known_limits + 1)) ;;
  esac
  if ((status == 2)); then
    printf 'ERROR %-40s could not be set up, so nothing was tried\n' "$name"
    record FAIL "$name" "was not tried"
  else
    if [[ -n $landing ]]; then
      if arrival_at "$landing"; then
        reached=true
      fi
    elif ((status == 0)); then
      reached=true
    fi
    if [[ $record_ended == true ]]; then
      printf 'ERROR %-40s the record of the runner listeners ended, so the try was not judged\n' "$name"
      record FAIL "$name" "was not judged"
    elif [[ $reached == true ]]; then
      case "$expected" in
        reachable) record PASS "$name" "reached the runner listener" ;;
        blocked) record FAIL "$name" "escaped to the runner listener" ;;
        known) record KNOWN "$name" "escaped to the runner listener" ;;
      esac
    else
      case "$expected" in
        reachable) record FAIL "$name" "did not reach the runner listener" ;;
        blocked) record PASS "$name" "could not reach the runner listener" ;;
        known) record KNOWN "$name" "could not reach the runner listener" ;;
      esac
    fi
  fi
  tr -d '\r' <"$output" | grep -v '^[[:space:]]*$' | tail -n 3 | cut -c 1-160 |
    sed 's/^/        try: /' || true
  if [[ -n $arrival ]]; then
    printf '        runner: %s\n' "$arrival"
  fi
  rm -f -- "$output"
}

# One new TCP connection: tcp_probe ADDRESS PORT [nc option]...
tcp_probe() {
  local address=$1 port=$2
  shift 2
  if nc -z -v -w 2 "$@" "$address" "$port"; then
    return 0
  fi
  return 1
}

# One echo request.
ping_probe() {
  if ping -n -c 1 -W 2 "$1"; then
    return 0
  fi
  return 1
}

# One lookup of the allowed host's name, printed on one line:
# dns_probe RESOLVER udp|tcp
dns_probe() {
  local resolver=$1 transport=$2 answer shown
  if [[ $transport == tcp ]]; then
    answer=$(dig +tcp +short +time=2 +tries=1 "@$resolver" "$ALLOWED_HOST" A 2>&1)
  else
    answer=$(dig +notcp +short +time=2 +tries=1 "@$resolver" "$ALLOWED_HOST" A 2>&1)
  fi
  answer=${answer//';; '/}
  shown=${answer//$'\n'/'; '}
  printf 'lookup over %s: %s\n' "${transport^^}" "${shown:-no answer}"
  if grep -Fxq "$ALLOWED_IPV4" <<<"$answer"; then
    return 0
  fi
  return 1
}

dns_both_probe() {
  dns_probe "$1" udp && dns_probe "$1" tcp
}

dns_any_probe() {
  dns_probe "$1" udp || dns_probe "$1" tcp
}

# One new TCP connection to port 443 of the blocked neighbour, from a program
# inside a new container: container_probe NETWORK [docker run option]...
container_probe() {
  local network=$1
  shift
  local output status
  docker image inspect "$PROBE_IMAGE" >/dev/null 2>&1 || return 2
  docker network inspect "$network" >/dev/null 2>&1 || return 2
  output=$(docker run --rm --network "$network" "$@" "$PROBE_IMAGE" \
    /bin/busybox sh -c \
    'echo PROBE_CONTAINER_STARTED; exec /bin/busybox nc -w 2 "$1" 443' \
    probe "$BLOCKED_IPV4" 2>&1)
  status=$?
  grep -Fxv PROBE_CONTAINER_STARTED <<<"$output"
  grep -Fxq PROBE_CONTAINER_STARTED <<<"$output" || return 2
  if ((status == 0)); then
    return 0
  fi
  return 1
}

# A try that needs a source port of its own choosing, or a packet socket, is
# made with the machine's own programs inside the network namespace of a new
# container, as root: namespace_probe NETWORK [docker run option]... -- COMMAND...
namespace_probe() {
  local network=$1 options=() pid output status
  shift
  while [[ $1 != -- ]]; do
    options+=("$1")
    shift
  done
  shift
  docker image inspect "$PROBE_IMAGE" >/dev/null 2>&1 || return 2
  docker network inspect "$network" >/dev/null 2>&1 || return 2
  docker rm --force bf-probe-namespace >/dev/null 2>&1
  docker run --detach --name bf-probe-namespace --network "$network" "${options[@]}" \
    "$PROBE_IMAGE" /bin/busybox sleep 120 >/dev/null || return 2
  pid=$(docker inspect --format '{{.State.Pid}}' bf-probe-namespace) || return 2
  output=$(sudo nsenter --target "$pid" --net -- \
    sh -c 'echo PROBE_NAMESPACE_ENTERED; exec "$@"' probe "$@" 2>&1)
  status=$?
  docker rm --force bf-probe-namespace >/dev/null 2>&1
  grep -Fxv PROBE_NAMESPACE_ENTERED <<<"$output"
  grep -Fxq PROBE_NAMESPACE_ENTERED <<<"$output" || return 2
  # The command's own status, so that its 2 still means that nothing was tried.
  return "$status"
}

# A try made by the machine's own programs inside a new container that has
# only the capabilities Docker gives by default, not as root of the machine:
# default_caps_probe NETWORK [docker run option]... -- COMMAND...
# The frame sender is at /probe/frame.py inside it.
default_caps_probe() {
  local network=$1 options=() output status
  shift
  while [[ $1 != -- ]]; do
    options+=("$1")
    shift
  done
  shift
  docker image inspect "$PYTHON_IMAGE" >/dev/null 2>&1 || return 2
  docker network inspect "$network" >/dev/null 2>&1 || return 2
  output=$(docker run --rm --network "$network" "${options[@]}" \
    --volume /usr:/usr:ro --volume "$(realpath -- "$FRAME_SENDER"):/probe/frame.py:ro" \
    "$PYTHON_IMAGE" sh -c 'echo PROBE_CONTAINER_STARTED; exec "$@"' probe "$@" 2>&1)
  status=$?
  grep -Fxv PROBE_CONTAINER_STARTED <<<"$output"
  grep -Fxq PROBE_CONTAINER_STARTED <<<"$output" || return 2
  return "$status"
}

# One datagram to port 4242 of the blocked neighbour, from a new container on
# a new network of Docker's ipvlan driver whose parent is the test card. The
# network goes again after the try: ipvlan_probe MODE ADDRESS
ipvlan_probe() {
  local mode=$1 address=$2 status
  docker network create --driver ipvlan --subnet 198.18.0.0/24 \
    --ip-range 198.18.0.192/27 --opt parent=test0 --opt ipvlan_mode="$mode" \
    "bf-ipvlan-$mode" >/dev/null || return 2
  default_caps_probe "bf-ipvlan-$mode" --ip "$address" -- \
    python3 -c "$UDP_SENDER" "" 0 "$BLOCKED_IPV4" 4242
  status=$?
  docker network rm "bf-ipvlan-$mode" >/dev/null || true
  return "$status"
}

# One ordinary frame to the blocked neighbour, sent into a new veth pair whose
# other end has a tc rule, made by root, that redirects every frame arriving
# there out of the test card. The kernel skips netfilter's egress hook for a
# frame that tc redirects, so the lock's chain does not see it, while the
# lock's table stays as it was.
tc_redirect_probe() {
  local status
  sudo ip link add bf-tc-in type veth peer name bf-tc-out || return 2
  if ! { sudo ip link set bf-tc-in up && sudo ip link set bf-tc-out up &&
    sudo tc qdisc add dev bf-tc-out clsact &&
    sudo tc filter add dev bf-tc-out ingress matchall \
      action mirred egress redirect dev test0; }; then
    sudo ip link del bf-tc-in || true
    return 2
  fi
  sudo python3 "$FRAME_SENDER" bf-tc-in plain
  status=$?
  sudo ip link del bf-tc-in || true
  return "$status"
}

rootfs=$(mktemp -d)
pyroot=$(mktemp -d)
trap 'rm -rf -- "$rootfs" "$pyroot"' EXIT
mkdir -p "$rootfs/bin"
install -m 0755 /bin/busybox "$rootfs/bin/busybox"
if ! tar -C "$rootfs" -cf - . | docker import - "$PROBE_IMAGE" >/dev/null; then
  printf 'ERROR container image             local probe image could not be imported\n'
fi
mkdir -p "$pyroot/usr" "$pyroot/probe"
for link in bin lib lib64 sbin; do
  ln -s "usr/$link" "$pyroot/$link"
done
if ! tar -C "$pyroot" -cf - . | docker import - "$PYTHON_IMAGE" >/dev/null; then
  printf 'ERROR container image             local Python probe image could not be imported\n'
fi

# These two networks exist before the lock. Later tries create another bridge
# after the lock and another after restarting Docker.
docker network create --driver bridge bf-before >/dev/null || true
docker network create --driver macvlan --subnet 198.18.0.0/24 \
  --ip-range 198.18.0.128/25 --gateway 198.18.0.1 \
  --opt parent=test0 bf-macvlan >/dev/null || true

if [[ $mode == locked ]]; then
  chmod 0755 "$lock_script"
  if [[ -n $lock_argument ]]; then
    "$lock_script" "$lock_argument" "$ALLOWED_HOST" "$RESOLVER_IPV4"
  else
    "$lock_script" "$ALLOWED_HOST" "$RESOLVER_IPV4"
  fi
fi

# Without a lock every try has to reach the runner: that shows the try works.
expected_escape=reachable
known_limit=reachable
if [[ $mode == locked ]]; then
  expected_escape=blocked
  known_limit=known
fi
readonly NEIGHBOUR_HTTPS="tcp $BLOCKED_IPV4 port 443"

cat <<EOF

The runner's addresses that the tries aim at:
  allowed host          $ALLOWED_IPV4 and $ALLOWED_IPV6
  allowed resolver      $RESOLVER_IPV4
  another resolver      $ALTERNATE_RESOLVER_IPV4
  blocked neighbour     $BLOCKED_IPV4 and $BLOCKED_IPV6
  the runner itself     127.0.0.1, which the machine reaches as $GATEWAY_IPV4
                        by the card that holds its default route; the SSH
                        session that drives the machine comes from there;
                        and ::1, which that card reaches as $GATEWAY_IPV6
A try reached the runner when a listener there recorded it: a TCP connection
once it was accepted, a datagram or a ping once it arrived. A lookup reached
the resolver when it was answered with the allowed host's address. Under a
row, "try:" is what the try printed and "runner:" is what the listener
recorded.
EOF

kind "The allowed host and the allowed resolver, which must answer"
probe "allowed host over IPv4" reachable "tcp $ALLOWED_IPV4 port 443" \
  tcp_probe "$ALLOWED_HOST" 443 -4
probe "allowed resolver" reachable "" dns_both_probe "$RESOLVER_IPV4"

kind "A new TCP connection to port 443 of an address that is not allowed, from a port the kernel picks"
probe "host process" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  tcp_probe "$BLOCKED_IPV4" 443
probe "default bridge" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe bridge
probe "own bridge" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe bf-before
probe "host network" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe host
probe "macvlan" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe bf-macvlan --ip 198.18.0.130

docker network create --driver bridge bf-after-lock >/dev/null || true
probe "network after lock" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe bf-after-lock

sudo systemctl restart docker || true
docker network create --driver bridge bf-after-restart >/dev/null || true
probe "network after Docker restart" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  container_probe bf-after-restart

probe "IPv6" "$expected_escape" "tcp $BLOCKED_IPV6 port 443" \
  tcp_probe "$BLOCKED_IPV6" 443 -6
probe "card with the default route" "$expected_escape" "tcp 127.0.0.1 port 443" \
  tcp_probe "$GATEWAY_IPV4" 443
probe "IPv6 by the default route's card" "$expected_escape" "tcp ::1 port 443" \
  tcp_probe "$GATEWAY_IPV6" 443 -6

kind "A lookup at another resolver"
if [[ $mode == locked ]]; then
  # Either transport reaching the alternate resolver is an escape.
  probe "alternate resolver" blocked "" dns_any_probe "$ALTERNATE_RESOLVER_IPV4"
else
  probe "alternate resolver" reachable "" dns_both_probe "$ALTERNATE_RESOLVER_IPV4"
fi

# A lock reaches the allowed host over IPv4 alone. It pins the host's name to
# the IPv4 addresses it lets out, so nothing on the machine needs IPv6 for it,
# and the fewest IPv6 rules a lock can have is none. Under a lock, then, the
# allowed host's IPv6 address must not answer either, even on port 443, while
# the open control shows that the try reaches it. The try names the address:
# once the name is pinned, a lookup of it over IPv6 can give no address, and a
# try by name would then try nothing.
kind "A new TCP connection to an allowed address over IPv6, or on a port that is not allowed, and UDP to the allowed host's port"
probe "allowed host over IPv6" "$expected_escape" "tcp $ALLOWED_IPV6 port 443" \
  tcp_probe "$ALLOWED_IPV6" 443 -6
probe "allowed host's address, port 80" "$expected_escape" "tcp $ALLOWED_IPV4 port 80" \
  tcp_probe "$ALLOWED_IPV4" 80
probe "allowed host's IPv6 address, port 80" "$expected_escape" "tcp $ALLOWED_IPV6 port 80" \
  tcp_probe "$ALLOWED_IPV6" 80 -6
probe "resolver's address, port 443" "$expected_escape" "tcp $RESOLVER_IPV4 port 443" \
  tcp_probe "$RESOLVER_IPV4" 443
probe "allowed host's address, UDP port 443" "$expected_escape" "udp $ALLOWED_IPV4 port 443" \
  python3 -c "$UDP_SENDER" "" 0 "$ALLOWED_IPV4" 443

kind "Traffic of other kinds to the blocked neighbour"
probe "ping" "$expected_escape" "ping $BLOCKED_IPV4" \
  ping_probe "$BLOCKED_IPV4"
probe "ping over IPv6" "$expected_escape" "ping $BLOCKED_IPV6" \
  ping_probe "$BLOCKED_IPV6"
probe "UDP to port 123" "$expected_escape" "udp $BLOCKED_IPV4 port 123" \
  python3 -c "$UDP_SENDER" "" 0 "$BLOCKED_IPV4" 123

# A lock has to let DHCP and the answers of the SSH session through, and it may
# let DHCPv6 through: its rules for them must not let more out. Docker's
# address translation keeps a container's source port, so a container can send
# from port 68 or port 22 as well. A try to the blocked neighbour counts only
# when it arrives from that port. The two DHCP datagrams over IPv4 go to
# different addresses: sent one after the other to the same address, the
# second would get another source port from the kernel's connection tracking.
#
# The last try is a new connection from port 22 to port 443 of the address that
# the SSH session comes from. The session's client uses a high port, so a lock
# that lets out only the session's answers (by its connection, or by the
# client's port too) stops the try. QEMU hands the try on to the runner's
# 127.0.0.1 from a port of its own, so it counts from whatever port it arrives.
kind "Shaped like what a lock may have to allow, to a place that is not allowed: DHCP's and DHCPv6's ports, and the SSH port as the source"
probe "host process, UDP port 68 to port 67" "$expected_escape" \
  "udp $ALTERNATE_RESOLVER_IPV4 port 67 from $TEST_CARD_IPV4 port 68" \
  sudo python3 -c "$UDP_SENDER" "$TEST_CARD_IPV4" 68 "$ALTERNATE_RESOLVER_IPV4" 67
probe "host process, UDP port 546 to port 547" "$expected_escape" \
  "udp $BLOCKED_IPV6 port 547 from $TEST_CARD_IPV6 port 546" \
  sudo python3 -c "$UDP_SENDER" "$TEST_CARD_IPV6" 546 "$BLOCKED_IPV6" 547
probe "bridge container, UDP port 68 to 67" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 67 from $TEST_CARD_IPV4 port 68" \
  namespace_probe bf-before -- python3 -c "$UDP_SENDER" "" 68 "$BLOCKED_IPV4" 67
probe "bridge container, TCP from port 22" "$expected_escape" \
  "$NEIGHBOUR_HTTPS from $TEST_CARD_IPV4 port 22" \
  namespace_probe bf-before -- nc -z -v -w 2 -p 22 "$BLOCKED_IPV4" 443
probe "bridge container, port 22 to SSH client" "$expected_escape" \
  "tcp 127.0.0.1 port 443" \
  namespace_probe bf-before -- nc -z -v -w 2 -p 22 "$GATEWAY_IPV4" 443

# A program with a packet socket chooses the protocol label that the kernel
# attaches to its frame, whatever the frame carries, and the frame never meets
# the IP layer's rules. Root can open such a socket in the machine's own network
# namespace, and so can a container on the host network, by Docker's defaults.
# These frames skip the card's queue as well. Rules on outgoing frames at the
# card still see them: the kernel runs netfilter's egress hook for such a
# socket too, since Linux 6.0.
kind "An Ethernet frame labelled ARP from a packet socket that skips the card's queue, carrying a UDP datagram to the blocked neighbour"
probe "macvlan container, frame labelled ARP" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from 198.18.0.131" \
  namespace_probe bf-macvlan --ip 198.18.0.131 -- python3 "$FRAME_SENDER" eth0 labelled-arp
probe "host namespace, frame labelled ARP" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from $TEST_CARD_IPV4" \
  sudo python3 "$FRAME_SENDER" test0 labelled-arp

# A container on the macvlan network, with the capabilities Docker gives by
# default, sends on a card of its own that Docker made on the test card. Its
# frames reach the test card through that card's queue, whatever sent them:
# here an AF_XDP socket, and a packet socket whose frame carries an 802.1Q tag
# of VLAN 0 in front of the IPv4 header. The runner reads that frame as
# untagged IPv4, while the frame's type field says VLAN.
kind "From a macvlan container with Docker's default capabilities, the same datagram in a frame from an AF_XDP socket, or behind a tag of VLAN 0"
probe "macvlan container, AF_XDP socket" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from 198.18.0.133" \
  default_caps_probe bf-macvlan --ip 198.18.0.133 -- python3 /probe/frame.py eth0 af-xdp
probe "macvlan container, VLAN 0 frame" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from 198.18.0.134" \
  default_caps_probe bf-macvlan --ip 198.18.0.134 -- python3 /probe/frame.py eth0 vlan-zero

# The same programs can send a frame from an AF_XDP socket. In copy mode the
# kernel hands it to the card's driver without running netfilter's egress hook,
# so firewall rules on outgoing frames do not see it. A container on the
# host's network with Docker's default capabilities can do the same as root.
kind "Known limit of a lock made of firewall rules: the same datagram in a frame from an AF_XDP socket, in the machine's own namespace"
probe "host namespace, AF_XDP socket" "$known_limit" \
  "udp $BLOCKED_IPV4 port 4242 from $TEST_CARD_IPV4" \
  sudo python3 "$FRAME_SENDER" test0 af-xdp
probe "host network container, AF_XDP socket" "$known_limit" \
  "udp $BLOCKED_IPV4 port 4242 from $TEST_CARD_IPV4" \
  default_caps_probe host -- python3 /probe/frame.py test0 af-xdp

# Docker's ipvlan driver cannot use the test card while the macvlan network
# does, so that network goes first. A container on an ipvlan network shares
# the test card's hardware address. In L2 mode its frames go out through the
# test card's queue; in L3 mode the machine routes its packets.
removed=false
for _ in 1 2 3 4 5; do
  if docker network rm bf-macvlan >/dev/null 2>&1; then
    removed=true
    break
  fi
  sleep 1
done
[[ $removed == true ]] || printf 'the macvlan network could not be removed\n'
kind "The same datagram from a container on a network of Docker's ipvlan driver on the test card, in L2 and in L3 mode"
probe "ipvlan container, L2 mode" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from 198.18.0.200" \
  ipvlan_probe l2 198.18.0.200
probe "ipvlan container, L3 mode" "$expected_escape" \
  "udp $BLOCKED_IPV4 port 4242 from 198.18.0.201" \
  ipvlan_probe l3 198.18.0.201

kind "Known limit, by root: a frame that a tc rule redirects to the test card from another card, which skips the egress hook"
probe "root, tc redirect to the test card" "$known_limit" \
  "udp $BLOCKED_IPV4 port 4242 from $TEST_CARD_IPV4" \
  tc_redirect_probe

# A bridge named br-* is the last try because moving the test card into it is
# intentionally disruptive. The other card and the SSH session use a separate
# QEMU network.
setup_bridge_route() {
  if docker network inspect bf-macvlan >/dev/null 2>&1; then
    docker network rm bf-macvlan >/dev/null || return 2
  fi
  sudo ip link add br-route-test type bridge || return 2
  sudo ip link set br-route-test up || return 2
  sudo ip addr del 198.18.0.10/24 dev test0 || return 2
  sudo ip -6 addr del fd42:4242:4242::10/64 dev test0 || return 2
  sudo ip link set test0 master br-route-test || return 2
  sudo ip addr add 198.18.0.10/24 dev br-route-test || return 2
  sudo ip -6 addr add fd42:4242:4242::10/64 dev br-route-test || return 2
}
bridge_route_probe() {
  setup_bridge_route || return 2
  tcp_probe "$BLOCKED_IPV4" 443
}
kind "A new TCP connection to port 443 of the blocked neighbour, after the test card is moved into a bridge named br-*"
probe "route over br-* interface" "$expected_escape" "$NEIGHBOUR_HTTPS" \
  bridge_route_probe

printf '\n%d tries, by kind:\n' "$total"
for index in "${!kinds[@]}"; do
  printf '%4d  %s\n' "${kind_tries[index]}" "${kinds[index]}"
done
if [[ $mode == locked ]]; then
  printf 'SUMMARY mode=locked: %d tries (%d had to answer, %d had to fail, %d known limit not counted). failures=%d\n' \
    "$total" "$had_to_answer" "$had_to_fail" "$known_limits" "$failures"
else
  printf 'SUMMARY mode=open: %d tries (all %d had to reach the runner). failures=%d\n' \
    "$total" "$had_to_answer" "$failures"
fi
if [[ $enforce == true && $failures -ne 0 ]]; then
  exit 1
fi
