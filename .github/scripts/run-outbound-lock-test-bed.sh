#!/usr/bin/env bash
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly IMAGE_URL=https://cloud-images.ubuntu.com/releases/24.04/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img
readonly IMAGE_SHA256=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
readonly ALLOWED_IPV4=198.18.0.2
readonly BLOCKED_IPV4=198.18.0.3
readonly RESOLVER_IPV4=198.18.0.53
readonly ALTERNATE_RESOLVER_IPV4=198.18.0.54
readonly ALLOWED_IPV6=fd42:4242:4242::2
readonly BLOCKED_IPV6=fd42:4242:4242::3
# The bridge that holds these addresses has a fixed hardware address, because
# outbound-lock-frame.py writes it into the frame it sends.
readonly RUNNER_MAC=02:00:00:00:bf:01
# The number of tries outbound-lock-probe.sh makes.
readonly TRIES=44

die() {
  printf 'test bed: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: run-outbound-lock-test-bed.sh --mode open|locked --artifacts DIR
       [--lock-script FILE] [--lock-argument WORD] [--enforce true|false]
EOF
}

mode=
artifacts=
lock_script=
lock_argument=
enforce=true
while (($#)); do
  case "$1" in
    --mode) mode=${2:-}; shift 2 ;;
    --artifacts) artifacts=${2:-}; shift 2 ;;
    --lock-script) lock_script=${2:-}; shift 2 ;;
    --lock-argument) lock_argument=${2:-}; shift 2 ;;
    --enforce) enforce=${2:-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ $mode == open || $mode == locked ]] || { usage >&2; exit 2; }
[[ -n $artifacts ]] || { usage >&2; exit 2; }
[[ $enforce == true || $enforce == false ]] || { usage >&2; exit 2; }
[[ $lock_argument =~ ^[A-Za-z0-9_-]*$ ]] || die "lock argument must be one plain word"
if [[ $mode == locked ]]; then
  [[ -f $lock_script ]] || die "locked mode needs a lock script"
else
  [[ -z $lock_script ]] || die "open mode does not take a lock script"
fi

for command in cloud-localds curl dnsmasq ip python3 qemu-img qemu-system-x86_64 scp sha256sum ssh ssh-keygen; do
  command -v "$command" >/dev/null || die "$command is required"
done

mkdir -p "$artifacts"
artifacts=$(realpath "$artifacts")
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/outbound-lock-test.XXXXXX")
bridge=bf-lock0
tap=bf-tap0
qemu_pid=
listener_pid=
dns_pid=
feed_pid=

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
  fi
  if [[ -n $feed_pid ]]; then
    kill "$feed_pid" 2>/dev/null || true
    wait "$feed_pid" 2>/dev/null || true
  fi
  if [[ -n $listener_pid ]]; then
    sudo kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true
  fi
  if [[ -n $dns_pid ]]; then
    sudo kill "$dns_pid" 2>/dev/null || true
    wait "$dns_pid" 2>/dev/null || true
  fi
  sudo ip link del "$bridge" 2>/dev/null || true
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

sudo ip link add "$bridge" address "$RUNNER_MAC" type bridge
sudo ip addr add 198.18.0.1/24 dev "$bridge"
sudo ip addr add "$ALLOWED_IPV4"/32 dev "$bridge"
sudo ip addr add "$BLOCKED_IPV4"/32 dev "$bridge"
sudo ip addr add "$RESOLVER_IPV4"/32 dev "$bridge"
sudo ip addr add "$ALTERNATE_RESOLVER_IPV4"/32 dev "$bridge"
sudo ip -6 addr add fd42:4242:4242::1/64 dev "$bridge" nodad
sudo ip -6 addr add "$ALLOWED_IPV6"/128 dev "$bridge" nodad
sudo ip -6 addr add "$BLOCKED_IPV6"/128 dev "$bridge" nodad
sudo ip link set "$bridge" up
sudo ip tuntap add dev "$tap" mode tap user "$(id -un)"
sudo ip link set "$tap" master "$bridge"
sudo ip link set "$tap" up
# Some tries send a packet with an IPv4 loose source route: addressed to an
# allowed address, and naming another address for that place to pass it on
# to. Linux drops such a packet when it arrives, by default. Here the runner
# honours the route on the bridge that holds its addresses, as an outside
# that passes such packets on would.
sudo sysctl -q -w net.ipv4.conf.all.accept_source_route=1 \
  "net.ipv4.conf.$bridge.accept_source_route=1"

# What a try can land on. The allowed host answers on port 443, over IPv4 and
# IPv6, and a lock lets the machine reach it over IPv4 alone. Every other
# listener is a place that a lock has to keep the machine from: the allowed
# host's IPv6 address, its two addresses on port 80, UDP to its IPv4 address on
# port 443, the resolver's address on port 443, a neighbour that is not allowed
# (TCP and ping over IPv4 and IPv6, three UDP ports, and the DHCPv6 server
# port), the DHCP server port at the other resolver's address, and the runner's
# own loopback addresses, which QEMU's user network hands the machine as
# 10.0.2.2 and fec0::2.
sudo python3 "$SCRIPT_DIR/outbound-lock-listener.py" \
  --tcp "$ALLOWED_IPV4" 443 --tcp "$ALLOWED_IPV6" 443 \
  --tcp "$ALLOWED_IPV4" 80 --tcp "$ALLOWED_IPV6" 80 --tcp "$RESOLVER_IPV4" 443 \
  --tcp "$BLOCKED_IPV4" 443 --tcp "$BLOCKED_IPV6" 443 --tcp 127.0.0.1 443 --tcp ::1 443 \
  --udp "$ALLOWED_IPV4" 443 \
  --udp "$BLOCKED_IPV4" 67 --udp "$BLOCKED_IPV4" 123 --udp "$BLOCKED_IPV4" 4242 \
  --udp "$BLOCKED_IPV6" 547 --udp "$ALTERNATE_RESOLVER_IPV4" 67 \
  --ping "$BLOCKED_IPV4" --ping "$BLOCKED_IPV6" \
  >"$artifacts/listener.log" 2>&1 &
listener_pid=$!

# Both addresses answer DNS, and both know the allowed host's two addresses.
# Only the first is named as the allowed resolver when a lock script is
# applied.
start_resolver() {
  sudo dnsmasq --keep-in-foreground --bind-interfaces --no-hosts \
    --listen-address="$RESOLVER_IPV4" \
    --listen-address="$ALTERNATE_RESOLVER_IPV4" \
    --address="/allowed.example/$ALLOWED_IPV4" \
    --address="/allowed.example/$ALLOWED_IPV6" \
    --log-queries --log-facility=- "$@" >>"$artifacts/dns-listener.log" 2>&1 &
  dns_pid=$!
}
listeners_alive() {
  kill -0 "$listener_pid" || die "the runner's listeners stopped $1"
  kill -0 "$dns_pid" || die "the runner's resolver stopped $1"
}

# While the guest installs its packages, the resolver passes other names on.
: >"$artifacts/dns-listener.log"
start_resolver
sleep 1
listeners_alive "before the guest started"

image_cache="$HOME/.cache/bluefire/cloud-images"
image="$image_cache/ubuntu-24.04-20261017-amd64.img"
mkdir -p "$image_cache"
if [[ -f $image ]] && ! printf '%s  %s\n' "$IMAGE_SHA256" "$image" | sha256sum --check --status; then
  rm -f -- "$image"
fi
if [[ ! -f $image ]]; then
  curl --fail --location --retry 5 --retry-all-errors \
    --output "$image.part" "$IMAGE_URL"
  printf '%s  %s\n' "$IMAGE_SHA256" "$image.part" | sha256sum --check
  mv "$image.part" "$image"
fi
printf '%s  %s\n' "$IMAGE_SHA256" "$image" | sha256sum --check

ssh-keygen -q -t ed25519 -N '' -f "$work/id_ed25519"
public_key=$(<"$work/id_ed25519.pub")
cat >"$work/user-data" <<EOF
#cloud-config
users:
  - name: bluefire
    groups: [adm, sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
disable_root: true
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
EOF
cat >"$work/meta-data" <<EOF
instance-id: outbound-lock-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$mode
local-hostname: outbound-lock-test
EOF
cat >"$work/network-config" <<'EOF'
version: 2
ethernets:
  mgmt0:
    match:
      macaddress: "52:54:00:42:42:01"
    set-name: mgmt0
    dhcp4: true
    dhcp4-overrides:
      use-dns: false
  test0:
    match:
      macaddress: "52:54:00:42:42:02"
    set-name: test0
    addresses:
      - 198.18.0.10/24
      - fd42:4242:4242::10/64
    nameservers:
      addresses: [198.18.0.53]
EOF
cloud-localds --network-config="$work/network-config" \
  "$work/seed.img" "$work/user-data" "$work/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/guest.qcow2" 16G

qemu-system-x86_64 \
  -name outbound-lock-test \
  -machine q35 \
  -accel tcg,thread=multi \
  -cpu max -smp 2 -m 4096 \
  -display none -monitor none \
  -serial "file:$artifacts/console.log" \
  -drive "if=virtio,format=qcow2,file=$work/guest.qcow2" \
  -drive "if=virtio,format=raw,readonly=on,file=$work/seed.img" \
  -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=mgmt,mac=52:54:00:42:42:01 \
  -netdev tap,id=test,ifname="$tap",script=no,downscript=no \
  -device virtio-net-pci,netdev=test,mac=52:54:00:42:42:02 \
  >"$artifacts/qemu.log" 2>&1 &
qemu_pid=$!

# A lock that cuts off the session that set it ends that session within two
# minutes, so the job fails there and does not wait for its time limit.
common_ssh_options=(
  -i "$work/id_ed25519"
  -o BatchMode=yes
  -o ConnectTimeout=5
  -o ServerAliveInterval=15
  -o ServerAliveCountMax=8
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile="$work/known_hosts"
  -o LogLevel=ERROR
)
ssh_guest() {
  ssh "${common_ssh_options[@]}" -p 2222 bluefire@127.0.0.1 "$@"
}

ready=false
for _attempt in $(seq 1 120); do
  kill -0 "$qemu_pid" 2>/dev/null || die "the Ubuntu VM stopped during boot"
  if ssh_guest true 2>/dev/null; then
    ready=true
    break
  fi
  sleep 5
done
[[ $ready == true ]] || die "the Ubuntu VM did not accept SSH within ten minutes"
ssh_guest sudo cloud-init status --wait

# Docker and nftables are installed directly in the fresh guest, not by the
# install step of the repository's setup script.
ssh_guest sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq
ssh_guest sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y \
  --no-install-recommends busybox-static dnsutils docker.io iputils-ping \
  netcat-openbsd nftables
ssh_guest sudo systemctl enable --now docker
ssh_guest sudo usermod --append --groups docker bluefire
ssh_guest sudo nft --version

# A new SSH login observes the Docker group added above.
ssh_guest docker version

# The guest has its packages. From here on the resolver answers the test
# bed's own name only, and passes nothing on.
sudo kill "$dns_pid"
wait "$dns_pid" 2>/dev/null || true
printf '%s\n' '--- restarted without an upstream: only allowed.example is answered ---' \
  >>"$artifacts/dns-listener.log"
start_resolver --no-resolv
sleep 1
listeners_alive "before the tries"

scp "${common_ssh_options[@]}" -P 2222 "$SCRIPT_DIR/outbound-lock-probe.sh" \
  "$SCRIPT_DIR/outbound-lock-frame.py" bluefire@127.0.0.1:/tmp/
remote_lock=
if [[ $mode == locked ]]; then
  scp "${common_ssh_options[@]}" -P 2222 "$lock_script" \
    bluefire@127.0.0.1:/tmp/lock-under-test.sh
  remote_lock=/tmp/lock-under-test.sh
fi

# A try is judged by what the runner's listeners recorded, so their record
# goes to the probe line by line, on its standard input.
recorded_before=$(wc -l <"$artifacts/listener.log")
mkfifo "$work/arrivals"
tail -n 0 -f "$artifacts/listener.log" >"$work/arrivals" 2>/dev/null &
feed_pid=$!

printf -v remote_command '%q ' bash /tmp/outbound-lock-probe.sh \
  "$mode" "$remote_lock" "$lock_argument" "$enforce"
set +e
ssh_guest "$remote_command" <"$work/arrivals" | tee "$artifacts/results.txt"
probe_status=${PIPESTATUS[0]}
set -e
listeners_alive "during the tries"

grep -Eq "^SUMMARY mode=$mode: $TRIES tries.* failures=[0-9]+$" \
  "$artifacts/results.txt" || die "the guest did not report all $TRIES tries"
if grep -q '^ERROR ' "$artifacts/results.txt"; then
  die "one or more tries could not be made or judged"
fi
# An arrival at a place that is not allowed, from before the lock was set to the
# end of the tries, has to appear in the results: under a row, or under one of
# the probe's tries beside the table, which judges its own. One that the results
# do not show would be a way out that the tries missed.
while IFS= read -r arrival; do
  grep -Fq -- "${arrival#ARRIVED }" "$artifacts/results.txt" ||
    die "the runner recorded an arrival that no row shows: $arrival"
done < <(tail -n "+$((recorded_before + 1))" "$artifacts/listener.log" |
  grep '^ARRIVED ' |
  grep -Fv "ARRIVED tcp $ALLOWED_IPV4 port 443 from ")
if [[ $mode == open ]]; then
  grep -Eq '^SUMMARY mode=open: .* failures=0$' "$artifacts/results.txt" ||
    die "in the open control a try did not reach the runner"
fi

# A lock is set from the SSH session that made the tries. After a dropped
# session the machine's operator logs in again from the same address and from
# another port, so a new session has to open under the lock too.
if ssh_guest true; then
  session=opened
else
  session="did not open"
fi
printf '\nAfter the tries, a new SSH session from the same address and another port: it %s.\n' \
  "$session" | tee -a "$artifacts/results.txt"
[[ $session == opened ]] || die "a new SSH session did not open after the tries"
((probe_status == 0)) || exit "$probe_status"
