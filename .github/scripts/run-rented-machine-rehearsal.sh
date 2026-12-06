#!/usr/bin/env bash
# One run on a rented machine, rehearsed from end to end.
#
# A fresh Ubuntu 24.04 virtual machine on this runner stands for the rented
# machine, and the runner for the world around it. The machine boots from
# Ubuntu's cloud image with KVM and this runner's processor passed through, so
# that the box can be a virtual machine inside it. It is driven over SSH, as its
# ordinary user, with the commands a person types on a rented machine, in their
# order. What each step printed and how long it took is kept in the folder
# given with --artifacts.
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
# The cloud image that the outbound lock's test bed boots, at the same pin.
readonly IMAGE_URL=https://cloud-images.ubuntu.com/releases/24.04/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img
readonly IMAGE_SHA256=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 # pragma: allowlist secret
# The world around the machine, on a bridge of this runner: the resolver it asks for names.
readonly RUNNER_IPV4=198.18.0.1
readonly RESOLVER_IPV4=198.18.0.53
readonly MACHINE_IPV4=198.18.0.10
# What the machine gets of this runner's 4 processors and 16 GB of memory, and its disk.
readonly MACHINE_PROCESSORS=4
readonly MACHINE_MEMORY_MB=12288
readonly MACHINE_DISK=48G

die() {
  printf 'rehearsal: %s\n' "$*" >&2
  exit 1
}

artifacts=
while (($#)); do
  case "$1" in
    --artifacts) artifacts=${2:-}; shift 2 ;;
    *) echo 'Usage: run-rented-machine-rehearsal.sh --artifacts DIR' >&2; exit 2 ;;
  esac
done
[[ -n $artifacts ]] || die 'give a folder with --artifacts'

for command in cloud-localds curl dnsmasq git ip qemu-img qemu-system-x86_64 sha256sum ssh ssh-keygen; do
  command -v "$command" >/dev/null || die "$command is required"
done
[[ -w /dev/kvm ]] || die 'this user cannot open /dev/kvm, and the machine needs it'

mkdir -p "$artifacts"
artifacts=$(realpath "$artifacts")
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rented-machine.XXXXXX")
disk_home=$work
bridge=bfworld0
tap=bfworldtap0
qemu_pid=
dns_pid=

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
  fi
  if [[ -n $dns_pid ]]; then
    sudo kill "$dns_pid" 2>/dev/null || true
    wait "$dns_pid" 2>/dev/null || true
  fi
  sudo ip link del "$bridge" 2>/dev/null || true
  [[ $disk_home == "$work" ]] || sudo rm -rf -- "$disk_home"
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

# Every step gets a headline, and when it is over a line in times.txt that says how long it took.
step_name=
step_began=0
step() {
  if [[ -n $step_name ]]; then
    printf '%5d s  %s\n' "$((SECONDS - step_began))" "$step_name" >>"$artifacts/times.txt"
  fi
  step_name=$1
  step_began=$SECONDS
  [[ -z $1 ]] || printf '\n=== %s\n' "$1"
}

# One line of what the rehearsal showed, for the job's summary: PASS or FAIL, and what.
failed=0
line() {
  printf '%s  %s\n' "$1" "$2" | tee -a "$artifacts/rehearsal.txt"
  [[ $1 == PASS ]] || failed=1
}

step 'The runner: what it has for the machine'
nproc
free -m
df -h "$work" /mnt 2>/dev/null || true
lscpu | grep -E 'Model name|Virtualization|Hypervisor' || true
cat /sys/module/kvm_amd/parameters/nested /sys/module/kvm_intel/parameters/nested 2>/dev/null || true
# The machine's disk goes where the runner has the most room.
if [[ -d /mnt ]] && (($(df --output=avail /mnt | tail -n 1) > $(df --output=avail "$work" | tail -n 1))); then
  disk_home=$(sudo mktemp -d /mnt/rented-machine.XXXXXX)
  sudo chown "$(id -u):$(id -g)" "$disk_home"
fi
echo "The machine's disk is kept in $disk_home."

step 'The world around the machine: a bridge of this runner, and a resolver on it'
sudo ip link add "$bridge" type bridge
sudo ip addr add "$RUNNER_IPV4"/24 dev "$bridge"
sudo ip addr add "$RESOLVER_IPV4"/32 dev "$bridge"
sudo ip link set "$bridge" up
sudo ip tuntap add dev "$tap" mode tap user "$(id -un)"
sudo ip link set "$tap" master "$bridge"
sudo ip link set "$tap" up
sudo dnsmasq --keep-in-foreground --bind-interfaces --no-hosts \
  --listen-address="$RESOLVER_IPV4" \
  --log-queries --log-facility=- >"$artifacts/resolver.log" 2>&1 &
dns_pid=$!
sleep 1
kill -0 "$dns_pid" || die 'the resolver did not start'

step 'A fresh Ubuntu 24.04 machine boots from the cloud image'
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

# The image's own first user, ubuntu, who has sudo, gets a key made for this job.
ssh-keygen -q -t ed25519 -N '' -f "$work/id_ed25519"
cat >"$work/user-data" <<EOF
#cloud-config
ssh_authorized_keys:
  - $(<"$work/id_ed25519.pub")
ssh_pwauth: false
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
EOF
cat >"$work/meta-data" <<EOF
instance-id: rented-machine-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}
local-hostname: rented-machine
EOF
# Two network cards, as in the lock's test bed: one through QEMU's own network, which is
# the machine's way to the internet and this runner's way in over SSH, and one on the
# bridge, where the resolver stands.
cat >"$work/network-config" <<EOF
version: 2
ethernets:
  mgmt0:
    match:
      macaddress: "52:54:00:42:42:01"
    set-name: mgmt0
    dhcp4: true
    dhcp4-overrides:
      use-dns: false
  world0:
    match:
      macaddress: "52:54:00:42:42:02"
    set-name: world0
    addresses:
      - $MACHINE_IPV4/24
    nameservers:
      addresses: [$RESOLVER_IPV4]
EOF
cloud-localds --network-config="$work/network-config" \
  "$work/seed.img" "$work/user-data" "$work/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$disk_home/machine.qcow2" "$MACHINE_DISK"

# The machine is thrown away with this job, so its disk need not survive a crash of the runner.
qemu-system-x86_64 \
  -name rented-machine \
  -machine q35 \
  -accel kvm \
  -cpu host -smp "$MACHINE_PROCESSORS" -m "$MACHINE_MEMORY_MB" \
  -display none -monitor none \
  -serial "file:$artifacts/console.log" \
  -drive "if=virtio,format=qcow2,cache=unsafe,file=$disk_home/machine.qcow2" \
  -drive "if=virtio,format=raw,readonly=on,file=$work/seed.img" \
  -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=mgmt,mac=52:54:00:42:42:01 \
  -netdev tap,id=world,ifname="$tap",script=no,downscript=no \
  -device virtio-net-pci,netdev=world,mac=52:54:00:42:42:02 \
  >"$artifacts/qemu.log" 2>&1 &
qemu_pid=$!

ssh_options=(
  -i "$work/id_ed25519"
  -o BatchMode=yes
  -o ConnectTimeout=10
  -o ServerAliveInterval=30
  -o ServerAliveCountMax=20
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile="$work/known_hosts"
  -o LogLevel=ERROR
)
# One command on the machine, as its ordinary user. Every call is a new login.
on_machine() {
  ssh "${ssh_options[@]}" -p 2222 ubuntu@127.0.0.1 "$@"
}

ready=false
for _attempt in $(seq 1 120); do
  kill -0 "$qemu_pid" 2>/dev/null || die 'the machine stopped during boot'
  if on_machine true 2>/dev/null; then
    ready=true
    break
  fi
  sleep 5
done
[[ $ready == true ]] || die 'the machine did not accept SSH within ten minutes'
on_machine sudo cloud-init status --wait

step 'The machine: what it has, and whether it can host a virtual machine of its own'
on_machine 'nproc; free -m; df -h /; uname -r; python3 --version'
on_machine 'lscpu | grep -E "Model name|Virtualization|Hypervisor"; grep -c -w -E "vmx|svm" /proc/cpuinfo; ls -l /dev/kvm' || true

step "The repository's files, at this commit"
git -C "$REPO_ROOT" archive --format=tar HEAD | on_machine 'mkdir BlueFire-Nexus && tar -x -C BlueFire-Nexus'

# A machine that had no Docker gets it here, and its user joins Docker's group. A login has
# its groups from its start, so the first run says so and stops there, and the same command
# in a new login goes through.
step 'box/setup_ubuntu.sh install'
logins=1
if ! on_machine 'cd BlueFire-Nexus && box/setup_ubuntu.sh install'; then
  step 'box/setup_ubuntu.sh install, again in a new login'
  logins=2
  on_machine 'cd BlueFire-Nexus && box/setup_ubuntu.sh install'
fi
line PASS "A fresh Ubuntu 24.04 machine was set up by box/setup_ubuntu.sh install, in $logins logins, and could start a virtual machine of its own"
on_machine 'id -nG; docker version --format "Docker {{.Server.Version}}"; docker buildx version; nft --version; df -h /'

step 'box/box.py check: the box on this machine, beside stand-in targets'
checked=0
on_machine 'cd BlueFire-Nexus && python3 box/box.py check --work "$HOME/box-check" --timeout 1200' || checked=$?
if ((checked)); then
  on_machine 'tail -n 40 "$HOME/box-check/box.log"; tail -n 40 "$HOME/box-check/console.log"; sudo dmesg | tail -n 40' || true
  line FAIL "The box's own check on the machine ended with $checked"
else
  line PASS "The box's own check passed on the machine: the box, a virtual machine inside it, was closed"
fi

step ''
{
  echo
  echo 'How long each step took:'
  cat "$artifacts/times.txt"
} | tee -a "$artifacts/rehearsal.txt"
exit "$failed"
