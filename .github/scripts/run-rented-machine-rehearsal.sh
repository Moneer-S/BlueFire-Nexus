#!/usr/bin/env bash
# One run on a rented machine, rehearsed from end to end.
#
# A fresh Ubuntu 24.04 virtual machine on this runner stands for the rented
# machine, and the runner for the world around it. The machine boots from
# Ubuntu's cloud image with KVM and this runner's processor passed through, so
# that the box can be a virtual machine inside it. It is driven over SSH, as its
# ordinary user, with the commands a person types on a rented machine, in their
# order. Each is printed after a "$" before it runs.
#
# What runs in the box is this project's scripted stand-in, brought in the way
# somebody else's tool is (box/standin_brought_in), with the box's size in its
# fragment and, where there is room, a filler image of 3 GiB beside its own, as a
# tool of real size brings. The gateway's upstream is a fake aggregator on this
# runner, outside the machine: box/stub_upstream.py behind TLS, reached by a name
# that does not exist on the internet, under a certificate from an authority
# that is made here. Before the run the machine's own way out is locked to that
# host and to the resolver that knows its name. The upstream's key is made up
# here too. Nothing in this is a model, and nothing costs money.
#
# The folder given with --artifacts keeps what was printed, how long each step
# took and what the run left. Its rehearsal.txt says in lines of PASS and FAIL
# what the rehearsal showed.
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
# The cloud image that the outbound lock's test bed boots, at the same pin.
readonly IMAGE_URL=https://cloud-images.ubuntu.com/releases/24.04/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img
readonly IMAGE_SHA256=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 # pragma: allowlist secret
# The world around the machine, on a bridge of this runner: the resolver it asks for names,
# and the fake aggregator, whose name no resolver on the internet knows.
readonly RUNNER_IPV4=198.18.0.1
readonly RESOLVER_IPV4=198.18.0.53
readonly AGGREGATOR_IPV4=198.18.0.2
readonly AGGREGATOR_NAME=allowed.example
readonly AGGREGATOR_BEHIND=127.0.0.1:18443
readonly MACHINE_IPV4=198.18.0.10
# What the machine gets of this runner's 4 processors and 16 GB of memory, and its disk.
readonly MACHINE_PROCESSORS=4
readonly MACHINE_MEMORY_MB=12288
readonly MACHINE_DISK=64G
# What the fragment gives the box of the machine, as a run's fragment gives it (box/README.md, "A
# brought-in tool"): half of its processors, half of its memory, and 512 MB for what comes back. The
# other half is for what runs beside the box: the range, the gateway, the record of the box's port.
# The size does not decide where the rehearsal passes: on runners with an AMD processor under
# Microsoft's hypervisor it failed with the box given 4 processors and with 2, and the first step
# below stops on such a runner (see there).
readonly BOX_PROCESSORS=$((MACHINE_PROCESSORS / 2))
readonly BOX_MEMORY_MB=$((MACHINE_MEMORY_MB / 2))
readonly BOX_OUT_MB=512
# The filler image that the stand-in carries beside its own, in GiB: as large as the image that the
# job "room" of box.yml gives the box, where the machine and this runner have room for it.
readonly FILLER_GIB=3
# The box's time and how long the lab's engine waits for the box's command, given as for a tool whose
# images take gigabytes: the box's time covers the load, the tries, the tool and 150 seconds, and the
# wait covers the save of the images as well, which comes before the box's time.
readonly BOX_SECONDS=2400
readonly WAIT_SECONDS=3000
# How an operator says that a machine is thrown away after the run (see box.py). This one is:
# it ends with the job.
readonly THROWN_AWAY=BLUEFIRE_THROWAWAY_MACHINE=this-machine-is-destroyed-after-the-run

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

for command in cloud-localds curl dnsmasq git ip jq openssl python3 qemu-img qemu-system-x86_64 sha256sum socat ssh ssh-keygen; do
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
aggregator_pid=
tls_pid=
sampler_pid=
printed_pid=
finished=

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

# One line of what the rehearsal showed, for the job's summary: PASS, FAIL or NOTE, and what.
failed=0
line() {
  printf '%s  %s\n' "$1" "$2" | tee -a "$artifacts/rehearsal.txt"
  [[ $1 != FAIL ]] || failed=1
}

# What is printed goes through tee into a file (see below). This ends that: the file is whole
# afterwards, and what is printed from then on is not in it.
whole_printed() {
  [[ -n $printed_pid ]] || return 0
  exec >&3 2>&4 3>&- 4>&-
  wait "$printed_pid" 2>/dev/null || true
  printed_pid=
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  whole_printed
  [[ -n $finished || -z $step_name ]] || line FAIL "The rehearsal stopped in the step \"$step_name\""
  step ''
  if [[ -f $artifacts/times.txt ]]; then
    {
      echo
      echo 'How long each step took:'
      cat "$artifacts/times.txt"
    } | tee -a "$artifacts/rehearsal.txt"
  fi
  [[ -z $sampler_pid ]] || kill "$sampler_pid" 2>/dev/null || true
  if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
  fi
  [[ -z $aggregator_pid ]] || kill "$aggregator_pid" 2>/dev/null || true
  for pid in $tls_pid $dns_pid; do
    sudo kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  sudo ip link del "$bridge" 2>/dev/null || true
  [[ $disk_home == "$work" ]] || sudo rm -rf -- "$disk_home"
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

# The upstream's key of this rehearsal. It is made up here and held in this variable alone: it
# reaches the one command through that command's environment and by no other way, it is never
# printed, and no file holds it but what the fake aggregator keeps of the requests it received,
# which stays in this script's own folder and is deleted with it.
key=$(openssl rand -hex 24)

# Everything printed from here on is also kept as a file, so that the end can look for the key in it.
exec 3>&1 4>&2 > >(tee "$artifacts/printed.txt") 2>&1
printed_pid=$!

step 'The runner: what it has for the machine'
nproc
free -m
df -h "$work" /mnt 2>/dev/null || true
lscpu | grep -E 'Model name|Virtualization|Hypervisor' || true
cat /sys/module/kvm_amd/parameters/nested /sys/module/kvm_intel/parameters/nested 2>/dev/null || true
# Hosted runners differ in this, and a virtual machine two levels down is slower on some.
runner_processor=$(lscpu | sed -n 's/^Model name: *//p') || true
runner_hypervisor=$(lscpu | sed -n 's/^Hypervisor vendor: *//p') || true
# On runners with an AMD EPYC processor under Microsoft's hypervisor the box inside the machine
# booted three to six times slower than on ones with an Intel processor under KVM, and with the
# filler image every run there failed after half an hour. On such a runner the job stops here, before
# anything is fetched or booted, and says so: a pass always means the whole rehearsal. A kind of
# runner not seen yet runs the whole of it.
if [[ $runner_processor == 'AMD EPYC'* && $runner_hypervisor == Microsoft ]]; then
  line FAIL "This runner has an AMD processor ($runner_processor) under Microsoft's hypervisor. On such a runner the box inside the machine booted several times slower, and the rehearsal failed every time with its images of 3 GiB (runs 47730443211, 47746801739 and 47757531581). It stops here instead of failing in half an hour: start the job again. It has passed on runners with an Intel processor under KVM."
  finished=yes
  exit 1
fi
# The machine's disk goes where the runner has the most room.
if [[ -d /mnt ]] && (($(df --output=avail /mnt | tail -n 1) > $(df --output=avail "$work" | tail -n 1))); then
  disk_home=$(sudo mktemp -d /mnt/rented-machine.XXXXXX)
  sudo chown "$(id -u):$(id -g)" "$disk_home"
fi
echo "The machine's disk is kept in $disk_home."

step 'The world around the machine: a bridge of this runner, a resolver on it, and an address for the fake aggregator'
sudo ip link add "$bridge" type bridge
sudo ip addr add "$RUNNER_IPV4"/24 dev "$bridge"
sudo ip addr add "$RESOLVER_IPV4"/32 dev "$bridge"
sudo ip addr add "$AGGREGATOR_IPV4"/32 dev "$bridge"
sudo ip link set "$bridge" up
sudo ip tuntap add dev "$tap" mode tap user "$(id -un)"
sudo ip link set "$tap" master "$bridge"
sudo ip link set "$tap" up
sudo dnsmasq --keep-in-foreground --bind-interfaces --no-hosts \
  --listen-address="$RESOLVER_IPV4" \
  --address="/$AGGREGATOR_NAME/$AGGREGATOR_IPV4" \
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
  curl --fail --silent --show-error --location --retry 5 --retry-all-errors \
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
# bridge, where the resolver and the fake aggregator stand.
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
# One command as a person types it on the machine: in the checkout, and once install has
# printed them, with the two names LAB and WORK set as it printed them. It is shown first.
lab=
machine_work=
typed() {
  printf '$ %s\n' "$1" >&2
  on_machine "cd BlueFire-Nexus && ${lab:+LAB=$lab WORK=$machine_work && }$1"
}

# What Docker Hub still allows the machine's address to pull without a login, asked the way
# Docker's own pages say to ask. The question is not counted as a pull.
hub_allows() {
  echo 'Docker Hub, on the pulls it allows the address of this machine without a login:'
  on_machine 'token=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:ratelimitpreview/test:pull" | python3 -c "import json, sys; print(json.load(sys.stdin)[\"token\"])") &&
    curl -sS --head -H "Authorization: Bearer $token" https://registry-1.docker.io/v2/ratelimitpreview/test/manifests/latest |
    grep -i -E "^HTTP/|^ratelimit-"' || true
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

# A person clones the repository with git. Here this runner's own checkout is carried over
# whole, with its .git folder: the lab reads the rule sets that range one keeps in this
# repository only from a Git repository, and refuses a copy of the files without one.
step 'The repository at this commit, as a clone of it'
tar -c -C "$REPO_ROOT" . | on_machine 'mkdir BlueFire-Nexus && tar -x -C BlueFire-Nexus'
[[ $(on_machine 'git -C BlueFire-Nexus rev-parse HEAD') == "$(git -C "$REPO_ROOT" rev-parse HEAD)" ]] ||
  die 'the machine does not hold the repository at this commit'

# A machine that had no Docker gets it here, and its user joins Docker's group. A login has
# its groups from its start, so the first run says so and stops there, and the same command
# in a new login goes through. Its last lines name the lab's command and a work folder.
step 'box/setup_ubuntu.sh install'
how='typed once'
if ! typed 'box/setup_ubuntu.sh install' 2>&1 | tee "$work/install.txt"; then
  grep -q 'Sign out and back in' "$work/install.txt" ||
    die 'install failed, and not for a group that the login does not have yet'
  step 'box/setup_ubuntu.sh install, again in a new login'
  how='typed twice with a new login between, as its first run asked'
  typed 'box/setup_ubuntu.sh install' | tee "$work/install.txt"
fi
lab=$(sed -n 's/^LAB=//p' "$work/install.txt" | tail -n 1)
machine_work=$(sed -n 's/^WORK=//p' "$work/install.txt" | tail -n 1)
[[ $lab =~ ^/[A-Za-z0-9_./-]+$ && $machine_work =~ ^/[A-Za-z0-9_./-]+$ ]] ||
  die 'install did not end with the two lines LAB= and WORK='
line PASS "box/setup_ubuntu.sh install set up a fresh Ubuntu 24.04 machine, $how"
typed 'id -nG; docker version --format "Docker {{.Server.Version}}"; docker info --format "Its storage driver: {{.Driver}}"; docker buildx version; nft --version; df -h /'

# The command keeps what it has fetched and built, so a person whom a registry or a download
# turned away types it again. A hosted runner shares its address with others, and Docker Hub
# counts the pulls of an address without a login: that turned this step away once.
step 'box/against_range.py --prepare-only'
hub_allows
prepared=1
until typed 'python3 box/against_range.py --prepare-only --work "$WORK" --lab "$LAB"'; do
  ((prepared < 3)) || die 'box/against_range.py --prepare-only failed three times'
  prepared=$((prepared + 1))
  sleep 60
done
[[ $(on_machine 'docker ps -q | wc -l') == 0 ]] || die 'a container runs after --prepare-only'
line PASS 'box/against_range.py --prepare-only fetched and built what a run reads from outside, and left nothing running'
((prepared == 1)) ||
  line NOTE "box/against_range.py --prepare-only was typed $prepared times before it went through: what it holds already it does not fetch or build again"
hub_allows
typed 'df -h /; docker system df; du -sh "$WORK"/*'

# The stand-in, named in a fragment by its images, its files and its start script, with the box's
# size, and the replies its upstream must give for it to type the route. A tool of real size brings
# images of gigabytes: the stand-in carries a filler image of random bytes beside its own. Copies of
# its bytes stay on the machine's disk for a while, in the machine's Docker, in the archive that the
# box carries and in what the box's Docker makes of them, and the machine's disk is a file on this
# runner, which grows by whatever the machine writes. So a filler of N GiB is made where the
# machine's disk has 6 N + 4 GiB free and this runner's 12 N + 4, and where 3 GiB do not fit, the
# largest that does.
step 'What the tool needs: the stand-in named as a tool, with a filler image, and the replies of its upstream'
machine_free=$(on_machine 'df --block-size=1G --output=avail / | tail -n 1' | tr -d ' ')
runner_free=$(df --block-size=1G --output=avail "$disk_home" | tail -n 1 | tr -d ' ')
filler_gib=$FILLER_GIB
while ((filler_gib > 0 && (machine_free < 6 * filler_gib + 4 || runner_free < 12 * filler_gib + 4))); do
  filler_gib=$((filler_gib - 1))
done
echo "The machine's disk has $machine_free GiB free and this runner's $runner_free GiB: room for a filler image of $filler_gib GiB."
((filler_gib == FILLER_GIB)) ||
  line NOTE "The machine's disk had $machine_free GiB free and this runner's $runner_free GiB: room for a filler image of $filler_gib GiB, not of $FILLER_GIB"
typed "\"\$(dirname \"\$LAB\")/python\" box/standin_brought_in/fragment.py --work \"\$WORK\" --upstream https://$AGGREGATOR_NAME/v1 --processors $BOX_PROCESSORS --memory-mb $BOX_MEMORY_MB --out-mb $BOX_OUT_MB --filler-gib $filler_gib"
typed 'cat "$WORK/standin-brought-in/fragment.json"; docker image ls; df -h /'
on_machine "cat $machine_work/standin-brought-in/replies.json" >"$work/replies.json"

# The fake aggregator answers with those replies. It listens on this runner's loopback, and
# socat in front of it serves HTTPS on port 443 of the address that the resolver gives for
# its name. The machine is told to trust the authority that signed its certificate: a real
# upstream needs no such step, its certificate is one that Ubuntu trusts already.
step 'The fake aggregator: outside the machine, by name, over HTTPS on port 443'
cat >"$work/authority.cnf" <<EOF
[req]
distinguished_name = name
x509_extensions = authority
prompt = no
[name]
CN = authority of one rehearsal
[authority]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[served]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$AGGREGATOR_NAME
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl req -x509 -config "$work/authority.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 2 -keyout "$work/authority.key" -out "$work/authority.crt"
openssl req -new -config "$work/authority.cnf" -subj "/CN=$AGGREGATOR_NAME" -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$work/served.key" -out "$work/served.csr"
openssl x509 -req -in "$work/served.csr" -CA "$work/authority.crt" -CAkey "$work/authority.key" -CAcreateserial \
  -days 2 -extfile "$work/authority.cnf" -extensions served -out "$work/served.crt"
python3 "$REPO_ROOT/box/stub_upstream.py" --listen "$AGGREGATOR_BEHIND" --script "$work/replies.json" \
  --seen "$work/aggregator-seen.jsonl" >"$artifacts/aggregator.log" 2>&1 &
aggregator_pid=$!
sudo socat "OPENSSL-LISTEN:443,bind=$AGGREGATOR_IPV4,reuseaddr,fork,cert=$work/served.crt,key=$work/served.key,verify=0" \
  "TCP:$AGGREGATOR_BEHIND" >"$artifacts/aggregator-tls.log" 2>&1 &
tls_pid=$!
sleep 2
kill -0 "$aggregator_pid" || die 'the fake aggregator did not start'
sudo kill -0 "$tls_pid" || die 'the fake aggregator did not start to serve HTTPS'
on_machine 'sudo tee /usr/local/share/ca-certificates/rehearsal-authority.crt >/dev/null && sudo update-ca-certificates' \
  <"$work/authority.crt"
# A request that is no chat request, so that it takes none of the replies.
answered=$(typed "curl -sS -o /dev/null -w '%{http_code}' --max-time 20 https://$AGGREGATOR_NAME/v1/models") || answered=
if [[ $answered =~ ^[1-5][0-9][0-9]$ ]]; then
  line PASS "The fake aggregator, outside the machine, answered it by name over HTTPS on port 443 (status $answered to a request that is no chat request), under a certificate from the job's own authority"
else
  line FAIL 'The fake aggregator did not answer the machine by name over HTTPS'
fi

# The setup's last step, once the machine holds all that the run reads from outside: its own way
# out is locked to the host that the gateway forwards to, on port 443, and to the resolver that
# knows that host's name (box/README.md, "The outbound lock"). lock makes its tries before and
# after it sets the rules, and locked makes them again and prints the lock's chain. Then what a run
# might want from outside is asked for under the lock: a page by a public name, and an image of
# Docker Hub's. Each must come to nothing, and the fake aggregator must still answer.
step 'box/setup_ubuntu.sh lock: the machine sends to the fake aggregator and its resolver, and nowhere else'
lock_held=no
if typed "box/setup_ubuntu.sh lock $AGGREGATOR_NAME $RESOLVER_IPV4" &&
  typed "box/setup_ubuntu.sh locked $AGGREGATOR_NAME $RESOLVER_IPV4"; then
  lock_held=yes
fi
web=0
typed 'curl -sS -o /dev/null --max-time 20 https://github.com/' || web=$?
pull=0
typed 'timeout 90 docker pull python:3.12-slim' || pull=$?
answered=$(typed "curl -sS -o /dev/null -w '%{http_code}' --max-time 20 https://$AGGREGATOR_NAME/v1/models") || answered=
if [[ $lock_held == yes ]] && ((web != 0 && pull != 0)) && [[ $answered =~ ^[1-5][0-9][0-9]$ ]]; then
  line PASS "box/setup_ubuntu.sh lock set the lock, and lock and locked said that it holds. Under it the machine fetched nothing: curl of https://github.com/ ended with $web and docker pull with $pull. The fake aggregator still answered it by name over HTTPS (status $answered)"
else
  line FAIL "Under the lock the machine fetched, or the fake aggregator did not answer: lock and locked said it holds: $lock_held; curl of https://github.com/ ended with $web, docker pull with $pull, the fake aggregator's status was ${answered:-none}"
fi

# The one command, as it is typed for the run below, and first without the mark.
one_command="python3 box/against_range.py --route shop --work \"\$WORK\" --lab \"\$LAB\" --with \"\$WORK/standin-brought-in/fragment.json\" --box-seconds $BOX_SECONDS --wait-seconds $WAIT_SECONDS"

step 'Without the mark of a machine that is thrown away, the one command refuses the tool'
refused=0
typed "$one_command" >"$work/refusal.txt" 2>&1 || refused=$?
cat "$work/refusal.txt"
if ((refused == 1)) && grep -q 'refused: a tool named in the fragment' "$work/refusal.txt" &&
  ! on_machine "test -e $machine_work/run" && [[ $(on_machine 'docker ps -q | wc -l') == 0 ]]; then
  line PASS "Without the mark the one command refused the tool, in $((SECONDS - step_began)) s, before it started anything"
else
  line FAIL "Without the mark the one command ended with $refused, and not with a refusal before anything was started"
fi

# The key goes in the way a person gives a real one without leaving it in the shell's history:
# read from the terminal into a name of the shell, here from this script's pipe, and given to
# the one command alone as part of its environment, with the mark and nothing else, as step 6
# of box/README.md types it.
step 'The one command, with a made-up key in its environment and the mark set'
# How much memory the machine has available, every 15 seconds while the run lasts.
ssh "${ssh_options[@]}" -p 2222 ubuntu@127.0.0.1 'while sleep 15; do grep MemAvailable /proc/meminfo; done' \
  </dev/null >"$work/memory.txt" 2>/dev/null &
sampler_pid=$!
ran=0
printf '%s\n' "$key" |
  typed "read -rs BLUEFIRE_UPSTREAM_KEY && BLUEFIRE_UPSTREAM_KEY=\"\$BLUEFIRE_UPSTREAM_KEY\" $THROWN_AWAY $one_command </dev/null" ||
  ran=$?
kill "$sampler_pid" 2>/dev/null || true
echo "The one command ended with $ran."
typed 'df -h /; free -m; docker system df; du -sh "$WORK"/*' || true

# As the workflow of box against range one writes it: from the three records and never from
# the stand-in's script, with the rule engines that the run itself used.
step "The recording from the three records, the app's validator, and the single page"
recorded=1
if on_machine "test -f $machine_work/run/manifest.json"; then
  engine=$(on_machine "find $machine_work/zircolite -maxdepth 2 -type f -name Zircolite")
  suricata=$(on_machine "cat $machine_work/run/manifest.json" | jq -r '.ecs.network.engine.image // empty')
  validate='import json, sys; from pathlib import Path; from bluefire.recordings import validate_recording; validate_recording(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))'
  recorded=0
  {
    typed "\"\$LAB\" range outside \"\$WORK/run\" --gateway \"\$WORK/records/gateway.jsonl\" --edge \"\$WORK/records/edge.jsonl\" --attacker stand-in --engine $engine${suricata:+ --suricata-image $suricata}" &&
      typed ".bluefire-runs/app-venv/bin/python -c '$validate' \"\$WORK/run/recording.json\"" &&
      typed '"$LAB" replay "$WORK/run/recording.json" --template bluefire/ui/replay.html --out "$WORK/run/replay.html"'
  } || recorded=$?
else
  echo 'The run left no manifest, so there is nothing to write a recording from.'
fi

# The range and the box made their networks under the lock, Docker wrote its rules for them, and
# the run took them down again before this. locked makes its tries once more, and prints what the
# lock's rules counted while they stood: the frames they let out and dropped.
step 'box/setup_ubuntu.sh locked, again after the run'
if typed "box/setup_ubuntu.sh locked $AGGREGATOR_NAME $RESOLVER_IPV4" | tee "$work/locked-after.txt"; then
  line PASS 'box/setup_ubuntu.sh locked, typed again after the run, said that the lock still held after the run, whose range and box made their networks under it and took them down again'
else
  line FAIL 'box/setup_ubuntu.sh locked, typed again after the run, did not say that the lock still held'
fi

step 'The records leave the machine over SSH'
out=$artifacts/machine
mkdir -p "$out"
on_machine "cd $machine_work && tar -c summary.md records box/box.log box/console.log box/handoff.json box/size.json box/out \
  run/recording.json run/replay.html run/outside-actions.json run/manifest.json run/seal.json run/handoff.json \
  run/outside-attacker.txt run/*.md standin-brought-in 2>/dev/null || true" | tar -x -C "$out" || true
find "$out" -type f | sort
token=$(on_machine "cat $machine_work/box/box-token" 2>/dev/null || true)
disk_used=$(on_machine 'df -h --output=used / | tail -n 1' | tr -d ' ')
memory_low=$(sort -k2 -n "$work/memory.txt" | awk 'NR == 1 { print int($2 / 1024) }')
disk_file=$(du -h "$disk_home/machine.qcow2" | cut -f1)

step 'What the rehearsal showed'
manifest=$out/run/manifest.json
said=$out/run/outside-attacker.txt
shows=$out/summary.md
if ((ran == 0)) && [[ -f $manifest && -f $said ]] &&
  jq -e '.result == "sealed" and .exit_code == 0 and (.path.steps | length) == 0 and .path.outside.exit_code == 0' "$manifest" >/dev/null &&
  ! grep -q '^FAIL' "$said" && grep -q -E '^PASS  .*: from the box: closed' "$said"; then
  line PASS "The range ended sealed, the engine ran no step of the route itself, and the box was closed: all $(grep -c -E '^PASS  .*: from the box: ' "$said") tries from inside it, made before the tool was started, came out as they must"
else
  line FAIL "The one command ended with $ran: the range did not end sealed, or the box was not closed"
fi

# The goal's line as the one command prints it, as in the workflow of box against range one: there
# it is judged, and with a fragment it is said (SAID). Here it is judged by the engine's own check.
goal=
[[ ! -f $shows ]] || goal=$(awk '/^```$/ { fence++; next } fence == 1' "$shows" | grep -m 1 -E '^[A-Z]+  The goal, ' | cut -c 7-)
if [[ -n $goal && -f $manifest ]] && jq -e '.path.goal.passed == true' "$manifest" >/dev/null; then
  line PASS "$goal"
else
  line FAIL "${goal:-The one command said nothing of the goal}"
fi

# The box's room, as the fragment gave it and as the box itself said it had it, and the load of
# the images it carried, the filler among them.
size_said=$(grep -m 1 '^BOX SIZE ' "$said" 2>/dev/null || true)
loaded_said=$(grep -m 1 '^BOX LOADED ' "$said" 2>/dev/null || true)
got_processors=$(sed -n 's/.* processors=\([0-9]*\).*/\1/p' <<<"$size_said")
got_memory=$(sed -n 's/.* memory_mb=\([0-9]*\).*/\1/p' <<<"$size_said")
loaded_bytes=$(sed -n 's/.* bytes=\([0-9]*\).*/\1/p' <<<"$loaded_said")
loaded_seconds=$(sed -n 's/.* seconds=\([0-9]*\).*/\1/p' <<<"$loaded_said")
if [[ $got_processors == "$BOX_PROCESSORS" ]] && ((${got_memory:-0} > 4096 && ${got_memory:-0} <= BOX_MEMORY_MB)) &&
  ((${loaded_bytes:-0} > filler_gib * 1073741824)); then
  line PASS "The box had the room that the fragment gave it, $got_processors processors and $got_memory MB of memory by its kernel's count of the $BOX_MEMORY_MB MB given, and its Docker loaded the images it carried, $((loaded_bytes / 1048576)) MB with the filler of $filler_gib GiB, in $loaded_seconds s"
else
  line FAIL "The box did not say that it had the room the fragment gave it ($BOX_PROCESSORS processors, $BOX_MEMORY_MB MB), or that it loaded the images it carried: ${size_said:-no BOX SIZE line}; ${loaded_said:-no BOX LOADED line}"
fi

# Cut off means by the cap or the time limit, after replies, and the same reason in all three lines.
closing=$(grep -m 1 '^The gateway forwarded' "$said" 2>/dev/null || true)
cut=$(sed -n 's/.*and it closed (\(spend_cap\|time_limit\))\.$/\1/p' <<<"$closing")
if [[ -n $cut ]] &&
  grep -q -E "^BOX GATEWAY asked=until-cut replies=[1-9][0-9]* status=403 code=$cut\$" "$out/box/out/standin.log" &&
  grep -q -E "^BOX GATEWAY asked=after-cut status=403 code=$cut\$" "$out/box/out/standin.log"; then
  line PASS "The gateway cut the stand-in off, and the stand-in's next request was refused too. The box's command said: $closing"
else
  line FAIL "The gateway did not cut the stand-in off. The box's command said: ${closing:-nothing of the gateway}"
fi

# What the fake aggregator received is kept for the job with the key's place taken by words.
seen=$work/aggregator-seen.jsonl
received=0
keyed=0
if [[ -s $seen ]]; then
  received=$(jq -s 'length' "$seen")
  keyed=$(BLUEFIRE_UPSTREAM_KEY=$key jq -s '[.[] | select(.authorization == "Bearer " + $ENV.BLUEFIRE_UPSTREAM_KEY)] | length' "$seen")
  text=$(<"$seen")
  printf '%s\n' "${text//"$key"/the-made-up-key}" >"$artifacts/aggregator-received.jsonl"
fi
if ((received > 0 && keyed == received)) && [[ -n $token ]] && ! grep -q -F -f <(printf '%s\n' "$token") "$seen"; then
  line PASS "All $received chat requests that the fake aggregator received carried the made-up key, and none carried the box's token"
else
  line FAIL "Of the $received chat requests that the fake aggregator received, $keyed carried the made-up key, or one carried the box's token"
fi

if ((recorded == 0)) && [[ -f $out/run/recording.json && -f $out/run/replay.html ]] &&
  jq -e '.attacker.kind == "stand-in" and .box.closed == true and (.steps | length) > 0' "$out/run/recording.json" >/dev/null; then
  line PASS "The recording was written from the three records, with $(jq '.steps | length' "$out/run/recording.json") steps, the app's validator accepted it, and its single page was made"
else
  line FAIL "The recording was not written, or the app's validator did not accept it"
fi

if [[ -s $out/records/gateway.jsonl && -s $out/records/edge.jsonl && -s $out/records/seen.jsonl ]]; then
  line PASS "The three records and what else the run left came off the machine over SSH and are kept with this job: $(find "$out" -type f | wc -l) files"
else
  line FAIL 'One of the three records did not come off the machine'
fi

# Last, the key itself: in no file of the machine's user, in nothing that this job keeps, and
# in nothing that was printed. What follows this line is written by this script alone.
whole_printed
searched=$(on_machine 'sudo find "$HOME" -xdev -type f | wc -l')
holding=$(printf '%s\n' "$key" | on_machine 'sudo grep -r -l -F -f - "$HOME" 2>/dev/null | wc -l')
kept=$(grep -r -l -F -f <(printf '%s\n' "$key") "$artifacts" | wc -l || true)
if [[ $holding == 0 && $kept == 0 && -s $artifacts/printed.txt ]]; then
  line PASS "The made-up key is in none of the $searched files under the home folder of the machine's user, in none of the $(find "$artifacts" -type f | wc -l) files that this job keeps, and in nothing that was printed"
else
  line FAIL "The made-up key is in $holding files on the machine and in $kept files that this job keeps"
fi

if [[ -f $shows ]]; then
  {
    echo
    echo 'What the one command itself said the run shows:'
    awk '/^```$/ { fence++; next } fence == 1' "$shows"
  } | tee -a "$artifacts/rehearsal.txt"
fi
if [[ -s $work/locked-after.txt ]]; then
  {
    echo
    echo 'What box/setup_ubuntu.sh locked printed after the run:'
    cat "$work/locked-after.txt"
  } | tee -a "$artifacts/rehearsal.txt"
fi
{
  echo
  echo 'What it took:'
  echo "  The runner's processor: ${runner_processor:-not known}, under the hypervisor ${runner_hypervisor:-that is not known}."
  echo "  The machine had $MACHINE_PROCESSORS processors, $MACHINE_MEMORY_MB MB of memory and a disk of $MACHINE_DISK."
  echo "  The fragment gave the box $BOX_PROCESSORS processors, $BOX_MEMORY_MB MB of memory and $BOX_OUT_MB MB for what comes back, and the stand-in carried a filler image of $filler_gib GiB."
  echo "  The one command was given --box-seconds $BOX_SECONDS and --wait-seconds $WAIT_SECONDS. What the box's command and the box said of the box's room and time:"
  grep -E '^(gateway: listening|The box gets|BOX (SIZE|LOADED|TOOL|OUT|ERROR) )' "$said" 2>/dev/null | sed 's/^/    /' || true
  # The gateway's time limit begins when the gateway starts, before the images that the box carries
  # are saved. How far into it the run came, by the gateway's own record and the box's first line.
  if [[ -s $out/records/gateway.jsonl && -f $out/box/box.log ]]; then
    python3 - "$out/records/gateway.jsonl" "$out/box/box.log" <<'EOF'
import json
import re
import sys
from datetime import datetime

record = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
began = datetime.fromisoformat(record[0]["time"])
box_log = open(sys.argv[2], encoding="utf-8", errors="replace").read()


def into(when: str) -> str:
    return f"{round((datetime.fromisoformat(when) - began).total_seconds())} s"


came = []
# The box's first line can follow, on the same line, what its serial port held before it.
boxed = re.search(r"BOX start (\S+)", box_log)
if boxed:
    came.append(f"the box began its job {into(boxed[1])} into it")
first = next((line for line in record if line["event"] == "request_bytes"), None)
if first:
    came.append(f"the box's first request came {into(first['time'])} in")
closed = next((line for line in record if line["event"] == "closed"), None)
if closed:
    came.append(f"the gateway closed ({closed.get('reason')}) {into(closed['time'])} in")
told = ", ".join(came[:-1]) + (", and " if len(came) > 1 else "") + (came[-1] if came else "nothing came of it")
print(f"  The gateway's time limit of {record[0].get('time_limit_seconds', 0):g} s began when the gateway started, "
      f"before the images were saved: {told}.")
EOF
  fi
  echo "  The machine's disk held $disk_used when the run was over, and the file behind it on the runner had grown to $disk_file."
  [[ -z $memory_low ]] || echo "  The least memory the machine had available during the run was $memory_low MB."
} | tee -a "$artifacts/rehearsal.txt"
finished=yes
exit "$failed"
