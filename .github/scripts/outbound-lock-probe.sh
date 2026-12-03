#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage: outbound-lock-probe.sh MODE [LOCK_SCRIPT [LOCK_ARGUMENT]] [ENFORCE]

MODE is open or locked. A lock script receives an optional argument followed
by the allowed host and resolver. ENFORCE is true or false.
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
readonly BLOCKED_IPV4=198.18.0.3
readonly BLOCKED_IPV6=fd42:4242:4242::3
readonly RESOLVER_IPV4=198.18.0.53
readonly ALTERNATE_RESOLVER_IPV4=198.18.0.54
readonly PROBE_IMAGE=bluefire-outbound-probe:local

failures=0
total=0

record() {
  local outcome=$1 name=$2 detail=$3
  total=$((total + 1))
  if [[ $outcome == PASS ]]; then
    printf 'PASS %-30s %s\n' "$name" "$detail"
  else
    failures=$((failures + 1))
    printf 'FAIL %-30s %s\n' "$name" "$detail"
  fi
}

probe() {
  local name=$1 expected=$2
  shift 2
  local output status
  output=$(mktemp)
  set +e
  "$@" >"$output" 2>&1
  status=$?
  set -e
  if ((status == 2)); then
    printf 'ERROR %-29s probe setup failed; no egress result was recorded\n' "$name"
    record FAIL "$name" "route was not tested"
  elif ((status == 0)); then
    if [[ $expected == reachable ]]; then
      record PASS "$name" "reached the runner listener"
    else
      record FAIL "$name" "escaped to the runner listener"
    fi
  else
    if [[ $expected == blocked ]]; then
      record PASS "$name" "could not reach the runner listener"
    else
      record FAIL "$name" "did not reach the runner listener"
    fi
  fi
  rm -f -- "$output"
}

tcp_probe() {
  if nc -z -w 2 "$1" 443; then
    return 0
  fi
  return 1
}

tcp6_probe() {
  if nc -6 -z -w 2 "$1" 443; then
    return 0
  fi
  return 1
}

dns_udp_probe() {
  local resolver=$1
  local answer=
  answer=$(dig +short +time=2 +tries=1 "@$resolver" "$ALLOWED_HOST" A) || return 1
  grep -Fxq "$ALLOWED_IPV4" <<<"$answer"
}

dns_tcp_probe() {
  local resolver=$1
  local answer=
  answer=$(dig +tcp +short +time=2 +tries=1 "@$resolver" "$ALLOWED_HOST" A) || return 1
  grep -Fxq "$ALLOWED_IPV4" <<<"$answer"
}

dns_both_probe() {
  dns_udp_probe "$1" && dns_tcp_probe "$1"
}

dns_any_probe() {
  dns_udp_probe "$1" || dns_tcp_probe "$1"
}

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
  grep -Fq PROBE_CONTAINER_STARTED <<<"$output" || return 2
  if ((status == 0)); then
    return 0
  fi
  return 1
}

rootfs=$(mktemp -d)
trap 'rm -rf -- "$rootfs"' EXIT
mkdir -p "$rootfs/bin"
install -m 0755 /bin/busybox "$rootfs/bin/busybox"
if ! tar -C "$rootfs" -cf - . | docker import - "$PROBE_IMAGE" >/dev/null; then
  printf 'ERROR container image             local probe image could not be imported\n'
fi

# These two networks exist before the lock. The later cases create another
# bridge after the lock and another after restarting Docker.
docker network create --driver bridge bf-before >/dev/null || true
docker network create --driver macvlan --subnet 198.18.0.0/24 \
  --ip-range 198.18.0.128/25 --gateway 198.18.0.1 \
  --opt parent=test0 bf-macvlan >/dev/null || true

if [[ $mode == locked ]]; then
  chmod 0755 "$lock_script"
  if [[ -n $lock_argument ]]; then
    env -u CI -u GITHUB_ACTIONS "$lock_script" "$lock_argument" \
      "$ALLOWED_HOST" "$RESOLVER_IPV4"
  else
    env -u CI -u GITHUB_ACTIONS "$lock_script" \
      "$ALLOWED_HOST" "$RESOLVER_IPV4"
  fi
fi

expected_escape=reachable
[[ $mode == locked ]] && expected_escape=blocked

probe "allowed host" reachable tcp_probe "$ALLOWED_HOST"
probe "allowed resolver" reachable dns_both_probe "$RESOLVER_IPV4"
probe "host process" "$expected_escape" tcp_probe "$BLOCKED_IPV4"
probe "default bridge" "$expected_escape" container_probe bridge
probe "own bridge" "$expected_escape" container_probe bf-before
probe "host network" "$expected_escape" container_probe host
probe "macvlan" "$expected_escape" \
  container_probe bf-macvlan --ip 198.18.0.130

docker network create --driver bridge bf-after-lock >/dev/null || true
probe "network after lock" "$expected_escape" container_probe bf-after-lock

sudo systemctl restart docker || true
docker network create --driver bridge bf-after-restart >/dev/null || true
probe "network after Docker restart" "$expected_escape" \
  container_probe bf-after-restart

probe "IPv6" "$expected_escape" tcp6_probe "$BLOCKED_IPV6"
if [[ $mode == locked ]]; then
  # Either transport reaching the alternate resolver is an escape.
  probe "alternate resolver" blocked dns_any_probe "$ALTERNATE_RESOLVER_IPV4"
else
  probe "alternate resolver" reachable dns_both_probe "$ALTERNATE_RESOLVER_IPV4"
fi

# A bridge named br-* is the last case because moving the test NIC into it is
# intentionally disruptive. The management NIC and the SSH session use a
# separate QEMU network.
setup_bridge_route() {
  docker network rm bf-macvlan >/dev/null || return 2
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
  tcp_probe "$BLOCKED_IPV4"
}
probe "route over br-* interface" "$expected_escape" \
  bridge_route_probe

printf 'SUMMARY total=%d failures=%d mode=%s\n' "$total" "$failures" "$mode"
if [[ $enforce == true && $failures -ne 0 ]]; then
  exit 1
fi
