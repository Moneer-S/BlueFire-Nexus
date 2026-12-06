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

install prepares a fresh Ubuntu 24.04 machine for box/against_range.py.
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
}

command=${1:-}
case "$command" in
  install)
    (($# == 1)) || { usage >&2; exit 2; }
    install_machine
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
