#!/usr/bin/env bash
# Boot the Trusty firmware of a build with the qemu profile under QEMU's
# emulation of Arm TrustZone. DEVELOPMENT ONLY: nothing on this machine
# verifies or measures the firmware.
#
# The build installs this script in the output directory and writes its
# values into it. Trusty's QEMU and the runner that its build generates live
# in the Trusty source tree, so the script is tied to the machine that built
# the output: it needs Docker, the builder image of the build and the volume
# with the source tree. It runs Trusty's runner in a container of the builder
# image, after it has compared lk.bin of the source tree with the digest that
# the build recorded in the SHA256SUMS beside the script.
#
#   run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH]
#               [--builder-image REF] [-- QEMU arguments]
#
# Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
# Docker, the builder image, the source tree or QEMU is missing, or the
# timeout passed; 2 usage.
#
# Environment: TRUSTY_SOURCE_VOLUME (tee-trusty-source), the Docker volume or
# the directory that holds the Trusty source tree of the build.
set -euo pipefail

# The values of the build: the stage that installs the script writes them.
target=@TARGET@
project=@TRUSTY_PROJECT@
builder_image=@BUILDER_IMAGE@

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRUSTY_SOURCE_VOLUME="${TRUSTY_SOURCE_VOLUME:-tee-trusty-source}"
in_container="${TRUSTY_QEMU_IN_CONTAINER:-false}"
memory=""
alternate_qemu=""
timeout=0
qemu_args=()
guest_pid=""
container=""

log() {
  printf 'trusty: %s\n' "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Usage: run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH]
                   [--builder-image REF] [-- QEMU arguments]

Boots the Trusty firmware of this directory under QEMU's emulation of Arm
TrustZone. The boot is not rooted in hardware. Trusty's QEMU and its
generated runner live in the Trusty source tree, so the script works on the
machine that built this directory: it needs Docker, the builder image of the
build and the volume with the source tree, and it starts nothing when lk.bin
of that tree is not the lk.bin of this directory.

  --memory MIB         memory of the machine, given to QEMU as -m after the
                       arguments of Trusty's runner; the default is the
                       memory that Trusty's runner sets
  --timeout SECONDS    stop the container when the guest has not powered off
                       in time; the default 0 waits without a limit
  --qemu PATH          a QEMU binary of this machine that runs in the builder
                       image; the default is the QEMU of the Trusty tree,
                       whose version is not checked
  --builder-image REF  the builder image; the default is the image of the
                       build, when the build named one
  -- ARGUMENTS         further arguments for QEMU
  -h, --help           this text

Environment: TRUSTY_SOURCE_VOLUME (tee-trusty-source), the Docker volume or
the directory that holds the Trusty source tree of the build.

Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
Docker, the builder image, the source tree or QEMU is missing, or the
timeout passed; 2 usage.
EOF
}

usage_error() {
  log "$*"
  usage >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --memory)
      [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || usage_error "--memory takes a number of MiB"
      memory="$2"
      shift 2
      ;;
    --timeout)
      [[ "${2:-}" =~ ^(0|[1-9][0-9]*)$ ]] || usage_error "--timeout takes a number of seconds"
      timeout="$2"
      shift 2
      ;;
    --qemu)
      [[ -n "${2:-}" ]] || usage_error "--qemu takes the path of a QEMU binary"
      alternate_qemu="$2"
      shift 2
      ;;
    --builder-image)
      [[ -n "${2:-}" ]] || usage_error "--builder-image takes the reference of an image"
      builder_image="$2"
      shift 2
      ;;
    --) shift; qemu_args=("$@"); break ;;
    -h | --help) usage; exit 0 ;;
    *) usage_error "unknown option: ${1}" ;;
  esac
done

# recorded_digest NAME: the digest of a file in the SHA256SUMS beside the script.
recorded_digest() {
  local digest file expected=""
  [[ -r "${here}/SHA256SUMS" ]] || fail "no SHA256SUMS beside the script: ${here}"
  while read -r digest file; do
    [[ "${file#\*}" != "$1" ]] || expected="$digest"
  done < "${here}/SHA256SUMS"
  [[ -n "$expected" ]] || fail "${1} is not listed in SHA256SUMS"
  printf '%s\n' "$expected"
}

# check_files NAME...: the files of this directory are those of the build.
check_files() {
  local name expected actual
  if ! command -v sha256sum >/dev/null 2>&1; then
    log "sha256sum is not installed: the files are not checked against SHA256SUMS"
    return 0
  fi
  for name in "$@"; do
    expected="$(recorded_digest "$name")"
    read -r actual _ < <(sha256sum "${here}/${name}") || true
    [[ "$actual" == "$expected" ]] || fail "${name} does not match SHA256SUMS"
  done
}

# In the container of the builder image: the source tree still holds the
# firmware of this output, and Trusty's runner boots it.
if [[ "$in_container" == "true" ]]; then
  [[ -n "${TRUSTY_SOURCE_DIR:-}" ]] || fail "TRUSTY_SOURCE_DIR is not set"
  build_dir="${TRUSTY_SOURCE_DIR}/build-root/build-${project}"
  [[ -d "$build_dir" ]] ||
    fail "the Trusty source tree has no build of ${project}: build the ${target} target with the qemu profile on this machine"
  command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found in the builder image"
  check_files lk.bin
  expected="$(recorded_digest lk.bin)"
  tree_firmware="$(find "$build_dir" -type f -name lk.bin -print -quit)"
  [[ -n "$tree_firmware" ]] || fail "the Trusty source tree has no lk.bin of ${project}"
  read -r actual _ < <(sha256sum "$tree_firmware") || true
  [[ "$actual" == "$expected" ]] ||
    fail "lk.bin of the Trusty source tree is not the lk.bin of this output: the tree was built again since; build the output again"
  run_script="${build_dir}/run"
  [[ -x "$run_script" ]] || fail "Trusty's QEMU runner not found: ${run_script}"
  run_args=()
  if [[ -n "$alternate_qemu" ]]; then
    run_args+=(--qemu "$alternate_qemu")
  fi
  run_args+=(-- -nographic)
  if [[ -n "$memory" ]]; then
    run_args+=(-m "$memory")
  fi
  exec "$run_script" "${run_args[@]}" ${qemu_args[@]+"${qemu_args[@]}"}
fi

printf "Booting %s under QEMU's emulation of Arm TrustZone: not rooted in hardware\n" "$target"

cleanup() {
  [[ -z "$container" ]] || docker kill "$container" >/dev/null 2>&1 || true
  [[ -z "$guest_pid" ]] || kill "$guest_pid" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# boot COMMAND...: runs the container until the guest powers off or the
# timeout passes.
boot() {
  local status=0 deadline
  "$@" <&0 &
  guest_pid=$!
  if [[ "$timeout" != 0 ]]; then
    deadline=$((SECONDS + timeout))
    while kill -0 "$guest_pid" 2>/dev/null; do
      ((SECONDS < deadline)) || fail "the guest did not power off within ${timeout} seconds"
      sleep 0.2
    done
  fi
  wait "$guest_pid" || status=$?
  guest_pid=""
  container=""
  [[ "$status" == 0 ]] || fail "the container of Trusty's QEMU runner ended with status ${status}"
}

[[ -r "${here}/lk.bin" ]] || fail "missing ${here}/lk.bin"
check_files lk.bin
[[ -z "$alternate_qemu" || -f "$alternate_qemu" ]] || fail "QEMU binary not found: ${alternate_qemu}"
command -v docker >/dev/null 2>&1 ||
  fail "docker not found: the runner needs Docker, the builder image and the Trusty source volume of the machine that built this output"
[[ -n "$builder_image" ]] ||
  usage_error "the build named no builder image: pass --builder-image REF with the image that built this output"
docker image inspect "$builder_image" >/dev/null 2>&1 ||
  fail "the builder image ${builder_image} is not on this machine: name the image that built this output with --builder-image"
if [[ "$TRUSTY_SOURCE_VOLUME" == /* ]]; then
  [[ -d "$TRUSTY_SOURCE_VOLUME" ]] || fail "the Trusty source tree is not on this machine: ${TRUSTY_SOURCE_VOLUME}"
else
  docker volume inspect "$TRUSTY_SOURCE_VOLUME" >/dev/null 2>&1 ||
    fail "the Docker volume ${TRUSTY_SOURCE_VOLUME} with the Trusty source tree is not on this machine: the runner works on the machine that built this output"
fi

container="tee-trusty-qemu-$$"
docker_args=(run --rm --interactive --name "$container")
if [[ -t 0 && -t 1 ]]; then
  docker_args+=(--tty)
fi
docker_args+=(--volume "${TRUSTY_SOURCE_VOLUME}:/workspace/trusty")
docker_args+=(--volume "${here}:/workspace/output:ro")
docker_args+=(--env TRUSTY_QEMU_IN_CONTAINER=true --env TRUSTY_SOURCE_DIR=/workspace/trusty)
runner_args=()
if [[ -n "$memory" ]]; then
  runner_args+=(--memory "$memory")
fi
if [[ -n "$alternate_qemu" ]]; then
  docker_args+=(--volume "$(cd "$(dirname "$alternate_qemu")" && pwd)/$(basename "$alternate_qemu"):/opt/alternate-qemu:ro")
  runner_args+=(--qemu /opt/alternate-qemu)
fi
docker_args+=("$builder_image" bash /workspace/output/run-qemu.sh)
boot docker "${docker_args[@]}" ${runner_args[@]+"${runner_args[@]}"} -- ${qemu_args[@]+"${qemu_args[@]}"}
