#!/usr/bin/env bash
set -euo pipefail

images_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
project="qemu-generic-arm64-test-debug"
builder_image="tee-builder-trusty:latest"
cache_volume="tee-trusty-source"
target_output="${images_dir}/output/trusty-qemu"
alternate_qemu=""

usage() {
  cat <<'EOF'
Usage: extensions/trusty/qemu-run.sh [--project PROJECT] [--qemu HOST_BINARY]

The helper runs Trusty's generated QEMU runner from the cached source volume.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) project="${2:?missing value for --project}"; shift 2 ;;
    --builder-image) builder_image="${2:?missing value for --builder-image}"; shift 2 ;;
    --cache-volume) cache_volume="${2:?missing value for --cache-volume}"; shift 2 ;;
    --output-dir) target_output="${2:?missing value for --output-dir}"; shift 2 ;;
    --qemu) alternate_qemu="${2:?missing value for --qemu}"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "${TRUSTY_QEMU_IN_CONTAINER:-false}" == "true" ]]; then
  run_script="${TRUSTY_SOURCE_DIR}/build-root/build-${TRUSTY_PROJECT}/run"
  [[ -x "$run_script" ]] || {
    printf 'Trusty QEMU runner not found: %s\n' "$run_script" >&2
    exit 1
  }
  run_args=()
  qemu_flags=(-nographic)
  if [[ -n "${ALTERNATE_QEMU:-}" ]]; then
    run_args+=(--qemu "$ALTERNATE_QEMU")
  fi
  run_args+=(-- "${qemu_flags[@]}")
  exec "$run_script" "${run_args[@]}"
fi

[[ -d "$target_output" ]] || {
  printf 'Target output directory is missing: %s (build the trusty-qemu target first)\n' "$target_output" >&2
  exit 1
}
docker_args=(run --rm -it)
docker_args+=(--volume "${cache_volume}:/workspace/trusty")
docker_args+=(--volume "${target_output}:/workspace/output:ro")
docker_args+=(--volume "${images_dir}/extensions:/opt/images/extensions:ro")
docker_args+=(--env TRUSTY_QEMU_IN_CONTAINER=true --env TRUSTY_SOURCE_DIR=/workspace/trusty)
docker_args+=(--env TRUSTY_PROJECT="$project")
docker_args+=(--env ALTERNATE_QEMU="")

if [[ -n "$alternate_qemu" ]]; then
  [[ -f "$alternate_qemu" ]] || {
    printf 'Alternate QEMU binary not found: %s\n' "$alternate_qemu" >&2
    exit 1
  }
  docker_args+=(--volume "$(realpath "$alternate_qemu"):/opt/alternate-qemu:ro")
  docker_args+=(--env ALTERNATE_QEMU=/opt/alternate-qemu)
fi
docker_args+=("$builder_image" bash /opt/images/extensions/trusty/qemu-run.sh)
exec docker "${docker_args[@]}"
