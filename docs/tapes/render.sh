#!/usr/bin/env bash
#
# Regenerates the terminal renders of the documentation site.
#
# Every *.tape file in this directory is a VHS scene. The script runs each
# scene in the official VHS container image, which is pinned by version and
# digest, and copies the results to docs/assets/renders/. The scenes run the
# real teesta binary; no output is typed or simulated.
#
# Usage:
#   TEESTA_BIN=/path/to/teesta docs/tapes/render.sh [scene...]
#
# Without arguments, the script renders every scene. A scene is named after
# its tape file, for example `intro` for intro.tape.
#
# Environment:
#   TEESTA_BIN   The teesta binary that the scenes run. It runs inside the
#                VHS container, so it must be a Linux binary for the
#                architecture of the Docker daemon. When the variable is
#                unset, the script builds ./cmd/teesta from the repository
#                root with Go.
#   RENDERS_DIR  The directory that receives the renders. The default is
#                docs/assets/renders.
#   VHS_IMAGE    The VHS container image. The default is pinned below.
set -euo pipefail

# VHS v2.0.0. The digest is the multi-platform index of the v2.0.0 tag.
VHS_IMAGE=${VHS_IMAGE:-ghcr.io/charmbracelet/vhs:v2.0.0@sha256:7aeb3b71e4bb872e0177b6945a622c252ee9ced46b7a0007ede1b96c557799ca}

# Size limits for the renders, in bytes: 1.5 MB for one file, 4 MB in total.
max_file_size=1572864
max_total_size=4194304

tapes_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
docs_dir=$(dirname "$tapes_dir")
repo_root=$(dirname "$docs_dir")
renders_dir=${RENDERS_DIR:-${docs_dir}/assets/renders}

die() {
  printf 'render.sh: %s\n' "$*" >&2
  exit 1
}

command -v docker >/dev/null || die "Docker is required to run VHS."
docker info >/dev/null 2>&1 || die "The Docker daemon is not available."

# The scenes to render: the arguments, or every tape in this directory.
scenes=()
if [[ $# -gt 0 ]]; then
  for scene in "$@"; do
    scene=${scene%.tape}
    [[ -f "${tapes_dir}/${scene}.tape" ]] || die "There is no scene named ${scene}."
    scenes+=("$scene")
  done
else
  for tape in "${tapes_dir}"/*.tape; do
    scenes+=("$(basename "$tape" .tape)")
  done
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/teesta-renders.XXXXXX")
container="teesta-renders-$$"
cleanup() {
  docker rm --force "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# The binary that the scenes run.
mkdir -p "${work}/bin"
if [[ -n "${TEESTA_BIN:-}" ]]; then
  [[ -f "$TEESTA_BIN" && -x "$TEESTA_BIN" ]] || die "TEESTA_BIN is not an executable file: ${TEESTA_BIN}"
  cp "$TEESTA_BIN" "${work}/bin/teesta"
else
  command -v go >/dev/null || die "Set TEESTA_BIN, or install Go to build ./cmd/teesta."
  arch=$(docker version --format '{{.Server.Arch}}')
  printf 'Building ./cmd/teesta for linux/%s\n' "$arch"
  (cd "$repo_root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -trimpath -o "${work}/bin/teesta" ./cmd/teesta)
fi
chmod 0755 "${work}/bin/teesta"

# The working directory of VHS: a copy of the tapes and an empty directory
# for the results. The source tree is never written to while VHS runs.
mkdir -p "${work}/vhs/lib" "${work}/vhs/renders"
cp "${tapes_dir}"/*.tape "${work}/vhs/"
cp "${tapes_dir}"/lib/*.tape "${work}/vhs/lib/"

# Runs a command in the VHS container. The container has no network, runs as
# the invoking user, and sees the binary, the tapes and a home directory. The
# working files of teesta lie in that home directory, which is removed with
# the other files of the render: a scene writes nothing into the cache
# directory of the user.
run_in_container() {
  docker run --rm --name "$container" --network none \
    --user "$(id -u):$(id -g)" \
    --env HOME=/home/dev \
    --env TEESTA_CACHE_DIR=/home/dev/teesta-cache \
    --volume "${work}/bin/teesta:/usr/local/bin/teesta:ro" \
    --volume "${work}/vhs:/vhs" \
    --volume "${work}/home:/home/dev" \
    "$@"
}

mkdir -p "${work}/home"
run_in_container --entrypoint /usr/local/bin/teesta "$VHS_IMAGE" list >/dev/null 2>"${work}/preflight.log" || {
  cat "${work}/preflight.log" >&2
  die "The teesta binary does not run in the VHS container. It must be a Linux binary for the architecture of the Docker daemon."
}

outputs=()
for scene in "${scenes[@]}"; do
  printf 'Rendering %s.tape\n' "$scene"

  # Every scene starts in a fresh project directory that holds the record
  # files of a real build; see fixtures/README.md.
  rm -rf "${work}/home"
  mkdir -p "${work}/home/project/output"
  cp -R "${tapes_dir}/fixtures/tdx" "${work}/home/project/output/tdx"

  run_in_container "$VHS_IMAGE" "${scene}.tape" >"${work}/${scene}.log" 2>&1 || {
    cat "${work}/${scene}.log" >&2
    die "VHS failed for ${scene}.tape."
  }

  # The results of a scene are the files that its Output and Screenshot
  # commands name.
  while read -r _ path; do
    [[ -s "${work}/vhs/${path}" ]] || die "${scene}.tape did not produce ${path}."
    outputs+=("${path#renders/}")
  done < <(grep -E '^(Output|Screenshot) renders/' "${tapes_dir}/${scene}.tape")
done

mkdir -p "$renders_dir"
total=0
status=0
printf '\n%-12s %10s\n' "Render" "Bytes"
for output in "${outputs[@]}"; do
  cp "${work}/vhs/renders/${output}" "${renders_dir}/${output}"
  chmod 0644 "${renders_dir}/${output}"
  size=$(wc -c <"${renders_dir}/${output}")
  size=$((size))
  total=$((total + size))
  printf '%-12s %10d\n' "$output" "$size"
  if ((size > max_file_size)); then
    printf 'render.sh: %s is larger than %d bytes.\n' "$output" "$max_file_size" >&2
    status=1
  fi
done
printf '%-12s %10d\n' "Total" "$total"
if ((total > max_total_size)); then
  printf 'render.sh: the renders are larger than %d bytes in total.\n' "$max_total_size" >&2
  status=1
fi

printf '\nThe renders are in %s\n' "$renders_dir"
exit "$status"
