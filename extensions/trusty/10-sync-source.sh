#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

mkdir -p "$TRUSTY_SOURCE_DIR"
marker="${TRUSTY_SOURCE_DIR}/.images-manifest-source"
expected="$(printf 'url=%s\nbranch=%s' "$TRUSTY_MANIFEST_URL" "$TRUSTY_MANIFEST_BRANCH")"

if [[ "${TRUSTY_SKIP_SYNC:-false}" == "true" ]]; then
  [[ -f "${TRUSTY_SOURCE_DIR}/.repo/manifest.xml" || -f "${TRUSTY_SOURCE_DIR}/.git/config" ]] ||
    die "TRUSTY_SKIP_SYNC=true requires an initialized Trusty tree at ${TRUSTY_SOURCE_DIR}"
  log "skipping repo sync as requested"
  exit 0
fi

require_command repo
if [[ -f "$marker" ]]; then
  actual="$(<"$marker")"
  [[ "$actual" == "$expected" ]] || die "source cache manifest mismatch in ${marker}; refusing to reuse this tree"
elif [[ -d "${TRUSTY_SOURCE_DIR}/.repo" ]]; then
  die "existing repo checkout has no ${marker}; refusing to assume its manifest"
fi

if [[ ! -d "${TRUSTY_SOURCE_DIR}/.repo" ]]; then
  if [[ -n "$(find "$TRUSTY_SOURCE_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    die "Trusty source path is non-empty but has no .repo directory: ${TRUSTY_SOURCE_DIR}"
  fi
  repo -C "$TRUSTY_SOURCE_DIR" init -u "$TRUSTY_MANIFEST_URL" -b "$TRUSTY_MANIFEST_BRANCH"
  printf '%s\n' "$expected" > "$marker"
fi

repo -C "$TRUSTY_SOURCE_DIR" sync -j"${SYNC_JOBS:-$(nproc)}"
