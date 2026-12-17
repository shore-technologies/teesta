#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

FAMILY=trusty
PAYLOAD_KIND="${PAYLOAD_KIND:-dir}"
[[ "$PAYLOAD_KIND" == "dir" ]] ||
  die "the trusty family takes the applet source checkout as a dir payload, got: ${PAYLOAD_KIND}"
TRUSTY_SOURCE_DIR="${TRUSTY_SOURCE_DIR:-${CACHE_DIR:-}}"
APPLET_SOURCE_DIR="${APPLET_SOURCE_DIR:-${PAYLOAD_SOURCE:-}}"
[[ -n "$APPLET_SOURCE_DIR" ]] || die "payload_source is not set; pass PAYLOAD=<applet source checkout>"
[[ -d "$APPLET_SOURCE_DIR" ]] || die "payload directory not found: ${APPLET_SOURCE_DIR}"

require_value TARGET
require_value TRUSTY_SOURCE_DIR
require_value TRUSTY_PROJECT
[[ -n "${TRUSTY_APP_NAME:-}" ]] ||
  die "trusty_app_name is not set; pass --setting trusty_app_name=<directory of the app under trusty/app in the payload>"
[[ "$TRUSTY_APP_NAME" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] ||
  die "trusty_app_name must be a plain directory name, got: ${TRUSTY_APP_NAME}"
require_value APP_MODE
require_value REGISTRATION_FILE
require_value ARTIFACT_NAMES
require_value MEASUREMENT_NAMES
require_value OUTPUT_DIR

case "$APP_MODE" in
  builtin | loadable) ;;
  *) die "APP_MODE must be builtin or loadable, got: ${APP_MODE}" ;;
esac

ARTIFACT_NAMES="${ARTIFACT_NAMES//\{app\}/$TRUSTY_APP_NAME}"
MEASUREMENT_NAMES="${MEASUREMENT_NAMES//\{app\}/$TRUSTY_APP_NAME}"

TRUSTY_MANIFEST_URL="${TRUSTY_MANIFEST_URL:-https://android.googlesource.com/trusty/manifest}"
TRUSTY_MANIFEST_BRANCH="${TRUSTY_MANIFEST_BRANCH:-main}"
TRUSTY_EXTRA_CRATE="${TRUSTY_EXTRA_CRATE:-}"
if [[ -n "$TRUSTY_EXTRA_CRATE" && -z "${EXTRA_CRATES_DIR:-}" ]]; then
  require_value TRUSTY_EXTRA_CRATE_REPO
  require_value TRUSTY_EXTRA_CRATE_REF
fi
TRUSTY_EXTRA_CRATE_SUBDIR="${TRUSTY_EXTRA_CRATE_SUBDIR:-crates/${TRUSTY_EXTRA_CRATE}}"
PIPELINE_TMP="$(mktemp -d)"
BUILD_SIGNING_KEYS_DIR=""
registration_touched=false
if [[ "$APP_MODE" == "loadable" ]]; then
  BUILD_SIGNING_KEYS_DIR="${PIPELINE_TMP}/signing-keys"
fi
export TARGET FAMILY PAYLOAD_KIND TRUSTY_SOURCE_DIR APPLET_SOURCE_DIR TRUSTY_PROJECT APP_MODE
export TRUSTY_APP_NAME TRUSTY_VENDOR_CRATES="${TRUSTY_VENDOR_CRATES:-}"
export TRUSTY_FIRST_PARTY_CRATES="${TRUSTY_FIRST_PARTY_CRATES:-}" TRUSTY_BUILD_ENV="${TRUSTY_BUILD_ENV:-}"
export REGISTRATION_FILE REGISTRATION_ANCHOR="${REGISTRATION_ANCHOR:-}"
export ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR TRUSTY_MANIFEST_URL TRUSTY_MANIFEST_BRANCH
export TRUSTY_EXTRA_CRATE TRUSTY_EXTRA_CRATE_REPO="${TRUSTY_EXTRA_CRATE_REPO:-}"
export TRUSTY_EXTRA_CRATE_REF="${TRUSTY_EXTRA_CRATE_REF:-}" TRUSTY_EXTRA_CRATE_SUBDIR
export EXTRA_CRATES_DIR="${EXTRA_CRATES_DIR:-}" SIGNING_KEYS_DIR="${SIGNING_KEYS_DIR:-}"
export PIPELINE_TMP BUILD_SIGNING_KEYS_DIR

cleanup() {
  status=$?
  trap - EXIT
  if [[ "$registration_touched" == "true" ]]; then
    python3 "${script_dir}/40-register-app.py" --restore-only || status=1
  fi
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS"
run_stages "$script_dir" 10-sync-source.sh 20-inject-applet.sh 30-signing-keys.sh

log "registering ${APP_MODE} app"
registration_touched=true
python3 "${script_dir}/40-register-app.py"

run_stages "$script_dir" 50-build.sh 60-package.sh

python3 "${script_dir}/40-register-app.py" --restore-only
registration_touched=false
