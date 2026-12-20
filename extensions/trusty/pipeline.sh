#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

PAYLOAD_KIND="${PAYLOAD_KIND:-dir}"
[[ "$PAYLOAD_KIND" == "dir" ]] ||
  die "the trusty target takes the applet source checkout as a dir payload, got: ${PAYLOAD_KIND}"
TRUSTY_SOURCE_DIR="${TRUSTY_SOURCE_DIR:-${CACHE_DIR:-}}"
APPLET_SOURCE_DIR="${APPLET_SOURCE_DIR:-${PAYLOAD_SOURCE:-}}"
[[ -n "$APPLET_SOURCE_DIR" ]] || die "payload_source is not set; pass PAYLOAD=<applet source checkout>"
[[ -d "$APPLET_SOURCE_DIR" ]] || die "payload directory not found: ${APPLET_SOURCE_DIR}"

require_value TARGET
require_value PIPELINE
require_value TRUSTY_SOURCE_DIR

# A build makes one profile. The profile decides the Trusty project, how the
# app is registered and which artifacts the build writes; each of these
# settings can still be set by the caller.
TRUSTY_PROFILE="${PROFILES:-}"
case "$TRUSTY_PROFILE" in
  qemu)
    TRUSTY_PROJECT="${TRUSTY_PROJECT:-qemu-generic-arm64-test-debug}"
    APP_MODE="${APP_MODE:-builtin}"
    REGISTRATION_FILE="${REGISTRATION_FILE:-trusty/device/arm/generic-arm64/project/generic-arm-inc.mk}"
    REGISTRATION_ANCHOR="${REGISTRATION_ANCHOR-$'TRUSTY_BUILTIN_USER_TASKS := \\\n'}"
    profile_artifacts="lk.bin,lk.elf,run-qemu.sh"
    ;;
  imx95)
    TRUSTY_PROJECT="${TRUSTY_PROJECT:-generic-arm64}"
    APP_MODE="${APP_MODE:-loadable}"
    REGISTRATION_FILE="${REGISTRATION_FILE:-trusty/device/arm/generic-arm64/project/generic-arm64.mk}"
    profile_artifacts="{app}.app,{app}.elf"
    ;;
  "") die "target ${TARGET} needs a profile: pass --profile imx95 or --profile qemu" ;;
  *) die "target ${TARGET} builds one profile at a time, imx95 or qemu, got: ${TRUSTY_PROFILE}" ;;
esac
require_value APP_MODE
require_value REGISTRATION_FILE
require_value ARTIFACT_NAMES
require_value MEASUREMENT_NAMES
require_value OUTPUT_DIR

case "$APP_MODE" in
  builtin | loadable) ;;
  *) die "APP_MODE must be builtin or loadable, got: ${APP_MODE}" ;;
esac

# The applet describes its app in a file: the name of the app, the variables
# of its build, its crates and how a loadable app is signed. A variant of the
# file adds to these for one kind of build.
require_command python3
PIPELINE_TMP="$(mktemp -d)"
trap 'rm -rf -- "$PIPELINE_TMP"' EXIT
TRUSTY_CONFIG="${TRUSTY_CONFIG:-teesta-trusty.toml}"
TRUSTY_APP_CONFIG="${PIPELINE_TMP}/app.json"
python3 "${script_dir}/app.py" load "$APPLET_SOURCE_DIR" "$TRUSTY_CONFIG" "$TRUSTY_APP_CONFIG" "${TRUSTY_VARIANT:-}"
app_value() {
  python3 "${script_dir}/app.py" get "$TRUSTY_APP_CONFIG" "$1"
}
TRUSTY_APP_NAME="$(app_value app)"
TRUSTY_APP_PATH="$(app_value app-path)"
TRUSTY_VARIANT="$(app_value variant)"
[[ -f "${APPLET_SOURCE_DIR}/${TRUSTY_APP_PATH}/rules.mk" ]] ||
  die "the applet has no ${TRUSTY_APP_PATH}/rules.mk for the app ${TRUSTY_APP_NAME} that ${TRUSTY_CONFIG} names"
[[ -z "$TRUSTY_VARIANT" ]] || log "building the variant ${TRUSTY_VARIANT} of ${TRUSTY_CONFIG}"

# How a loadable app is signed: with a key pair of the applet (caller), with
# NXP's published development key, which is public, or not at all. An app
# that is built into the firmware is not signed on its own.
TRUSTY_SIGNING_KIND=""
TRUSTY_SIGNING_KEY_ID=""
TRUSTY_SIGNING_PRIVATE_KEY=""
TRUSTY_SIGNING_PUBLIC_KEY=""
if [[ "$APP_MODE" == "loadable" ]]; then
  TRUSTY_SIGNING_KIND="$(app_value signing-kind)"
  TRUSTY_SIGNING_KEY_ID="$(app_value signing-key-id)"
  case "$TRUSTY_SIGNING_KIND" in
    caller)
      TRUSTY_SIGNING_PRIVATE_KEY="$(app_value signing-private-key)"
      TRUSTY_SIGNING_PUBLIC_KEY="$(app_value signing-public-key)"
      for key in "$TRUSTY_SIGNING_PRIVATE_KEY" "$TRUSTY_SIGNING_PUBLIC_KEY"; do
        [[ -f "${APPLET_SOURCE_DIR}/${key}" && -s "${APPLET_SOURCE_DIR}/${key}" ]] ||
          die "signing key not found in the applet: ${key}, which ${TRUSTY_CONFIG} names"
      done
      ;;
    nxp-development)
      log "WARNING: the app is signed with NXP's published development key, which is public; do not ship this build"
      ;;
    none)
      log "WARNING: the app is not signed; the apploader of a device refuses an unsigned app"
      ;;
    *)
      variants="$(app_value variants)"
      die "${TRUSTY_CONFIG} does not say how the loadable app is signed: under [signing], name your key pair with private_key and public_key, or set key = \"nxp-development\" for NXP's public development key, or key = \"none\" for an unsigned app${variants:+; the variants of the file are: ${variants}, and --setting trusty_variant=NAME selects one}"
      ;;
  esac
fi

ARTIFACT_NAMES="${ARTIFACT_NAMES//\{app\}/$TRUSTY_APP_NAME}"
MEASUREMENT_NAMES="${MEASUREMENT_NAMES//\{app\}/$TRUSTY_APP_NAME}"
# Of the artifacts and measurements that the target declares, the build makes
# those of its profile.
profile_artifacts="${profile_artifacts//\{app\}/$TRUSTY_APP_NAME}"
IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
stale_artifacts=()
selected=()
for name in "${declared[@]}"; do
  if [[ ",${profile_artifacts}," == *",${name},"* ]]; then selected+=("$name"); else stale_artifacts+=("$name"); fi
done
ARTIFACT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"
IFS=',' read -r -a declared <<< "$MEASUREMENT_NAMES"
selected=()
for name in "${declared[@]}"; do
  [[ ",${profile_artifacts}," != *",${name#sha256:},"* ]] || selected+=("$name")
done
MEASUREMENT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"

TRUSTY_MANIFEST_URL="${TRUSTY_MANIFEST_URL:-https://android.googlesource.com/trusty/manifest}"
TRUSTY_MANIFEST_BRANCH="${TRUSTY_MANIFEST_BRANCH:-main}"
BUILD_SIGNING_KEYS_DIR=""
registration_touched=false
if [[ "$APP_MODE" == "loadable" && "$TRUSTY_SIGNING_KIND" != "none" ]]; then
  BUILD_SIGNING_KEYS_DIR="${PIPELINE_TMP}/signing-keys"
fi
export TARGET PIPELINE PAYLOAD_KIND TRUSTY_SOURCE_DIR APPLET_SOURCE_DIR TRUSTY_PROJECT APP_MODE
export TRUSTY_APP_NAME TRUSTY_APP_PATH TRUSTY_APP_CONFIG TRUSTY_CONFIG
export TRUSTY_CRATES_REGISTRY="${TRUSTY_CRATES_REGISTRY:-}"
export REGISTRATION_FILE REGISTRATION_ANCHOR="${REGISTRATION_ANCHOR:-}"
export ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR TRUSTY_MANIFEST_URL TRUSTY_MANIFEST_BRANCH
export TRUSTY_VARIANT TRUSTY_SIGNING_KIND TRUSTY_SIGNING_KEY_ID TRUSTY_SIGNING_PRIVATE_KEY TRUSTY_SIGNING_PUBLIC_KEY
export PIPELINE_TMP BUILD_SIGNING_KEYS_DIR TRUSTY_PROFILE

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
# The artifacts of the other profile, left by an earlier build, are not part
# of this one.
for name in "${stale_artifacts[@]}"; do rm -f -- "${OUTPUT_DIR:?}/${name}"; done
run_stages "$script_dir" 10-sync-source.sh 20-inject-applet.sh 30-signing-keys.sh

log "registering ${APP_MODE} app"
registration_touched=true
python3 "${script_dir}/40-register-app.py"

run_stages "$script_dir" 50-build.sh 60-package.sh

python3 "${script_dir}/40-register-app.py" --restore-only
registration_touched=false
