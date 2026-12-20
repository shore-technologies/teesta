#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

build_dir="${TRUSTY_SOURCE_DIR}/build-root/build-${TRUSTY_PROJECT}"
[[ -d "$build_dir" ]] || die "Trusty build output directory not found: ${build_dir}"
mkdir -p "$OUTPUT_DIR"

# The artifacts that Trusty builds. The runner of the qemu profile is an
# artifact that this stage writes.
# shellcheck disable=SC2153
IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
artifact_names=()
runner=false
for artifact in "${declared[@]}"; do
  case "$artifact" in
    "") ;;
    run-qemu.sh) runner=true ;;
    *) artifact_names+=("$artifact") ;;
  esac
done
for artifact in "${artifact_names[@]}"; do
  source_file="$(find "$build_dir" -type f -name "$artifact" -print -quit)"
  [[ -n "$source_file" ]] || die "expected artifact ${artifact} was not built under ${build_dir}"
  cp "$source_file" "${OUTPUT_DIR}/${artifact}"
done

# The runner boots the firmware with the QEMU of the Trusty source tree, in
# the builder image of this build. The values of the build are written into
# it; a build that is not told its builder image leaves the image to the
# caller of the runner.
if [[ "$runner" == "true" ]]; then
  runner_script="$(<"${script_dir}/qemu/run-qemu.sh")"
  runner_script="${runner_script//@TARGET@/"$(printf '%q' "$TARGET")"}"
  runner_script="${runner_script//@TRUSTY_PROJECT@/"$(printf '%q' "$TRUSTY_PROJECT")"}"
  printf '%s\n' "${runner_script//@BUILDER_IMAGE@/"$(printf '%q' "${BUILDER_IMAGE_REF:-}")"}" > "${OUTPUT_DIR}/run-qemu.sh"
  chmod 0755 "${OUTPUT_DIR}/run-qemu.sh"
fi

# The key that signed a loadable app: the caller's own, or NXP's published
# development key, which anyone can sign with; or none.
signing_key=""
signing_key_id=""
signing_public_key=""
signing_public_key_file=""
if [[ "$APP_MODE" == "loadable" ]]; then
  signing_key="${TRUSTY_SIGNING_KIND:-}"
  [[ -n "$signing_key" ]] || die "the build of a loadable app does not know how it was signed"
  if [[ "$signing_key" != "none" ]]; then
    signing_key_id="$TRUSTY_SIGNING_KEY_ID"
    signing_public_key_file="${BUILD_SIGNING_KEYS_DIR}/publicKey${signing_key_id}.der"
    signing_public_key="sha256:$(sha256_file "$signing_public_key_file")"
  fi
  if [[ -n "$signing_public_key_file" && -f "${OUTPUT_DIR}/${TRUSTY_APP_NAME}.app" ]]; then
    package_tool="$(find "$build_dir" -type f -name apploader_package_tool -print -quit)"
    if [[ -n "$package_tool" ]]; then
      "$package_tool" --mode verify "${OUTPUT_DIR}/${TRUSTY_APP_NAME}.app" "$signing_public_key_file"
      "$package_tool" --mode info "${OUTPUT_DIR}/${TRUSTY_APP_NAME}.app" > "${PIPELINE_TMP}/apploader-info.txt"
    else
      log "warning: apploader_package_tool not found; built package signature was not locally verified"
    fi
  fi
fi

manifest_file="${PIPELINE_TMP}/repo-manifest.xml"
if command -v repo >/dev/null 2>&1 && [[ -d "${TRUSTY_SOURCE_DIR}/.repo" ]]; then
  repo -C "$TRUSTY_SOURCE_DIR" manifest -r -o "$manifest_file" || rm -f "$manifest_file"
fi
rm -f -- "${OUTPUT_DIR:?}/repo-manifest.xml"
if [[ -f "$manifest_file" ]]; then
  cp "$manifest_file" "${OUTPUT_DIR}/repo-manifest.xml"
  record_extra_file repo-manifest.xml
fi

applet_sha="unknown"
applet_digest=""
if git -c "safe.directory=${APPLET_SOURCE_DIR}" -C "$APPLET_SOURCE_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
  applet_sha="$(git -c "safe.directory=${APPLET_SOURCE_DIR}" -C "$APPLET_SOURCE_DIR" rev-parse --short HEAD)"
  applet_digest="git:$(git -c "safe.directory=${APPLET_SOURCE_DIR}" -C "$APPLET_SOURCE_DIR" rev-parse HEAD)"
fi
source_revision="$(git -c "safe.directory=${TRUSTY_SOURCE_DIR}" -C "$TRUSTY_SOURCE_DIR" rev-parse --short HEAD 2>/dev/null || printf 'repo-manifest')"

{
  printf 'target: %s\n' "$TARGET"
  printf 'project: %s\n' "$TRUSTY_PROJECT"
  printf 'app mode: %s\n' "$APP_MODE"
  printf 'manifest: %s (%s)\n' "$TRUSTY_MANIFEST_URL" "$TRUSTY_MANIFEST_BRANCH"
  printf 'source revision: %s\n' "$source_revision"
  printf 'applet revision: %s\n' "$applet_sha"
  printf 'app: %s (%s in %s)\n' "$TRUSTY_APP_NAME" "$TRUSTY_APP_PATH" "$TRUSTY_CONFIG"
  if [[ -n "${TRUSTY_VARIANT:-}" ]]; then
    printf 'variant: %s\n' "$TRUSTY_VARIANT"
  fi
  while IFS=$'\t' read -r crate_name crate_kind crate_reference crate_digest; do
    printf 'crate %s: %s %s (%s)\n' "$crate_name" "$crate_kind" "$crate_reference" "$crate_digest"
  done < <(python3 "${script_dir}/app.py" inputs "${PIPELINE_TMP}/crates.json")
  if [[ "$APP_MODE" == "loadable" ]]; then
    case "$signing_key" in
      caller)
        printf 'signed with: key ID %s supplied by the caller (public key %s)\n' "$signing_key_id" "$signing_public_key"
        ;;
      nxp-development)
        printf 'signed with: NXP development key ID %s (release %s); this key is public and not for shipped firmware\n' "$signing_key_id" "${NXP_RELEASE_TAG:-unspecified}"
        ;;
      none)
        printf 'not signed: the apploader of a device refuses this app until it is signed\n'
        ;;
    esac
    printf 'deploy: adb push %s.app /data/local/tmp/\n' "$TRUSTY_APP_NAME"
    printf 'deploy: adb shell /vendor/bin/trusty_apploader /data/local/tmp/%s.app\n' "$TRUSTY_APP_NAME"
  fi
} > "${OUTPUT_DIR}/BUILD_INFO.txt"

record_extra_file BUILD_INFO.txt

TRUSTY_PROJECT="$TRUSTY_PROJECT" APP_MODE="$APP_MODE" APP_NAME="$TRUSTY_APP_NAME" \
  MANIFEST_URL="$TRUSTY_MANIFEST_URL" \
  MANIFEST_BRANCH="$TRUSTY_MANIFEST_BRANCH" APPLET_REVISION="$applet_sha" \
  SOURCE_REVISION="$source_revision" APP_CONFIG="$TRUSTY_CONFIG" APP_PATH="$TRUSTY_APP_PATH" \
  SIGNING_KEY_KIND="$signing_key" SIGNING_KEY_ID="$signing_key_id" TRUSTY_PROFILE="${TRUSTY_PROFILE:-}" \
  APP_VARIANT="${TRUSTY_VARIANT:-}" \
  python3 - "${PIPELINE_TMP}/pipeline.json" "${PIPELINE_TMP}/crates.json" <<'PYEOF'
import json
import os
import pathlib
import sys

payload = {
    "project": os.environ["TRUSTY_PROJECT"],
    "app": os.environ["APP_NAME"],
    "app_mode": os.environ["APP_MODE"],
    "trusty_manifest": {
        "url": os.environ["MANIFEST_URL"],
        "branch": os.environ["MANIFEST_BRANCH"],
        "revision": os.environ["SOURCE_REVISION"],
    },
    "applet_revision": os.environ["APPLET_REVISION"],
    "app_path": os.environ["APP_PATH"],
    "config": os.environ["APP_CONFIG"],
    # The crates of the app, each with where it came from and its digest.
    "crates": [
        {key: value for key, value in crate.items() if key != "reference"}
        for crate in json.loads(pathlib.Path(sys.argv[2]).read_text())
    ],
}
if os.environ["TRUSTY_PROFILE"]:
    payload["profile"] = os.environ["TRUSTY_PROFILE"]
if os.environ["APP_VARIANT"]:
    payload["variant"] = os.environ["APP_VARIANT"]
if os.environ["SIGNING_KEY_KIND"]:
    payload["signing_key"] = os.environ["SIGNING_KEY_KIND"]
if os.environ["SIGNING_KEY_ID"]:
    payload["signing_key_id"] = int(os.environ["SIGNING_KEY_ID"])
pathlib.Path(sys.argv[1]).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PYEOF

[[ -n "$applet_digest" ]] || applet_digest="sha256:$(sha256_tree "$APPLET_SOURCE_DIR")"
record_input payload dir "${PAYLOAD_REF:-applet}" "$applet_digest"
record_input trusty-manifest repo "${TRUSTY_MANIFEST_URL} (${TRUSTY_MANIFEST_BRANCH})" "$source_revision"
while IFS=$'\t' read -r crate_name crate_kind crate_reference crate_digest; do
  record_input "crate-${crate_name}" "$crate_kind" "$crate_reference" "$crate_digest"
done < <(python3 "${script_dir}/app.py" inputs "${PIPELINE_TMP}/crates.json")
if [[ -n "$signing_public_key" ]]; then
  record_input signing-public-key file "${TRUSTY_SIGNING_PUBLIC_KEY:-publicKey${signing_key_id}.der}" "$signing_public_key"
fi
record_tool python3 "$(python3 --version 2>&1)"
record_tool git "$(git --version 2>&1)"

# A Trusty image has no launch measurement of its own: the digests of the
# packaged images are what a verified boot chain or apploader pins.
for artifact in "${artifact_names[@]}"; do
  record_measurement "sha256:${artifact}" sha256 "$(sha256_file "${OUTPUT_DIR}/${artifact}")" "SHA-256 of ${artifact}"
done

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
