#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

build_dir="${TRUSTY_SOURCE_DIR}/build-root/build-${TRUSTY_PROJECT}"
[[ -d "$build_dir" ]] || die "Trusty build output directory not found: ${build_dir}"
mkdir -p "$OUTPUT_DIR"

# shellcheck disable=SC2153
IFS=',' read -r -a artifact_names <<< "$ARTIFACT_NAMES"
for artifact in "${artifact_names[@]}"; do
  [[ -n "$artifact" ]] || continue
  source_file="$(find "$build_dir" -type f -name "$artifact" -print -quit)"
  [[ -n "$source_file" ]] || die "expected artifact ${artifact} was not built under ${build_dir}"
  cp "$source_file" "${OUTPUT_DIR}/${artifact}"
done

if [[ "$APP_MODE" == "loadable" ]]; then
  if [[ -n "${BUILD_SIGNING_KEYS_DIR:-}" && -f "${OUTPUT_DIR}/${TRUSTY_APP_NAME}.app" ]]; then
    package_tool="$(find "$build_dir" -type f -name apploader_package_tool -print -quit)"
    if [[ -n "$package_tool" ]]; then
      "$package_tool" --mode verify "${OUTPUT_DIR}/${TRUSTY_APP_NAME}.app" "${BUILD_SIGNING_KEYS_DIR}/publicKey0.der"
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
mapfile -t extra_crate_metadata < <(python3 - "${PIPELINE_TMP}/extra_crate.source" <<'PYEOF'
import json
import pathlib
import sys

metadata = json.loads(pathlib.Path(sys.argv[1]).read_text())
for key in ("source", "repo", "ref", "commit", "path", "name", "digest"):
    print(metadata.get(key, ""))
PYEOF
)
extra_crate_source="${extra_crate_metadata[0]:-unknown}"
extra_crate_repo="${extra_crate_metadata[1]:-}"
extra_crate_ref="${extra_crate_metadata[2]:-}"
extra_crate_commit="${extra_crate_metadata[3]:-}"
extra_crate_path="${extra_crate_metadata[4]:-}"
extra_crate_name="${extra_crate_metadata[5]:-}"
extra_crate_digest="${extra_crate_metadata[6]:-}"

{
  printf 'target: %s\n' "$TARGET"
  printf 'project: %s\n' "$TRUSTY_PROJECT"
  printf 'app mode: %s\n' "$APP_MODE"
  printf 'manifest: %s (%s)\n' "$TRUSTY_MANIFEST_URL" "$TRUSTY_MANIFEST_BRANCH"
  printf 'source revision: %s\n' "$source_revision"
  printf 'applet revision: %s\n' "$applet_sha"
  [[ -z "$extra_crate_name" ]] || printf '%s source: %s\n' "$extra_crate_name" "$extra_crate_source"
  [[ -z "$extra_crate_repo" ]] || printf '%s repo: %s\n' "$extra_crate_name" "$extra_crate_repo"
  [[ -z "$extra_crate_ref" ]] || printf '%s ref: %s\n' "$extra_crate_name" "$extra_crate_ref"
  [[ -z "$extra_crate_commit" ]] || printf '%s commit: %s\n' "$extra_crate_name" "$extra_crate_commit"
  [[ -z "$extra_crate_path" ]] || printf '%s path: %s\n' "$extra_crate_name" "$extra_crate_path"
  if [[ "$APP_MODE" == "loadable" ]]; then
    printf 'signed with: NXP development key ID 0 (release %s)\n' "${NXP_RELEASE_TAG:-unspecified}"
    printf 'deploy: adb push %s.app /data/local/tmp/\n' "$TRUSTY_APP_NAME"
    printf 'deploy: adb shell /vendor/bin/trusty_apploader /data/local/tmp/%s.app\n' "$TRUSTY_APP_NAME"
  fi
} > "${OUTPUT_DIR}/BUILD_INFO.txt"

record_extra_file BUILD_INFO.txt

TRUSTY_PROJECT="$TRUSTY_PROJECT" APP_MODE="$APP_MODE" APP_NAME="$TRUSTY_APP_NAME" \
  MANIFEST_URL="$TRUSTY_MANIFEST_URL" \
  MANIFEST_BRANCH="$TRUSTY_MANIFEST_BRANCH" APPLET_REVISION="$applet_sha" \
  SOURCE_REVISION="$source_revision" EXTRA_CRATE_NAME="$extra_crate_name" EXTRA_CRATE_SOURCE="$extra_crate_source" \
  EXTRA_CRATE_REPO="$extra_crate_repo" EXTRA_CRATE_REF="$extra_crate_ref" \
  EXTRA_CRATE_COMMIT="$extra_crate_commit" EXTRA_CRATE_PATH="$extra_crate_path" \
  python3 - "${PIPELINE_TMP}/family.json" <<'PYEOF'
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
    "extra_crate": {
        "name": os.environ["EXTRA_CRATE_NAME"],
        "source": os.environ["EXTRA_CRATE_SOURCE"],
        "repo": os.environ["EXTRA_CRATE_REPO"],
        "ref": os.environ["EXTRA_CRATE_REF"],
        "commit": os.environ["EXTRA_CRATE_COMMIT"],
        "path": os.environ["EXTRA_CRATE_PATH"],
    },
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PYEOF

[[ -n "$applet_digest" ]] || applet_digest="sha256:$(sha256_tree "$APPLET_SOURCE_DIR")"
record_input payload dir "${PAYLOAD_REF:-applet}" "$applet_digest"
record_input trusty-manifest repo "${TRUSTY_MANIFEST_URL} (${TRUSTY_MANIFEST_BRANCH})" "$source_revision"
if [[ -n "$extra_crate_name" ]]; then
  record_input "$extra_crate_name" "$extra_crate_source" \
    "${extra_crate_repo:-$extra_crate_path}" "$extra_crate_digest"
fi
if [[ "$APP_MODE" == "loadable" && -n "${BUILD_SIGNING_KEYS_DIR:-}" ]]; then
  record_input signing-public-key file publicKey0.der "sha256:$(sha256_file "${BUILD_SIGNING_KEYS_DIR}/publicKey0.der")"
fi
record_tool python3 "$(python3 --version 2>&1)"
record_tool git "$(git --version 2>&1)"

# A Trusty image has no launch measurement of its own: the digests of the
# packaged images are what a verified boot chain or apploader pins.
for artifact in "${artifact_names[@]}"; do
  [[ -n "$artifact" ]] || continue
  record_measurement "sha256:${artifact}" sha256 "$(sha256_file "${OUTPUT_DIR}/${artifact}")" "SHA-256 of ${artifact}"
done

exec bash "${script_dir}/../../scripts/lib/package.sh"
