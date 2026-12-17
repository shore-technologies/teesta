#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

require_command cp
require_command python3

IFS=',' read -r -a vendor_crates <<< "$TRUSTY_VENDOR_CRATES"
IFS=',' read -r -a first_party_crates <<< "$TRUSTY_FIRST_PARTY_CRATES"

vendor_source="${APPLET_SOURCE_DIR}/trusty/vendor"
vendor_staging="${PIPELINE_TMP}/vendor"
mkdir -p "$vendor_staging"
if ((${#vendor_crates[@]} > 0)); then
  [[ -d "$vendor_source" ]] || die "vendored crate rules not found: ${vendor_source}"
  cp -R "${vendor_source}/." "$vendor_staging/"

  log "fetching pinned vendor sources into a temporary copy"
  "${APPLET_SOURCE_DIR}/trusty/fetch_vendor_crates.sh" "$vendor_staging"
fi

library_root="${TRUSTY_SOURCE_DIR}/trusty/user/base/lib"
app_root="${TRUSTY_SOURCE_DIR}/trusty/user/app/${TRUSTY_APP_NAME}"
mkdir -p "$library_root" "$app_root"

for crate in "${vendor_crates[@]}"; do
  [[ -d "${vendor_staging}/${crate}" ]] || die "vendor crate missing after fetch: ${crate}"
  rm -rf -- "${library_root:?}/${crate}"
  mkdir -p "${library_root}/${crate}"
  cp -R "${vendor_staging}/${crate}/." "${library_root}/${crate}/"
done

for crate in "${first_party_crates[@]}"; do
  source_dir="${APPLET_SOURCE_DIR}/crates/${crate}"
  [[ -f "${source_dir}/rules.mk" ]] || die "required Trusty crate rules are missing: ${source_dir}/rules.mk"
  rm -rf -- "${library_root:?}/${crate}"
  mkdir -p "${library_root}/${crate}"
  cp -R "${source_dir}/." "${library_root}/${crate}/"
done

extra_crate=""
extra_crate_source=""
extra_crate_repo=""
extra_crate_ref=""
extra_crate_commit=""
extra_crate_path=""
extra_crate_digest=""
name="$TRUSTY_EXTRA_CRATE"
if [[ -z "$name" ]]; then
  extra_crate_source="none"
elif [[ -n "${EXTRA_CRATES_DIR:-}" ]]; then
  if [[ -d "${EXTRA_CRATES_DIR}/${name}" ]]; then
    extra_crate="${EXTRA_CRATES_DIR}/${name}"
  elif [[ "$(basename "$EXTRA_CRATES_DIR")" == "$name" && -d "$EXTRA_CRATES_DIR" ]]; then
    extra_crate="$EXTRA_CRATES_DIR"
  else
    die "EXTRA_CRATES_DIR is set but does not contain ${name}: ${EXTRA_CRATES_DIR}"
  fi
  extra_crate_source="local"
  extra_crate_path="$extra_crate"
elif [[ -d "${APPLET_SOURCE_DIR}/crates/${name}" ]]; then
  extra_crate="${APPLET_SOURCE_DIR}/crates/${name}"
  extra_crate_source="in-tree"
  extra_crate_path="crates/${name}"
else
  require_command git
  require_command tar
  fetch_dir="${PIPELINE_TMP}/${name}-fetch"
  extra_crate="${PIPELINE_TMP}/${name}"
  mkdir -p "$fetch_dir" "$extra_crate"
  git -C "$fetch_dir" init -q
  if ! GIT_TERMINAL_PROMPT=0 git -C "$fetch_dir" fetch \
    --quiet --depth 1 --filter=blob:none \
    "$TRUSTY_EXTRA_CRATE_REPO" "$TRUSTY_EXTRA_CRATE_REF"; then
    die "could not fetch ${name} ref '${TRUSTY_EXTRA_CRATE_REF}' from '${TRUSTY_EXTRA_CRATE_REPO}'"
  fi
  extra_crate_commit="$(git -C "$fetch_dir" rev-parse 'FETCH_HEAD^{commit}')"
  if [[ "$TRUSTY_EXTRA_CRATE_REF" =~ ^[[:xdigit:]]{40}([[:xdigit:]]{24})?$ ]]; then
    [[ "${extra_crate_commit,,}" == "${TRUSTY_EXTRA_CRATE_REF,,}" ]] ||
      die "${name} commit mismatch: requested ${TRUSTY_EXTRA_CRATE_REF}, fetched ${extra_crate_commit}"
  else
    log "warning: TRUSTY_EXTRA_CRATE_REF '${TRUSTY_EXTRA_CRATE_REF}' is not pinned to a full commit SHA; resolved commit will be recorded"
  fi
  if ! git -C "$fetch_dir" archive --format=tar "FETCH_HEAD:${TRUSTY_EXTRA_CRATE_SUBDIR}" | tar -xf - -C "$extra_crate"; then
    die "${name} subdirectory '${TRUSTY_EXTRA_CRATE_SUBDIR}' is missing at ref '${TRUSTY_EXTRA_CRATE_REF}'"
  fi
  extra_crate_source="git"
  extra_crate_repo="$TRUSTY_EXTRA_CRATE_REPO"
  extra_crate_ref="$TRUSTY_EXTRA_CRATE_REF"
  extra_crate_path="$TRUSTY_EXTRA_CRATE_SUBDIR"
fi
if [[ -n "$name" ]]; then
  [[ -n "$extra_crate" ]] || die "${name} source could not be resolved"
  [[ -f "${extra_crate}/rules.mk" ]] || die "${name} source at ${extra_crate_path} is missing rules.mk"
  rm -rf -- "${library_root:?}/${name}"
  mkdir -p "${library_root}/${name}"
  cp -R "${extra_crate}/." "${library_root}/${name}/"
  extra_crate_digest="${extra_crate_commit:+git:$extra_crate_commit}"
  [[ -n "$extra_crate_digest" ]] || extra_crate_digest="sha256:$(sha256_tree "$extra_crate")"
fi

EXTRA_CRATE_NAME="$name" EXTRA_CRATE_SOURCE="$extra_crate_source" EXTRA_CRATE_REPO="$extra_crate_repo" EXTRA_CRATE_REF="$extra_crate_ref" \
EXTRA_CRATE_COMMIT="$extra_crate_commit" EXTRA_CRATE_PATH="$extra_crate_path" EXTRA_CRATE_DIGEST="$extra_crate_digest" \
  python3 - "${PIPELINE_TMP}/extra_crate.source" <<'PYEOF'
import json
import os
import pathlib
import sys

metadata = {
    "name": os.environ["EXTRA_CRATE_NAME"],
    "source": os.environ["EXTRA_CRATE_SOURCE"],
    "repo": os.environ["EXTRA_CRATE_REPO"],
    "ref": os.environ["EXTRA_CRATE_REF"],
    "commit": os.environ["EXTRA_CRATE_COMMIT"],
    "path": os.environ["EXTRA_CRATE_PATH"],
    "digest": os.environ["EXTRA_CRATE_DIGEST"],
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(metadata, sort_keys=True) + "\n")
PYEOF

[[ -f "${APPLET_SOURCE_DIR}/trusty/app/${TRUSTY_APP_NAME}/rules.mk" ]] || die "Trusty applet rules are missing"
rm -rf -- "$app_root"
mkdir -p "$app_root"
cp -R "${APPLET_SOURCE_DIR}/trusty/app/${TRUSTY_APP_NAME}/." "$app_root/"
