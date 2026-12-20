#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/component.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/component.sh"

out="${CACHE_DIR}/out"
src="${CACHE_DIR}/src"
config="${PIPELINE_TMP}/optee-config.json"
require_command make

# The client library and tee-supplicant of the normal world. TEEACL needs
# libuuid for arm64, and nothing here uses it.
stamp="optee-client=${OPTEE_CLIENT_REPO}@${OPTEE_CLIENT_COMMIT} config=1"
record_input optee-client git "$OPTEE_CLIENT_REPO" "git:${OPTEE_CLIENT_COMMIT}"
if ! component_cached optee-client "$stamp" optee-client/usr/sbin/tee-supplicant optee-client/usr/include/tee_client_api.h; then
  log "building the OP-TEE client ${OPTEE_CLIENT_COMMIT}"
  fetch_component optee_client "$OPTEE_CLIENT_REPO" "$OPTEE_CLIENT_COMMIT"
  build="${src}/optee_client-build"
  rm -rf -- "$build" "${out}/optee-client"
  make -C "${src}/optee_client" -j"$(nproc)" O="$build" CROSS_COMPILE="$CROSS_COMPILE" WITH_TEEACL=0
  mkdir -p "${out}/optee-client"
  cp -R "${build}/export/usr" "${out}/optee-client/usr"
  component_done optee-client "$stamp"
fi

# The directories of the project, with their paths in the payload: a program
# finds the header of its application beside it. The payload is read-only and
# stays as it is; the key of the caller is in none of these directories.
project="${PIPELINE_TMP}/project"
for list in tas host; do
  while IFS= read -r directory; do
    [[ -n "$directory" ]] || continue
    mkdir -p "${project}/${directory}"
    cp -R "${PAYLOAD_SOURCE}/${directory}/." "${project}/${directory}/"
  done < <(python3 "${script_dir}/config.py" list "$config" "$list")
done

# The build variables of the project, for the make of every directory.
while IFS= read -r variable; do
  [[ -n "$variable" ]] || continue
  export "${variable?}"
done < <(python3 "${script_dir}/config.py" env "$config")

key_args=()
if [[ "$(python3 "${script_dir}/config.py" get "$config" signing-kind)" == "caller" ]]; then
  key_args=(TA_SIGN_KEY="${PAYLOAD_SOURCE}/$(python3 "${script_dir}/config.py" get "$config" signing-private-key)")
fi

# Each trusted application is built with the development kit of the OP-TEE OS
# of this build and signed with the key of the project. Its Makefile names
# the UUID, and the development kit writes <uuid>.ta.
uuid_pattern='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
: > "${PIPELINE_TMP}/tas.tsv"
number=0
while IFS= read -r directory; do
  [[ -n "$directory" ]] || continue
  number=$((number + 1))
  build="${PIPELINE_TMP}/ta-build/${number}"
  log "building the trusted application ${directory}"
  make -C "${project}/${directory}" -j"$(nproc)" O="$build" CROSS_COMPILE="$CROSS_COMPILE" \
    TA_DEV_KIT_DIR="${out}/optee-os/ta-dev-kit" "${key_args[@]}"
  shopt -s nullglob
  files=("$build"/*.ta)
  shopt -u nullglob
  ((${#files[@]} == 1)) ||
    die "the Makefile of ${directory} wrote ${#files[@]} .ta files; a directory of tas builds one trusted application"
  uuid="$(basename "${files[0]}" .ta)"
  [[ "$uuid" =~ $uuid_pattern ]] || die "the trusted application of ${directory} is not named by a UUID: ${uuid}.ta"
  if cut -f1 "${PIPELINE_TMP}/tas.tsv" | grep -qx "$uuid"; then
    die "two trusted applications of the project have the UUID ${uuid}"
  fi
  install -m 0644 "${files[0]}" "${OUTPUT_DIR}/${uuid}.ta"
  record_extra_file "${uuid}.ta"
  printf '%s\t%s\n' "$uuid" "$directory" >> "${PIPELINE_TMP}/tas.tsv"
done < <(python3 "${script_dir}/config.py" list "$config" tas)

# The normal-world programs link against the client library of this build.
# Every executable that the Makefile of a directory leaves in it is a program
# of the image.
programs="${PIPELINE_TMP}/programs"
mkdir -p "$programs"
while IFS= read -r directory; do
  [[ -n "$directory" ]] || continue
  log "building the normal-world program ${directory}"
  make -C "${project}/${directory}" -j"$(nproc)" --no-builtin-variables CROSS_COMPILE="$CROSS_COMPILE" \
    CC="${CROSS_COMPILE}gcc" TEEC_EXPORT="${out}/optee-client/usr"
  found=0
  while IFS= read -r -d '' file; do
    [[ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || continue
    [[ ! -e "${programs}/$(basename "$file")" ]] || die "two directories of host build a program named $(basename "$file")"
    install -m 0755 "$file" "${programs}/$(basename "$file")"
    found=1
  done < <(find "${project}/${directory}" -maxdepth 1 -type f -perm -u+x -print0 | LC_ALL=C sort -z)
  [[ "$found" == 1 ]] || die "the Makefile of ${directory} left no executable program in the directory"
done < <(python3 "${script_dir}/config.py" list "$config" host)
