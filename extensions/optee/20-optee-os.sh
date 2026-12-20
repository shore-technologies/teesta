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
public_key="${PIPELINE_TMP}/ta-public-key.pem"
signing_kind="$(python3 "${script_dir}/config.py" get "$config" signing-kind)"
require_command openssl

# public_key_digest FILE: the SHA-256 of the key as DER SubjectPublicKeyInfo.
public_key_digest() {
  openssl rsa -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1
}

# OP-TEE OS verifies a trusted application against the one public key that it
# was built with, so the key is part of what the cached build was made from.
# The configuration revision is too: a cached build with other options is
# built again.
key_stamp="optee-development"
if [[ "$signing_kind" == "caller" ]]; then
  key_stamp="sha256:$(public_key_digest "$public_key")"
fi
stamp="$(printf 'optee-os=%s@%s\nta-public-key=%s\nconfig=1' "$OPTEE_OS_REPO" "$OPTEE_OS_COMMIT" "$key_stamp")"
record_input optee-os git "$OPTEE_OS_REPO" "git:${OPTEE_OS_COMMIT}"
printf '%s\n' "$stamp" > "${PIPELINE_TMP}/optee-os.stamp"

# tee-pageable_v2.bin is empty in a build without the pager.
if [[ ! -f "${out}/optee-os/tee-pageable_v2.bin" ]] ||
  ! component_cached optee-os "$stamp" optee-os/tee-header_v2.bin optee-os/tee-pager_v2.bin \
    optee-os/ta-dev-kit/mk/ta_dev_kit.mk optee-os/ta-dev-kit/keys/default_ta.pem; then
  require_command make
  log "building OP-TEE OS ${OPTEE_OS_COMMIT}"
  fetch_component optee_os "$OPTEE_OS_REPO" "$OPTEE_OS_COMMIT"
  build="${src}/optee_os-build"
  rm -rf -- "$build" "${out}/optee-os"
  key_args=()
  if [[ "$signing_kind" == "caller" ]]; then
    # TA_PUBLIC_KEY is the key that OP-TEE OS embeds. TA_SIGN_KEY keeps its
    # default, the development key, which signs the applications of the
    # OP-TEE OS tree: this OS does not load them.
    install -m 0644 "$public_key" "${build}.ta-public-key.pem"
    key_args=(TA_PUBLIC_KEY="${build}.ta-public-key.pem")
  fi
  # A 64-bit core with 64-bit trusted applications only: the 32-bit Arm
  # toolchain is not needed. GICv3 as in TF-A's build and the runner. The
  # build time that the core states is the time of the commit.
  SOURCE_DATE_EPOCH="$(git -C "${src}/optee_os" log -1 --format=%ct)" \
    make -C "${src}/optee_os" -j"$(nproc)" O="$build" \
    PLATFORM=vexpress-qemu_armv8a CFG_ARM64_core=y CFG_USER_TA_TARGETS=ta_arm64 \
    CROSS_COMPILE="$CROSS_COMPILE" CROSS_COMPILE64="$CROSS_COMPILE" \
    CROSS_COMPILE_core="$CROSS_COMPILE" CROSS_COMPILE_ta_arm64="$CROSS_COMPILE" \
    CFG_ARM_GICV3=y CFG_TEE_CORE_LOG_LEVEL=2 DEBUG=0 "${key_args[@]}" all
  for file in tee-header_v2.bin tee-pager_v2.bin tee-pageable_v2.bin; do
    install -D -m 0644 "${build}/core/${file}" "${out}/optee-os/${file}"
  done
  cp -RL "${build}/export-ta_arm64" "${out}/optee-os/ta-dev-kit"
  rm -f -- "${build}.ta-public-key.pem"
  component_done optee-os "$stamp"
fi

# The development key is a file of the OP-TEE OS tree; the development kit
# carries it for the applications that name no other key.
reference="public half of $(python3 "${script_dir}/config.py" get "$config" signing-private-key)"
if [[ "$signing_kind" == "optee-development" ]]; then
  openssl rsa -in "${out}/optee-os/ta-dev-kit/keys/default_ta.pem" -pubout -out "$public_key" 2>/dev/null ||
    die "the development key of OP-TEE OS is not a PEM RSA key: keys/default_ta.pem"
  reference="keys/default_ta.pem of OP-TEE OS, the public development key"
fi
record_input ta-signing-public-key file "$reference" "sha256:$(public_key_digest "$public_key")"
