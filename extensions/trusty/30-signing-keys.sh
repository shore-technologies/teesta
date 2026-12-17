#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

if [[ "$APP_MODE" != "loadable" ]]; then
  exit 0
fi

keys_dir="$BUILD_SIGNING_KEYS_DIR"
mkdir -p "$keys_dir"
if [[ -n "${SIGNING_KEYS_DIR:-}" ]]; then
  for key in privateKey0.der publicKey0.der; do
    [[ -f "${SIGNING_KEYS_DIR}/${key}" ]] || die "signing key not found: ${SIGNING_KEYS_DIR}/${key}"
    cp "${SIGNING_KEYS_DIR}/${key}" "${keys_dir}/${key}"
  done
else
  require_value NXP_KEY_URL
  require_value NXP_PRIVATE_KEY_SHA256
  require_value NXP_PUBLIC_KEY_SHA256
  require_command curl
  curl -fsSL --retry 3 "${NXP_KEY_URL}/privateKey0.der" -o "${keys_dir}/privateKey0.der"
  curl -fsSL --retry 3 "${NXP_KEY_URL}/publicKey0.der" -o "${keys_dir}/publicKey0.der"
fi

if [[ -n "${NXP_PRIVATE_KEY_SHA256:-}" ]]; then
  verify_sha256 "${keys_dir}/privateKey0.der" "$NXP_PRIVATE_KEY_SHA256" "NXP privateKey0.der"
fi
if [[ -n "${NXP_PUBLIC_KEY_SHA256:-}" ]]; then
  verify_sha256 "${keys_dir}/publicKey0.der" "$NXP_PUBLIC_KEY_SHA256" "NXP publicKey0.der"
fi

chmod 0600 "${keys_dir}/privateKey0.der"
export BUILD_SIGNING_KEYS_DIR="$keys_dir"
