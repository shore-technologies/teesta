#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

# Only a loadable app is signed, and only when its description names a key.
if [[ "$APP_MODE" != "loadable" || "${TRUSTY_SIGNING_KIND:-}" == "none" ]]; then
  exit 0
fi

require_value BUILD_SIGNING_KEYS_DIR
require_value TRUSTY_SIGNING_KEY_ID
keys_dir="$BUILD_SIGNING_KEYS_DIR"
private_key="${keys_dir}/privateKey${TRUSTY_SIGNING_KEY_ID}.der"
public_key="${keys_dir}/publicKey${TRUSTY_SIGNING_KEY_ID}.der"
mkdir -p "$keys_dir"
chmod 0700 "$keys_dir"

case "${TRUSTY_SIGNING_KIND:-}" in
  caller)
    # The key pair of the applet, under the names that the build expects.
    for key in "$TRUSTY_SIGNING_PRIVATE_KEY" "$TRUSTY_SIGNING_PUBLIC_KEY"; do
      [[ -f "${APPLET_SOURCE_DIR}/${key}" ]] || die "signing key not found in the applet: ${key}"
    done
    cp "${APPLET_SOURCE_DIR}/${TRUSTY_SIGNING_PRIVATE_KEY}" "$private_key"
    cp "${APPLET_SOURCE_DIR}/${TRUSTY_SIGNING_PUBLIC_KEY}" "$public_key"
    ;;
  nxp-development)
    # NXP's published development key pair, pinned by the target file.
    require_value NXP_KEY_URL
    require_value NXP_PRIVATE_KEY_SHA256
    require_value NXP_PUBLIC_KEY_SHA256
    require_command curl
    curl -fsSL --retry 3 "${NXP_KEY_URL}/privateKey0.der" -o "$private_key"
    curl -fsSL --retry 3 "${NXP_KEY_URL}/publicKey0.der" -o "$public_key"
    verify_sha256 "$private_key" "$NXP_PRIVATE_KEY_SHA256" "NXP privateKey0.der"
    verify_sha256 "$public_key" "$NXP_PUBLIC_KEY_SHA256" "NXP publicKey0.der"
    ;;
  *) die "the description of the app names no signing key" ;;
esac

chmod 0600 "$private_key"
