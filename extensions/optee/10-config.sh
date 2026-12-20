#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

# The description of the project, checked before anything is built.
require_command python3
config="${PIPELINE_TMP}/optee-config.json"
python3 "${script_dir}/config.py" load "$PAYLOAD_SOURCE" "$OPTEE_CONFIG" "$config"
record_input payload dir "${PAYLOAD_REF:-project}" "sha256:$(sha256_tree "$PAYLOAD_SOURCE")"

# The key that signs the trusted applications. OP-TEE OS is built with its
# public half only; the private key of the caller is read where it lies, in
# the payload, and is copied nowhere.
public_key="${PIPELINE_TMP}/ta-public-key.pem"
case "$(python3 "${script_dir}/config.py" get "$config" signing-kind)" in
  caller)
    require_command openssl
    private_key="$(python3 "${script_dir}/config.py" get "$config" signing-private-key)"
    openssl rsa -in "${PAYLOAD_SOURCE}/${private_key}" -passin pass: -pubout -out "$public_key" 2>/dev/null ||
      die "signing in ${OPTEE_CONFIG}: ${private_key} is not a PEM RSA private key without a passphrase"
    log "the trusted applications are signed with ${private_key} of the payload"
    ;;
  optee-development)
    log "WARNING: the trusted applications are signed with OP-TEE's development key, which is public: its signature says nothing about who built an application; do not ship this build"
    ;;
  *) die "${OPTEE_CONFIG} names no signing key" ;;
esac
