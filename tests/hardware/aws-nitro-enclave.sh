#!/usr/bin/env bash
#
# Validation run of a nitro output on AWS Nitro Enclaves: runs enclave.eif on
# an enclave-enabled parent instance, hands the request to the enclave over
# vsock, and checks the attestation document that comes back at three levels:
#
#   collection  the enclave obtained a document from the Nitro Secure Module
#   platform    certificate chain to the AWS Nitro Enclaves root, signature,
#               policy and freshness (`teesta attest inspect`)
#   image       PCR0, PCR1 and PCR2 equal the values of the signed build
#               (`teesta verify`)
#
# It then checks that evidence which must not pass is rejected, including the
# document of the same image run in debug mode, removes every cloud resource
# that it created, and writes a result file.
#
# THIS CREATES BILLABLE CLOUD RESOURCES: two m5.xlarge instances, one after
# the other, for a few minutes each. It runs only with AWS_PROFILE, AWS_REGION
# and TEESTA_CLOUD_CONFIRM set; see scripts/cloud/aws.sh.
#
# Usage:
#   tests/hardware/aws-nitro-enclave.sh OUTPUT_DIR [verify options]
#
# OUTPUT_DIR is a signed nitro output directory, built without a payload so
# that the enclave only runs the guest tool. The verify options are passed to
# `teesta verify`; they name the signer of the build.
#
# Environment:
#   TEESTA        the teesta binary of this machine (default: teesta on PATH)
#   TEESTA_LINUX  the static linux/amd64 teesta binary for the parent instance
#                 (default: TEESTA, when this machine is linux/amd64)
#   RESULT_DIR    where console, evidence, verdicts and result.json go
#   SKIP_DEBUG=1  leave out the debug-mode run and its instance
#   OTHER_BUILD   another signed nitro output directory; the evidence of this
#                 run must not verify against it (optional)
set -uo pipefail

usage() {
  sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

if [[ $# -lt 1 || "$1" == -h || "$1" == --help ]]; then
  usage
  [[ "${1:-}" == -h || "${1:-}" == --help ]] && exit 0
  exit 2
fi
output_dir="$1"
shift
verify_options=("$@")

HARDWARE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/hardware/lib.sh
source "${HARDWARE_DIR}/lib.sh"
TEESTA="${TEESTA:-teesta}"
HARDWARE_RUN=aws-nitro-enclave
hardware_require "$TEESTA" jq python3
[[ -f "$output_dir/SHA256SUMS" && -f "$output_dir/enclave.eif" ]] ||
  { printf 'aws-nitro-enclave: %s is not a nitro output directory\n' "$output_dir" >&2; exit 2; }
[[ -f "$output_dir/SHA256SUMS.sigstore.json" && -f "$output_dir/provenance.sigstore.json" ]] ||
  { printf 'aws-nitro-enclave: %s is not signed; the image level needs a signed build\n' "$output_dir" >&2; exit 2; }
teesta_linux="${TEESTA_LINUX:-$(command -v "$TEESTA")}"
[[ "$(head -c 4 "$teesta_linux" | od -An -tx1 | tr -d ' \n')" == 7f454c46 ]] ||
  { printf 'aws-nitro-enclave: %s is not a Linux binary; set TEESTA_LINUX to the teesta-linux-amd64 release asset\n' "$teesta_linux" >&2; exit 2; }
aws_script="${HARDWARE_DIR}/../../scripts/cloud/aws.sh"

hardware_begin aws-nitro-enclave
results="$HARDWARE_RESULTS"
tools="$results/tools"
nonce="$(hardware_nonce)"
other_nonce="$(hardware_nonce)"

# --- collection: the enclave on a parent instance ---------------------------------

if bash "$aws_script" enclave "$output_dir" "$teesta_linux" "$nonce" "$results/console.log" 2> "$results/cloud.log" &&
  hardware_extract_evidence "$results/console.log" "$results/evidence.json" 2>> "$results/cloud.log"; then
  hardware_level collection pass "evidence in $results/evidence.json"
else
  hardware_level collection fail "see $results/cloud.log and $results/console.log"
  cat "$results/cloud.log" >&2
fi

# --- platform ---------------------------------------------------------------------

if [[ "$HARDWARE_COLLECTION" == pass ]]; then
  if "$TEESTA" attest inspect "$results/evidence.json" --tools-dir "$tools" --nonce "$nonce" \
    --result "$results/platform-verdict.json" > "$results/inspect.log" 2>&1 &&
    [[ "$(jq -r '.rooted' "$results/platform-verdict.json")" == hardware && "$(jq -r '.tee' "$results/platform-verdict.json")" == nitro ]]; then
    hardware_level platform pass
  else
    hardware_level platform fail
    cat "$results/inspect.log" >&2
  fi
fi

# --- image ------------------------------------------------------------------------

verify=("$TEESTA" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}")
if [[ "$HARDWARE_PLATFORM" == pass ]]; then
  if "${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" --result "$results/verdict.json" > "$results/verify.log" 2>&1 &&
    jq -e '.result == "pass" and .rooted == "hardware" and
      ([.measurements[] | select(.name == "PCR0" or .name == "PCR1" or .name == "PCR2") | .status] == ["match", "match", "match"])' \
      "$results/verdict.json" > /dev/null; then
    hardware_level image pass "PCR0, PCR1 and PCR2 match the signed build"
  else
    hardware_level image fail
    cat "$results/verify.log" >&2
  fi
fi

# --- evidence that must not pass -----------------------------------------------

if [[ "$HARDWARE_IMAGE" == pass ]]; then
  hardware_reject replayed-evidence "freshness: fail" \
    "${verify[@]}" --evidence "$results/evidence.json" --nonce "$other_nonce"
  hardware_modify_evidence "$results/evidence.json" "$results/modified-evidence.json"
  hardware_reject modified-document ": fail" \
    "${verify[@]}" --evidence "$results/modified-evidence.json" --nonce "$nonce"
  hardware_reject unbound-key-hash "key-binding: fail" \
    "${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" \
    --key-hash "$(printf 'a key that the enclave did not bind' | sha256sum | cut -d ' ' -f 1)"
  if [[ -n "${OTHER_BUILD:-}" ]]; then
    hardware_reject evidence-of-another-build "mismatch" \
      "$TEESTA" verify "$OTHER_BUILD" --tools-dir "$tools" "${verify_options[@]}" --evidence "$results/evidence.json" --nonce "$nonce"
  fi
  # The same image in debug mode: its document states PCRs of zeros.
  if [[ "${SKIP_DEBUG:-}" != 1 ]]; then
    if ENCLAVE_DEBUG=1 bash "$aws_script" enclave "$output_dir" "$teesta_linux" "$nonce" "$results/debug-console.log" 2> "$results/debug-cloud.log" &&
      hardware_extract_evidence "$results/debug-console.log" "$results/debug-evidence.json" 2>> "$results/debug-cloud.log"; then
      hardware_reject debug-mode-enclave "appraisal-policy: fail" \
        "${verify[@]}" --evidence "$results/debug-evidence.json" --nonce "$nonce"
    else
      HARDWARE_NEGATIVES+=("debug-mode-enclave:NOT-RUN")
      HARDWARE_FAILED=1
      hardware_note "the debug-mode run produced no evidence; see $results/debug-cloud.log"
    fi
  fi
fi

hardware_result "AWS Nitro Enclaves" "$output_dir"
exit "$HARDWARE_FAILED"
