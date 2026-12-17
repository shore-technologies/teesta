#!/usr/bin/env bash
#
# Validation run of one service of a cvm output on the cloud that offers it:
# registers the disk, launches an instance with a request disk, reads the
# evidence from its serial console and checks it at up to three levels:
#
#   collection  the guest obtained evidence through the interface of the service
#   platform    certificate chain, signature, policy and freshness verify
#               against the vendor's roots (`teesta attest inspect`)
#   image       the registers that the service reports equal the values that
#               the signed build recorded for it (`teesta verify --service`)
#
# A service whose evidence does not cover the image (image link "none") has
# no image level: the run then checks that `teesta verify --service` refuses.
# It also checks that evidence which must not pass is rejected, removes every
# cloud resource that it created, and writes a result file.
#
# THIS CREATES BILLABLE CLOUD RESOURCES. It runs only with the account, the
# region and the confirmation that the provider script asks for; see
# scripts/cloud/aws.sh, scripts/cloud/gcp.sh and scripts/cloud/azure.sh.
#
# Usage:
#   tests/hardware/cloud-service.sh SERVICE OUTPUT_DIR [verify options]
#
# OUTPUT_DIR is a signed cvm output directory. The verify options are passed
# to `teesta verify`; they name the signer of the build, for example
#   --certificate-identity ID --certificate-oidc-issuer ISSUER
#
# Environment:
#   TEESTA       the teesta binary (default: teesta on PATH)
#   RESULT_DIR   where console, evidence, verdicts and result.json go
#                (default: tests/hardware/results/<service>-<UTC time>)
#   and what the provider script takes: for AWS, AWS_PROFILE, AWS_REGION and
#   SUBNET_ID; for Google Cloud, GCP_PROJECT and GCP_ZONE; for Azure,
#   AZURE_SUBSCRIPTION and AZURE_LOCATION; for all of them,
#   TEESTA_CLOUD_CONFIRM and INSTANCE_TYPE.
set -uo pipefail

usage() {
  sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

if [[ $# -lt 2 || "$1" == -h || "$1" == --help ]]; then
  usage
  [[ "${1:-}" == -h || "${1:-}" == --help ]] && exit 0
  exit 2
fi
service="$1"
output_dir="$2"
shift 2
verify_options=("$@")

HARDWARE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/hardware/lib.sh
source "${HARDWARE_DIR}/lib.sh"
TEESTA="${TEESTA:-teesta}"
HARDWARE_RUN="$service"
hardware_require "$TEESTA" jq python3
[[ -f "$output_dir/SHA256SUMS" && -f "$output_dir/services.json" ]] ||
  { printf '%s: %s is not an output directory with service profiles\n' "$service" "$output_dir" >&2; exit 2; }
profile="$(jq -c --arg service "$service" '.services[$service] // empty' "$output_dir/services.json")"
[[ -n "$profile" ]] ||
  { printf '%s: the output has no such service; its services are: %s\n' "$service" "$(jq -r '.services | keys | join(", ")' "$output_dir/services.json")" >&2; exit 2; }
provider="$(jq -r '.provider' <<< "$profile")"
evidence_type="$(jq -r '.evidence' <<< "$profile")"
hardware="$(jq -r '.hardware // ""' <<< "$profile")"
image_link="$(jq -r '.imageLink' <<< "$profile")"
provider_script="${HARDWARE_DIR}/../../scripts/cloud/${provider}.sh"
[[ -f "$provider_script" ]] ||
  { printf '%s: there is no script for the provider %s yet (scripts/cloud/%s.sh)\n' "$service" "$provider" "$provider" >&2; exit 2; }
if [[ "$image_link" != none ]]; then
  [[ -f "$output_dir/SHA256SUMS.sigstore.json" && -f "$output_dir/provenance.sigstore.json" ]] ||
    { printf '%s: %s is not signed; the image level needs a signed build\n' "$service" "$output_dir" >&2; exit 2; }
fi

hardware_begin "$service"
results="$HARDWARE_RESULTS"
tools="$results/tools"
nonce="$(hardware_nonce)"
other_nonce="$(hardware_nonce)"

# --- collection: an instance of the service, with a request for its evidence --

"$TEESTA" attest request --nonce "$nonce" --tee "$evidence_type" --out "$results/request.img" > /dev/null ||
  { hardware_note "could not write the request disk"; exit 2; }
if bash "$provider_script" run "$output_dir" "$service" "$results/request.img" "$results/console.log" 2> "$results/cloud.log" &&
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
    [[ "$(jq -r '.rooted' "$results/platform-verdict.json")" == hardware && "$(jq -r '.tee' "$results/platform-verdict.json")" == "$evidence_type" ]]; then
    hardware_level platform pass "$(jq -r '.keyType' "$results/platform-verdict.json")"
  else
    hardware_level platform fail
    cat "$results/inspect.log" >&2
  fi
fi

# --- image ------------------------------------------------------------------------

verify=("$TEESTA" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}" --service "$service")
if [[ "$HARDWARE_PLATFORM" == pass ]]; then
  if [[ "$image_link" == none ]]; then
    hardware_level image not-applicable "the evidence of $service does not cover the image"
    hardware_reject image-verdict-for-a-service-without-an-image-link "image-link: fail" \
      "${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce"
  elif "${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" --result "$results/verdict.json" > "$results/verify.log" 2>&1 &&
    jq -e '.result == "pass" and .rooted == "hardware" and ([.measurements[] | select(.status == "match")] | length) > 0' "$results/verdict.json" > /dev/null; then
    # What the verdict left uncompared is part of the result: on Azure that is
    # the measurement of the paravisor, which runs the virtual TPM.
    hardware_level image pass "$(jq -r '
      ([.measurements[] | select(.status == "match") | .name] | join(", ")) + " match the signed build" +
      ([.measurements[] | select(.status == "not-compared") | .name] | if length > 0 then "; not compared: " + join(", ") else "" end)' "$results/verdict.json")"
  else
    hardware_level image fail "a mismatch means that the measure stage of the build does not predict what this service reports"
    cat "$results/verify.log" >&2
  fi
fi

# --- evidence that must not pass -----------------------------------------------

if [[ "$HARDWARE_PLATFORM" == pass ]]; then
  hardware_reject replayed-evidence "freshness: fail" \
    "$TEESTA" attest inspect "$results/evidence.json" --tools-dir "$tools" --nonce "$other_nonce"
  hardware_modify_evidence "$results/evidence.json" "$results/modified-evidence.json"
  hardware_reject modified-report ": fail" \
    "$TEESTA" attest inspect "$results/modified-evidence.json" --tools-dir "$tools" --nonce "$nonce"
  # The evidence of this service is not evidence of another profile.
  while read -r other; do
    hardware_reject "evidence-presented-for-${other}" ": fail" \
      "$TEESTA" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}" --service "$other" \
      --evidence "$results/evidence.json" --nonce "$nonce"
  done < <(jq -r --arg service "$service" --arg evidence "$evidence_type" --arg hardware "$hardware" \
    '.services | to_entries[] | select(.key != $service and (.value.evidence != $evidence or (.value.hardware // "") != $hardware)) | .key' "$output_dir/services.json")
fi
if [[ "$HARDWARE_IMAGE" == pass && -n "${OTHER_BUILD:-}" ]]; then
  hardware_reject evidence-of-another-build "mismatch" \
    "$TEESTA" verify "$OTHER_BUILD" --tools-dir "$tools" "${verify_options[@]}" --service "$service" \
    --evidence "$results/evidence.json" --nonce "$nonce"
fi

hardware_result "$provider" "$output_dir" service "$service" evidence "$evidence_type" imageLink "$image_link"
exit "$HARDWARE_FAILED"
