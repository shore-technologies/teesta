#!/usr/bin/env bash
#
# Validation run on an AMD SEV-SNP host: launches a signed sev-snp output in
# the TEE of this host with `teesta launch`, and checks the evidence that the
# guest prints at three levels:
#
#   collection  the guest obtained a report through the kernel's interface
#   platform    AMD certificate chain, report signature, policy and freshness
#   image       the reported launch digest equals the signed LAUNCH_DIGEST
#
# It then checks that evidence which must not pass is rejected, and writes a
# result file. Nothing here falls back to emulation: on a host without
# SEV-SNP the run records a failed collection.
#
# Usage:
#   tests/hardware/snp-host.sh OUTPUT_DIR [verify options]
#
# OUTPUT_DIR is a signed sev-snp output directory. The verify options are
# passed to `teesta verify`; they name the signer of the build, for example
#   --certificate-identity ID --certificate-oidc-issuer ISSUER
# and, for a private Sigstore instance, --trusted-root FILE.
#
# Environment:
#   TEESTA       the teesta binary (default: teesta on PATH)
#   RESULT_DIR   where evidence, verdicts and result.json go
#                (default: tests/hardware/results/snp-host-<UTC time>)
#   OTHER_BUILD  another signed sev-snp output directory; the evidence of this
#                run must not verify against it (optional)
#   LAUNCH_ARGS  further options for `teesta launch`, for example
#                "--cbitpos 51 --memory 4096" (optional)
set -uo pipefail

usage() {
	sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

if [[ $# -lt 1 || "$1" == -h || "$1" == --help ]]; then
	usage
	[[ $# -ge 1 ]] && exit 0
	exit 2
fi
output_dir="$1"
shift
verify_options=("$@")

teesta="${TEESTA:-teesta}"
command -v "$teesta" >/dev/null || { printf 'snp-host: the teesta binary was not found; set TEESTA\n' >&2; exit 2; }
command -v jq >/dev/null || { printf 'snp-host: jq is required\n' >&2; exit 2; }
command -v python3 >/dev/null || { printf 'snp-host: python3 is required\n' >&2; exit 2; }
[[ -f "$output_dir/SHA256SUMS" && -f "$output_dir/launch.json" ]] ||
	{ printf 'snp-host: %s is not a sev-snp output directory\n' "$output_dir" >&2; exit 2; }
[[ -f "$output_dir/SHA256SUMS.sigstore.json" && -f "$output_dir/provenance.sigstore.json" ]] ||
	{ printf 'snp-host: %s is not signed; the image level needs a signed build\n' "$output_dir" >&2; exit 2; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
results="${RESULT_DIR:-${script_dir}/results/snp-host-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$results" || exit 2
results="$(cd "$results" && pwd)"
tools="$results/tools"

collection=not-run
platform=not-run
image=not-run
negatives=()
failed=0

note() {
	printf 'snp-host: %s\n' "$1"
}

# reject NAME TEXT COMMAND...: the command must exit with status 1 and print
# the text; anything else is a failed negative case.
reject() {
	local name="$1" text="$2" status=0
	shift 2
	"$@" > "$results/negative-$name.log" 2>&1 || status=$?
	if [[ "$status" -eq 1 ]] && grep -q -F -- "$text" "$results/negative-$name.log"; then
		negatives+=("$name:rejected")
		note "rejected as expected: $name"
	else
		negatives+=("$name:NOT-REJECTED")
		failed=1
		note "NOT rejected: $name (status $status, see negative-$name.log)"
	fi
}

nonce="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
other_nonce="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# --- collection: launch in the TEE of this host --------------------------------

# shellcheck disable=SC2086 # LAUNCH_ARGS holds several options
if "$teesta" launch "$output_dir" --tools-dir "$tools" --nonce "$nonce" \
	--evidence-out "$results/evidence.json" ${LAUNCH_ARGS:-} > "$results/console.log" 2> "$results/launch.log"; then
	collection=pass
	note "collection: pass (evidence in $results/evidence.json)"
else
	collection=fail
	failed=1
	note "collection: FAIL"
	cat "$results/launch.log" >&2
fi

# --- platform: AMD chain, signature, policy, freshness -------------------------

if [[ "$collection" == pass ]]; then
	if "$teesta" attest inspect "$results/evidence.json" --tools-dir "$tools" --nonce "$nonce" \
		--result "$results/platform-verdict.json" > "$results/inspect.log" 2>&1 &&
		[[ "$(jq -r '.rooted' "$results/platform-verdict.json")" == hardware ]]; then
		platform=pass
		note "platform: pass (signed with the $(jq -r '.keyType' "$results/platform-verdict.json"))"
	else
		platform=fail
		failed=1
		note "platform: FAIL"
		cat "$results/inspect.log" >&2
	fi
fi

# --- image: the launch digest of the signed build ------------------------------

if [[ "$platform" == pass ]]; then
	if "$teesta" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}" \
		--evidence "$results/evidence.json" --nonce "$nonce" --result "$results/verdict.json" > "$results/verify.log" 2>&1 &&
		jq -e '.result == "pass" and .rooted == "hardware" and
			(.measurements[] | select(.name == "LAUNCH_DIGEST") | .status == "match")' "$results/verdict.json" > /dev/null; then
		image=pass
		note "image: pass (LAUNCH_DIGEST matches the signed build)"
	else
		image=fail
		failed=1
		note "image: FAIL; a mismatch means that the firmware pin or the measure stage of the build is wrong"
		cat "$results/verify.log" >&2
	fi
fi

# --- evidence that must not pass ------------------------------------------------

if [[ "$image" == pass ]]; then
	verify=("$teesta" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}")
	reject replayed-evidence "freshness: fail" \
		"${verify[@]}" --evidence "$results/evidence.json" --nonce "$other_nonce"
	python3 - "$results/evidence.json" "$results/modified-evidence.json" <<'PYEOF'
import base64
import json
import sys

evidence = json.load(open(sys.argv[1]))
report = bytearray(base64.b64decode(evidence["report"]))
report[0x90] ^= 0x01  # first byte of the launch measurement
evidence["report"] = base64.b64encode(bytes(report)).decode()
json.dump(evidence, open(sys.argv[2], "w"))
PYEOF
	reject modified-report "report-signature: fail" \
		"${verify[@]}" --evidence "$results/modified-evidence.json" --nonce "$nonce"
	reject unbound-key-hash "key-binding: fail" \
		"${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" \
		--key-hash "$(printf 'a key that the guest did not bind' | sha256sum | cut -d ' ' -f 1)"
	# The same image outside the TEE, with the emulator: its evidence must not
	# pass as hardware evidence, and hardware evidence must not pass under the
	# emulator's test-only root.
	if "$teesta" emulate "$output_dir" --tools-dir "$tools" --nonce "$nonce" \
		--evidence-out "$results/emulated-evidence.json" > "$results/emulated-console.log" 2> "$results/emulate.log"; then
		reject emulated-evidence-as-hardware-evidence "vendor-chain: fail" \
			"${verify[@]}" --evidence "$results/emulated-evidence.json" --nonce "$nonce"
		reject hardware-evidence-under-an-emulation-root "vendor-chain: fail" \
			"${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" --emulation-root "$tools/emulation/sev-snp/root.pem"
	else
		negatives+=("emulated-evidence-as-hardware-evidence:not-run")
		note "the emulator did not run on this host; its negative cases were not run (see emulate.log)"
	fi
	if [[ -n "${OTHER_BUILD:-}" ]]; then
		reject evidence-of-another-build "measurement LAUNCH_DIGEST: mismatch" \
			"$teesta" verify "$OTHER_BUILD" --tools-dir "$tools" "${verify_options[@]}" --evidence "$results/evidence.json" --nonce "$nonce"
	fi
fi

# --- result file ----------------------------------------------------------------

key_type=""
tcb="{}"
if [[ -f "$results/platform-verdict.json" ]]; then
	key_type="$(jq -r '.keyType // ""' "$results/platform-verdict.json")"
	tcb="$(jq -c '.tcb // {}' "$results/platform-verdict.json")"
fi
jq -n \
	--arg host snp-host --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg version "$("$teesta" version 2>/dev/null)" --arg output "$output_dir" \
	--arg cpu "$(grep -m 1 'model name' /proc/cpuinfo 2>/dev/null | cut -d : -f 2- | sed 's/^ *//')" \
	--arg kernel "$(uname -r)" --arg qemu "$(qemu-system-x86_64 --version 2>/dev/null | head -n 1)" \
	--arg collection "$collection" --arg platform "$platform" --arg image "$image" \
	--arg keyType "$key_type" --argjson tcb "$tcb" \
	--arg expected "$(jq -r '.measurements.LAUNCH_DIGEST.value // ""' "$output_dir/measurements.json")" \
	--arg negatives "${negatives[*]:-}" --arg results "$results" \
	'{
		host: $host, started: $started, finished: $finished, teesta: $version, output: $output,
		environment: {cpu: $cpu, kernel: $kernel, qemu: $qemu},
		levels: {collection: $collection, platform: $platform, image: $image},
		keyType: $keyType, tcb: $tcb, expectedLaunchDigest: $expected,
		negativeCases: ($negatives | split(" ") | map(select(length > 0) | split(":") | {name: .[0], outcome: .[1]})),
		files: {
			console: ($results + "/console.log"), evidence: ($results + "/evidence.json"),
			platformVerdict: ($results + "/platform-verdict.json"), verdict: ($results + "/verdict.json")
		}
	}' > "$results/result.json" || exit 2

note "result: collection $collection, platform $platform, image $image ($results/result.json)"
exit "$failed"
