#!/usr/bin/env bash
#
# Validation run on an Intel TDX host: launches a signed tdx output as a TD of
# this host with `teesta launch`, and checks the evidence that the guest
# prints at three levels:
#
#   collection  the guest obtained a quote through the kernel's interface and
#               the quote generation service of the host
#   platform    Intel PCK certificate chain, quote signature, TCB status,
#               policy and freshness
#   image       the reported MRTD, RTMR1 and RTMR2 equal the signed values
#
# It then checks that evidence which must not pass is rejected, and writes a
# result file. Nothing here falls back to emulation: on a host without TDX the
# run records a failed collection. tests/hardware/README.md lists what the
# host needs.
#
# Usage:
#   tests/hardware/tdx-host.sh OUTPUT_DIR [verify options]
#
# OUTPUT_DIR is a signed tdx output directory. The verify options are
# passed to `teesta verify`; they name the signer of the build, for example
#   --certificate-identity ID --certificate-oidc-issuer ISSUER
# and, for a private Sigstore instance, --trusted-root FILE.
#
# Environment:
#   TEESTA       the teesta binary (default: teesta on PATH)
#   RESULT_DIR   where evidence, verdicts and result.json go
#                (default: tests/hardware/results/tdx-host-<UTC time>)
#   OTHER_BUILD  another signed tdx output directory; the evidence of this
#                run must not verify against it (optional)
#   LAUNCH_ARGS  further options for `teesta launch`, for example
#                "--quote-generation vsock:2:4050 --memory 4096" (optional)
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
command -v "$teesta" >/dev/null || { printf 'tdx-host: the teesta binary was not found; set TEESTA\n' >&2; exit 2; }
command -v jq >/dev/null || { printf 'tdx-host: jq is required\n' >&2; exit 2; }
command -v python3 >/dev/null || { printf 'tdx-host: python3 is required\n' >&2; exit 2; }
[[ -f "$output_dir/SHA256SUMS" && -f "$output_dir/launch.json" && "$(jq -r '.tee' "$output_dir/launch.json" 2>/dev/null)" == tdx ]] ||
	{ printf 'tdx-host: %s is not a tdx output directory\n' "$output_dir" >&2; exit 2; }
[[ -f "$output_dir/SHA256SUMS.sigstore.json" && -f "$output_dir/provenance.sigstore.json" ]] ||
	{ printf 'tdx-host: %s is not signed; the image level needs a signed build\n' "$output_dir" >&2; exit 2; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
results="${RESULT_DIR:-${script_dir}/results/tdx-host-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$results" || exit 2
results="$(cd "$results" && pwd)"
tools="$results/tools"

collection=not-run
platform=not-run
image=not-run
negatives=()
failed=0

note() {
	printf 'tdx-host: %s\n' "$1"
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

# --- platform: Intel chain, signature, TCB status, policy, freshness -----------

if [[ "$collection" == pass ]]; then
	if "$teesta" attest inspect "$results/evidence.json" --tools-dir "$tools" --nonce "$nonce" \
		--result "$results/platform-verdict.json" > "$results/inspect.log" 2>&1 &&
		[[ "$(jq -r '.rooted' "$results/platform-verdict.json")" == hardware ]]; then
		platform=pass
		note "platform: pass ($(jq -r '[.links[] | select(.name == "tcb-status") | .status + ": " + (.detail // "")] | first // "no TCB status link"' "$results/platform-verdict.json"))"
	else
		platform=fail
		failed=1
		note "platform: FAIL"
		cat "$results/inspect.log" >&2
	fi
fi

# --- image: the measurements of the signed build --------------------------------

if [[ "$platform" == pass ]]; then
	if "$teesta" verify "$output_dir" --tools-dir "$tools" "${verify_options[@]}" \
		--evidence "$results/evidence.json" --nonce "$nonce" --result "$results/verdict.json" > "$results/verify.log" 2>&1 &&
		jq -e '.result == "pass" and .rooted == "hardware" and
			([.measurements[] | select(.name == "MRTD" or .name == "RTMR1" or .name == "RTMR2") | select(.status == "match")] | length) == 3' "$results/verdict.json" > /dev/null; then
		image=pass
		note "image: pass (MRTD, RTMR1 and RTMR2 match the signed build)"
	else
		image=fail
		failed=1
		note "image: FAIL; an MRTD mismatch points at the firmware that the build ships, an RTMR mismatch at the measure stage or at the QEMU of this host"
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
report[48 + 136] ^= 0x01  # first byte of MRTD in the TD report body of a version 4 quote
evidence["report"] = base64.b64encode(bytes(report)).decode()
json.dump(evidence, open(sys.argv[2], "w"))
PYEOF
	reject modified-report "runtime: fail" \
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
			"${verify[@]}" --evidence "$results/evidence.json" --nonce "$nonce" --emulation-root "$tools/emulation/tdx/root.pem"
	else
		negatives+=("emulated-evidence-as-hardware-evidence:not-run")
		note "the emulator did not run on this host; its negative cases were not run (see emulate.log)"
	fi
	if [[ -n "${OTHER_BUILD:-}" ]]; then
		reject evidence-of-another-build ": mismatch" \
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
	--arg host tdx-host --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg version "$("$teesta" version 2>/dev/null)" --arg output "$output_dir" \
	--arg cpu "$(grep -m 1 'model name' /proc/cpuinfo 2>/dev/null | cut -d : -f 2- | sed 's/^ *//')" \
	--arg kernel "$(uname -r)" --arg qemu "$(qemu-system-x86_64 --version 2>/dev/null | head -n 1)" \
	--arg collection "$collection" --arg platform "$platform" --arg image "$image" \
	--arg keyType "$key_type" --argjson tcb "$tcb" \
	--argjson expected "$(jq -c '.measurements | {MRTD: (.MRTD.value // ""), RTMR1: (.RTMR1.value // ""), RTMR2: (.RTMR2.value // "")}' "$output_dir/measurements.json")" \
	--arg negatives "${negatives[*]:-}" --arg results "$results" \
	'{
		host: $host, started: $started, finished: $finished, teesta: $version, output: $output,
		environment: {cpu: $cpu, kernel: $kernel, qemu: $qemu},
		levels: {collection: $collection, platform: $platform, image: $image},
		keyType: $keyType, tcb: $tcb, expectedMeasurements: $expected,
		negativeCases: ($negatives | split(" ") | map(select(length > 0) | split(":") | {name: .[0], outcome: .[1]})),
		files: {
			console: ($results + "/console.log"), evidence: ($results + "/evidence.json"),
			platformVerdict: ($results + "/platform-verdict.json"), verdict: ($results + "/verdict.json")
		}
	}' > "$results/result.json" || exit 2

note "result: collection $collection, platform $platform, image $image ($results/result.json)"
exit "$failed"
