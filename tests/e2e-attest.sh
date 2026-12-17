#!/usr/bin/env bash
#
# Runtime attestation end to end, outside a TEE: real sev-snp images are
# built and signed against the private Sigstore stack, booted under QEMU by
# `teesta emulate`, and the evidence that the guest prints on its console is
# verified against the signed build. The reports are signed by the emulator's
# test-only chain, so every passing verdict here is "NOT rooted in hardware".
# The cvm disk image is built as well, checked for its layout and formats, and
# booted from the disk through UEFI firmware.
#
# Needs Docker with Compose, QEMU for x86-64 with qemu-img, Go, jq and python3.
# KVM is used when it is available; otherwise QEMU emulates in software.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/deploy/sigstore/bootstrap.sh"

for dependency in qemu-system-x86_64 qemu-img python3 jq; do
	if ! command -v "$dependency" >/dev/null; then
		printf 'required command not found: %s\n' "$dependency" >&2
		exit 1
	fi
done

cleanup() {
	sigstore_stop || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sigstore_start
state="$TEESTA_SIGSTORE_STATE_DIR"
tools="$state/tools"
binary="$state/teesta-linux-amd64"
work="$state/attest"
mkdir -p "$work"

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -X main.version=e2e-attest' -o "$binary" ./cmd/teesta
private_args=(--trusted-root "$TEESTA_PRIVATE_ROOT" --signing-config "$TEESTA_PRIVATE_SIGNING_CONFIG" --identity-token "$SIGSTORE_ID_TOKEN")
identity=(--trusted-root "$TEESTA_PRIVATE_ROOT" --certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY" --certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER")

fail() {
	printf 'e2e-attest: %s\n' "$1" >&2
	[[ -z "${2:-}" ]] || cat "$2" >&2
	exit 1
}

# expect_text FILE TEXT...: every text must be in the file.
expect_text() {
	local file="$1" text
	shift
	for text in "$@"; do
		grep -q -F -- "$text" "$file" || fail "$(basename "$file") does not contain: $text" "$file"
	done
}

# expect_rejection NAME TEXT COMMAND...: the command must exit with status 1
# and print the text.
expect_rejection() {
	local name="$1" text="$2" status=0
	shift 2
	"$@" > "$work/$name.log" 2>&1 || status=$?
	[[ "$status" -eq 1 ]] || fail "negative case $name exited with status $status, want 1" "$work/$name.log"
	expect_text "$work/$name.log" "$text"
	printf 'Rejected expected negative case: %s\n' "$name"
}

nonce="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
key_hash="$(printf 'e2e-attest payload key' | sha256sum | cut -d ' ' -f 1)"
other_nonce="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# --- an image that only runs the guest tool ----------------------------------

"$binary" build sev-snp --tools-dir "$tools" --output "$work/tool-only" "${private_args[@]}" --sign
image="$work/tool-only/sev-snp"
root="$tools/emulation/sev-snp/root.pem"

"$binary" emulate "$image" --tools-dir "$tools" --nonce "$nonce" --key-hash "$key_hash" \
	--evidence-out "$work/evidence.json" --timeout 10m > "$work/console.log" 2> "$work/emulate.log" ||
	fail "teesta emulate failed" "$work/emulate.log"
expect_text "$work/emulate.log" "The guest runs outside a TEE" "test-only chain $root"
expect_text "$work/console.log" "using the emulator port" "-----BEGIN TEESTA EVIDENCE-----" "-----END TEESTA EVIDENCE-----" \
	"NOT rooted in hardware" "--emulation-root $root"
if grep -q 'tee-guest: starting' "$work/console.log"; then
	fail "an image without a payload started one" "$work/console.log"
fi
openssl x509 -in "$root" -noout -subject 2>/dev/null | grep -q 'TEESTA-EMULATION-TEST-ONLY' ||
	fail "the emulation root is not marked as test-only"
[[ "$(stat -c %a "$tools/emulation/sev-snp/vcek.key")" == 600 ]] || fail "the key of the emulation chain is readable by others"

# The console log and the evidence file verify alike.
for evidence in "$work/console.log" "$work/evidence.json"; do
	"$binary" verify "$image" --tools-dir "$tools" "${identity[@]}" --evidence "$evidence" --nonce "$nonce" --key-hash "$key_hash" \
		--emulation-root "$root" --result "$work/verdict.json" > "$work/verify.log" 2>&1 ||
		fail "verification of $(basename "$evidence") failed" "$work/verify.log"
	expect_text "$work/verify.log" "vendor-chain: pass" "report-signature: pass" "freshness: pass" "appraisal-policy: pass" \
		"key-binding: pass" "measurement LAUNCH_DIGEST: match" "runtime: pass (NOT rooted in hardware: emulation)"
done
recorded_digest="$(jq -r '.measurements.LAUNCH_DIGEST.value' "$image/measurements.json")"
jq -e --arg digest "$recorded_digest" --arg key "$key_hash" '
	.result == "pass" and .rooted == "emulation" and .scope == "image" and .tee == "sev-snp" and .keyHash == $key and
	(.measurements[] | select(.name == "LAUNCH_DIGEST") | .status == "match" and .reported == $digest) and
	(.transparency | length) == 2 and .anchors == []' "$work/verdict.json" > /dev/null ||
	fail "the verdict is not what a passing emulated run gives" "$work/verdict.json"
printf 'Verified emulated evidence against the signed build: %s\n' "$image"

"$binary" attest inspect "$work/evidence.json" --nonce "$nonce" --emulation-root "$root" > "$work/inspect.log" 2>&1 ||
	fail "platform inspection of the emulated evidence failed" "$work/inspect.log"
expect_text "$work/inspect.log" "measurement LAUNCH_DIGEST: not-compared" "image: not checked"

# --- negative cases -----------------------------------------------------------

verify_evidence=("$binary" verify "$image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/evidence.json")
mkdir -p "$work/no-collateral"
expect_rejection no-emulation-root "vendor-chain: fail" \
	"${verify_evidence[@]}" --nonce "$nonce" --collateral "$work/no-collateral"
expect_rejection replayed-evidence "freshness: fail" \
	"${verify_evidence[@]}" --nonce "$other_nonce" --emulation-root "$root"
expect_rejection other-key-hash "key-binding: fail" \
	"${verify_evidence[@]}" --nonce "$nonce" --key-hash "$(printf 'another key' | sha256sum | cut -d ' ' -f 1)" --emulation-root "$root"

python3 - "$work/evidence.json" "$work/modified-evidence.json" <<'PYEOF'
import base64
import json
import sys

evidence = json.load(open(sys.argv[1]))
report = bytearray(base64.b64decode(evidence["report"]))
report[0x90] ^= 0x01  # first byte of the launch measurement
evidence["report"] = base64.b64encode(bytes(report)).decode()
json.dump(evidence, open(sys.argv[2], "w"))
PYEOF
expect_rejection modified-report "report-signature: fail" \
	"$binary" verify "$image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/modified-evidence.json" --nonce "$nonce" --emulation-root "$root"

# Another emulator has another chain: its root does not vouch for this evidence.
"$binary" emulate "$image" --tools-dir "$work/other-emulator" --nonce "$other_nonce" \
	--evidence-out "$work/other-evidence.json" --timeout 10m > "$work/other-console.log" 2> "$work/other-emulate.log" ||
	fail "the second emulator failed" "$work/other-emulate.log"
expect_rejection wrong-emulation-root "vendor-chain: fail" \
	"${verify_evidence[@]}" --nonce "$nonce" --emulation-root "$work/other-emulator/emulation/sev-snp/root.pem"

# The emulator does not boot files that differ from the checksums.
cp -a "$image" "$work/modified-image"
printf 'x' >> "$work/modified-image/initrd.cpio.gz"
expect_rejection modified-image "does not match SHA256SUMS" \
	"$binary" emulate "$work/modified-image" --tools-dir "$tools" --timeout 1m

# A host without SEV-SNP is refused; the launch never falls back to emulation.
if [[ "$(cat /sys/module/kvm_amd/parameters/sev_snp 2>/dev/null)" != [Y1] ]]; then
	expect_rejection launch-without-sev-snp "SEV-SNP host support:" \
		"$binary" launch "$image" --tools-dir "$tools" --timeout 1m
fi

# Without a request disk the guest prints no evidence.
qemu-system-x86_64 -nodefaults -no-reboot -display none -serial stdio -machine q35,accel=kvm:tcg -cpu max -m 2048M \
	-kernel "$image/vmlinuz" -initrd "$image/initrd.cpio.gz" -append "$(cat "$image/cmdline.txt")" \
	< /dev/null > "$work/no-request-console.log" 2> "$work/no-request-qemu.log" ||
	fail "QEMU failed to boot the image without a request disk" "$work/no-request-qemu.log"
expect_text "$work/no-request-console.log" "No request disk is attached; no evidence was produced"
if grep -q 'BEGIN TEESTA EVIDENCE' "$work/no-request-console.log"; then
	fail "the guest printed evidence without a request" "$work/no-request-console.log"
fi
printf 'A guest without a request disk printed no evidence\n'

# --- an image with a payload ---------------------------------------------------

"$binary" build sev-snp --tools-dir "$tools" --output "$work/with-payload" \
	--payload "$binary" --payload-kind binary --setting payload_args=version "${private_args[@]}" --sign
payload_image="$work/with-payload/sev-snp"
"$binary" emulate "$payload_image" --tools-dir "$tools" --nonce "$nonce" \
	--evidence-out "$work/payload-evidence.json" --timeout 10m > "$work/payload-console.log" 2> "$work/payload-emulate.log" ||
	fail "teesta emulate of the image with a payload failed" "$work/payload-emulate.log"
# The evidence is printed before the payload starts.
evidence_line="$(grep -n -F -- '-----END TEESTA EVIDENCE-----' "$work/payload-console.log" | head -n 1 | cut -d : -f 1)"
payload_line="$(grep -n 'teesta e2e-attest (linux/amd64' "$work/payload-console.log" | head -n 1 | cut -d : -f 1)"
[[ -n "$evidence_line" && -n "$payload_line" && "$evidence_line" -lt "$payload_line" ]] ||
	fail "the payload did not run after the evidence was printed" "$work/payload-console.log"
expect_text "$work/payload-console.log" "tee-guest: payload exited with 0"
"$binary" verify "$payload_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/payload-evidence.json" --nonce "$nonce" \
	--emulation-root "$root" > "$work/payload-verify.log" 2>&1 || fail "verification of the image with a payload failed" "$work/payload-verify.log"
expect_text "$work/payload-verify.log" "measurement LAUNCH_DIGEST: match" "runtime: pass (NOT rooted in hardware: emulation)"

# The two images differ, so the evidence of one does not verify against the other.
[[ "$(jq -r '.measurements.LAUNCH_DIGEST.value' "$payload_image/measurements.json")" != "$recorded_digest" ]] ||
	fail "the image with a payload has the launch digest of the image without one"
expect_rejection mismatching-build "measurement LAUNCH_DIGEST: mismatch" \
	"$binary" verify "$payload_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/evidence.json" --nonce "$nonce" --emulation-root "$root"

# --- the portable disk image ----------------------------------------------------

# One disk for every service, built twice: the disk and its formats must be
# the same, byte for byte.
for build in cvm cvm-again; do
	"$binary" build cvm --tools-dir "$tools" --output "$work/$build" > "$work/$build.log" 2>&1 ||
		fail "the $build build failed" "$work/$build.log"
done
cvm_image="$work/cvm/cvm"
for file in disk.raw disk.vhd disk.raw.tar.gz guest.efi services.json measurements.json; do
	cmp -s "$cvm_image/$file" "$work/cvm-again/cvm/$file" || fail "$file differs between two builds of cvm"
done
python3 "$repo_root/tests/check-disk.py" "$cvm_image/disk.raw" "$cvm_image/guest.efi"
qemu-img compare -f raw -F vpc "$cvm_image/disk.raw" "$cvm_image/disk.vhd" > /dev/null ||
	fail "disk.vhd does not hold the content of disk.raw"
[[ "$(tar -tzf "$cvm_image/disk.raw.tar.gz")" == disk.raw ]] || fail "disk.raw.tar.gz does not hold disk.raw alone"
tar -xzOf "$cvm_image/disk.raw.tar.gz" disk.raw | cmp -s - "$cvm_image/disk.raw" || fail "disk.raw.tar.gz does not hold the content of disk.raw"
(cd "$cvm_image" && sha256sum --quiet -c SHA256SUMS) || fail "the cvm output does not match its SHA256SUMS"
# The values that follow from the image alone are computed, by the tool that
# defines them; what the firmware of a provider defines is not.
jq -e '
	.measurements as $m |
	($m["aws-ec2.PCR4"] | .status == "computed" and .algorithm == "sha384" and (.value | length) == 96 and (.method | startswith("nitro-tpm-pcr-compute"))) and
	($m["aws-ec2.PCR12"] | .status == "computed" and .value == ("0" * 96)) and
	($m["azure-snp.PCR11"] | .status == "computed" and .algorithm == "sha256" and (.value | length) == 64 and (.method | contains("systemd"))) and
	$m["azure-tdx.PCR11"].value == $m["azure-snp.PCR11"].value and
	([$m["aws-snp.MEASUREMENT"], $m["gcp-snp.MEASUREMENT"], $m["gcp-tdx.MRTD"], $m["gcp-tdx.RTMR1"], $m["gcp-tdx.RTMR2"],
	  $m["azure-snp.PARAVISOR"], $m["azure-tdx.PARAVISOR"]] | all(.status == "not-computed"))
	' "$cvm_image/measurements.json" > /dev/null || fail "the measurements of the cvm image are not as expected" "$cvm_image/measurements.json"
jq -e '(.services | keys) == ["aws-ec2", "aws-snp", "azure-snp", "azure-tdx", "gcp-snp", "gcp-tdx"]' "$cvm_image/services.json" > /dev/null ||
	fail "services.json does not list the six services" "$cvm_image/services.json"

# The disk boots through UEFI firmware, and its guest tool answers a request.
# The evidence states no measurement of the image: platform level only.
"$binary" emulate "$cvm_image" --tools-dir "$tools" --nonce "$nonce" \
	--evidence-out "$work/cvm-evidence.json" --timeout 10m > "$work/cvm-console.log" 2> "$work/cvm-emulate.log" ||
	fail "teesta emulate of the cvm disk failed" "$work/cvm-emulate.log"
expect_text "$work/cvm-emulate.log" "Booting the disk of $cvm_image" "launch digest of zeros"
expect_text "$work/cvm-console.log" "BdsDxe: starting Boot" "using the emulator port" "Inspect it at platform level"
"$binary" attest inspect "$work/cvm-evidence.json" --nonce "$nonce" --emulation-root "$root" > "$work/cvm-inspect.log" 2>&1 ||
	fail "platform inspection of the cvm evidence failed" "$work/cvm-inspect.log"
expect_text "$work/cvm-inspect.log" "measurement LAUNCH_DIGEST: not-compared" "image: not checked"
expect_rejection cvm-launch "is a disk image for services that boot it with their own firmware" \
	"$binary" launch "$cvm_image" --tools-dir "$tools" --timeout 1m

# A build for one service has that service's format only, and the same disk.
"$binary" build cvm --tools-dir "$tools" --output "$work/cvm-aws" --service aws-ec2 > "$work/cvm-aws.log" 2>&1 ||
	fail "the cvm build for one service failed" "$work/cvm-aws.log"
[[ ! -e "$work/cvm-aws/cvm/disk.vhd" && ! -e "$work/cvm-aws/cvm/disk.raw.tar.gz" ]] || fail "a build for aws-ec2 wrote the format of another service"
cmp -s "$cvm_image/disk.raw" "$work/cvm-aws/cvm/disk.raw" || fail "the disk of a build for one service differs"

# --- Intel TDX -------------------------------------------------------------------

"$binary" build tdx --tools-dir "$tools" --output "$work/tdx" "${private_args[@]}" --sign
tdx_image="$work/tdx/tdx"
tdx_root="$tools/emulation/tdx/root.pem"
jq -e '.tee == "tdx" and .firmware == "firmware.fd" and .minMemoryMiB >= 2817 and (has("cpuModel") | not)' "$tdx_image/launch.json" > /dev/null ||
	fail "launch.json of the tdx output" "$tdx_image/launch.json"
grep -q '  firmware.fd$' "$tdx_image/SHA256SUMS" || fail "firmware.fd is not listed in SHA256SUMS of the tdx output"

"$binary" emulate "$tdx_image" --tools-dir "$tools" --nonce "$nonce" --key-hash "$key_hash" \
	--evidence-out "$work/tdx-evidence.json" --timeout 10m > "$work/tdx-console.log" 2> "$work/tdx-emulate.log" ||
	fail "teesta emulate of the tdx image failed" "$work/tdx-emulate.log"
expect_text "$work/tdx-emulate.log" "Emulating tdx" "The guest runs outside a TEE" "test-only chain $tdx_root" "the recorded MRTD, RTMR1, RTMR2"
expect_text "$work/tdx-console.log" "Collecting tdx evidence" "using the emulator port" "-----END TEESTA EVIDENCE-----" "--emulation-root $tdx_root"
openssl x509 -in "$tdx_root" -noout -subject 2>/dev/null | grep -q 'TEESTA-EMULATION-TEST-ONLY' ||
	fail "the TDX emulation root is not marked as test-only"
[[ "$(stat -c %a "$tools/emulation/tdx/pck.key")" == 600 ]] || fail "the key of the TDX emulation chain is readable by others"

"$binary" verify "$tdx_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/tdx-console.log" --nonce "$nonce" --key-hash "$key_hash" \
	--emulation-root "$tdx_root" --result "$work/tdx-verdict.json" > "$work/tdx-verify.log" 2>&1 ||
	fail "verification of the emulated TDX evidence failed" "$work/tdx-verify.log"
expect_text "$work/tdx-verify.log" "vendor-chain: pass" "report-signature: pass" "tcb-status: not-checked" "freshness: pass" "appraisal-policy: pass" \
	"key-binding: pass" "measurement MRTD: match" "measurement RTMR1: match" "measurement RTMR2: match" "measurement RTMR0: not-compared" \
	"runtime: pass (NOT rooted in hardware: emulation)"
jq -e '.result == "pass" and .rooted == "emulation" and .tee == "tdx" and
	([.measurements[] | select(.status == "match") | .name] | sort) == ["MRTD", "RTMR1", "RTMR2"] and
	(.measurements[] | select(.name == "RTMR0") | .status == "not-compared")' "$work/tdx-verdict.json" > /dev/null ||
	fail "the verdict is not what a passing emulated TDX run gives" "$work/tdx-verdict.json"
printf 'Verified emulated TDX evidence against the signed build: %s\n' "$tdx_image"

verify_tdx=("$binary" verify "$tdx_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/tdx-evidence.json")
expect_rejection tdx-no-emulation-root "vendor-chain: fail" \
	"${verify_tdx[@]}" --nonce "$nonce" --collateral "$work/no-collateral"
expect_rejection tdx-replayed-evidence "freshness: fail" \
	"${verify_tdx[@]}" --nonce "$other_nonce" --emulation-root "$tdx_root"
# The root of the SEV-SNP emulator is no root for a TDX quote.
expect_rejection tdx-root-of-another-emulator "vendor-chain: fail" \
	"${verify_tdx[@]}" --nonce "$nonce" --emulation-root "$root"
# The emulator states zeros for RTMR0: a reference for it does not match.
expect_rejection tdx-reference-for-rtmr0 "measurement RTMR0: mismatch" \
	"${verify_tdx[@]}" --nonce "$nonce" --emulation-root "$tdx_root" --reference "RTMR0=$(printf 'a1%.0s' {1..48})"
python3 - "$work/tdx-evidence.json" "$work/tdx-modified-evidence.json" <<'PYEOF'
import base64
import json
import sys

evidence = json.load(open(sys.argv[1]))
quote = bytearray(base64.b64decode(evidence["report"]))
quote[48 + 136] ^= 0x01  # first byte of MRTD in the TD report body
evidence["report"] = base64.b64encode(bytes(quote)).decode()
json.dump(evidence, open(sys.argv[2], "w"))
PYEOF
expect_rejection tdx-modified-quote "report-signature: fail" \
	"$binary" verify "$tdx_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/tdx-modified-evidence.json" --nonce "$nonce" --emulation-root "$tdx_root"
# Evidence of one TEE is not evidence for the image of another.
expect_rejection sev-snp-evidence-for-tdx "target tdx expects tdx evidence, got sev-snp" \
	"$binary" verify "$tdx_image" --tools-dir "$tools" "${identity[@]}" --evidence "$work/evidence.json" --nonce "$nonce" --emulation-root "$root"
expect_rejection tdx-evidence-for-sev-snp "target sev-snp expects sev-snp evidence, got tdx" \
	"${verify_evidence[@]/$work\/evidence.json/$work/tdx-evidence.json}" --nonce "$nonce" --emulation-root "$tdx_root"
if [[ "$(cat /sys/module/kvm_intel/parameters/tdx 2>/dev/null)" != [Y1] ]]; then
	expect_rejection launch-without-tdx "TDX host support:" \
		"$binary" launch "$tdx_image" --tools-dir "$tools" --timeout 1m
fi

printf 'Emulated attestation end-to-end chain passed for %s, %s, %s and %s\n' "$image" "$payload_image" "$cvm_image" "$tdx_image"
