#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/deploy/sigstore/bootstrap.sh"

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
output="$state/output"

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -X main.version=e2e' -o "$binary" ./cmd/teesta
private_args=(--trusted-root "$TEESTA_PRIVATE_ROOT" --signing-config "$TEESTA_PRIVATE_SIGNING_CONFIG" --identity-token "$SIGSTORE_ID_TOKEN")
builder_identity=(--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY" --certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER")

# A build without a payload: the image only runs the guest tool, which is the
# binary that builds it. Signing it also installs the pinned cosign.
tool_only="$state/tool-only"
"$binary" build sev-snp --tools-dir "$tools" --output "$tool_only" "${private_args[@]}" --sign
"$binary" verify "$tool_only/sev-snp" --tools-dir "$tools" --trusted-root "$TEESTA_PRIVATE_ROOT" "${builder_identity[@]}"
actual_binary="sha256:$(sha256sum "$binary" | cut -d ' ' -f 1)"
recorded_tool="$(jq -r '.inputs[] | select(.name == "guest-tool") | .digest' "$tool_only/sev-snp/manifest.json")"
if [[ "$recorded_tool" != "$actual_binary" ]]; then
	printf 'manifest guest tool digest %s does not match binary digest %s\n' "$recorded_tool" "$actual_binary" >&2
	exit 1
fi
if [[ "$(jq -r '.payload.kind' "$tool_only/sev-snp/manifest.json")" != none ]] ||
	jq -e '.inputs[] | select(.name == "payload")' "$tool_only/sev-snp/manifest.json" >/dev/null; then
	printf 'a build without a payload recorded one\n' >&2
	exit 1
fi
for file in firmware.fd launch.json; do
	grep -q "  ${file}\$" "$tool_only/sev-snp/SHA256SUMS" || { printf '%s is not covered by SHA256SUMS\n' "$file" >&2; exit 1; }
done

# A build with a signed binary payload, verified before it is packed. The
# payload here is the same binary, started as `teesta version`.
cosign="$tools/cosign-3.1.6/cosign"
"$cosign" sign-blob --yes --bundle "$binary.sigstore.json" \
	--trusted-root "$TEESTA_PRIVATE_ROOT" --signing-config "$TEESTA_PRIVATE_SIGNING_CONFIG" \
	--identity-token "$SIGSTORE_ID_TOKEN" "$binary"

"$binary" build sev-snp --tools-dir "$tools" --output "$output" \
	--payload "$binary" --payload-kind binary --setting payload_args=version \
	--verify-payload "${builder_identity[@]}" "${private_args[@]}" --sign

verify_args=(
	verify "$output/sev-snp" --tools-dir "$tools" --trusted-root "$TEESTA_PRIVATE_ROOT"
	--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
	--payload "$binary"
	--payload-certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--payload-certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
"$binary" "${verify_args[@]}"

recorded_payload="$(jq -r '.inputs[] | select(.name == "payload") | .digest' "$output/sev-snp/manifest.json")"
if [[ "$recorded_payload" != "$actual_binary" ]]; then
	printf 'manifest payload digest %s does not match binary digest %s\n' "$recorded_payload" "$actual_binary" >&2
	exit 1
fi

expect_verify_failure() {
	local name="$1"; shift
	local status=0
	if "$binary" "$@" >"$state/$name.log" 2>&1; then
		printf 'negative chain check unexpectedly passed: %s\n' "$name" >&2
		cat "$state/$name.log" >&2
		exit 1
	else
		status=$?
	fi
	if [[ "$status" -eq 2 ]]; then
		printf 'negative chain check did not reach verification: %s\n' "$name" >&2
		cat "$state/$name.log" >&2
		exit 1
	fi
	printf 'Rejected expected negative case: %s\n' "$name"
}

copy_output() {
	local name="$1"
	local destination="$state/negative/$name"
	mkdir -p "$destination"
	cp -a "$output/sev-snp" "$destination/sev-snp"
	printf '%s\n' "$destination/sev-snp"
}

modified_artifact="$(copy_output modified-artifact)"
artifact_name="$(jq -r '.artifacts[0].name' "$modified_artifact/manifest.json")"
printf 'tampered\n' >> "$modified_artifact/$artifact_name"
expect_verify_failure modified-artifact "${verify_args[@]/$output\/sev-snp/$modified_artifact}"

modified_measurements="$(copy_output modified-measurements)"
printf '\n' >> "$modified_measurements/measurements.json"
expect_verify_failure modified-measurements "${verify_args[@]/$output\/sev-snp/$modified_measurements}"

swapped_bundle="$(copy_output swapped-bundle)"
cp "$swapped_bundle/SHA256SUMS.sigstore.json" "$swapped_bundle/provenance.sigstore.json"
expect_verify_failure swapped-bundle "${verify_args[@]/$output\/sev-snp/$swapped_bundle}"

wrong_builder_args=(
	verify "$output/sev-snp" --tools-dir "$tools" --trusted-root "$TEESTA_PRIVATE_ROOT"
	--certificate-identity wrong@invalid.test
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
expect_verify_failure wrong-builder-identity "${wrong_builder_args[@]}"

wrong_payload_args=(
	verify "$output/sev-snp" --tools-dir "$tools" --trusted-root "$TEESTA_PRIVATE_ROOT"
	--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
	--payload "$binary"
	--payload-certificate-identity wrong@invalid.test
	--payload-certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
expect_verify_failure wrong-payload-identity "${wrong_payload_args[@]}"

verify_with_root() {
	local name="$1" root="$2"
	local -a args=(
		verify "$output/sev-snp" --tools-dir "$tools" --trusted-root "$root"
		--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
		--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
		--payload "$binary"
	)
	expect_verify_failure "$name" "${args[@]}"
}

jq '.certificateAuthorities[0].certChain.certificates[0].rawBytes = "AA=="' \
	"$TEESTA_PRIVATE_ROOT" > "$state/wrong-fulcio-root.json"
verify_with_root wrong-fulcio-root "$state/wrong-fulcio-root.json"

jq '.ctlogs[0].publicKey.rawBytes = "AA=="' \
	"$TEESTA_PRIVATE_ROOT" > "$state/wrong-ct-key.json"
verify_with_root wrong-ct-key "$state/wrong-ct-key.json"

jq '.tlogs |= map(.publicKey.rawBytes = "AA==")' \
	"$TEESTA_PRIVATE_ROOT" > "$state/wrong-rekor-keys.json"
verify_with_root wrong-rekor-keys "$state/wrong-rekor-keys.json"

jq '.timestampAuthorities[0].certChain.certificates[0].rawBytes = "AA=="' \
	"$TEESTA_PRIVATE_ROOT" > "$state/wrong-timestamp-chain.json"
verify_with_root wrong-timestamp-chain "$state/wrong-timestamp-chain.json"

production_args=(
	verify "$output/sev-snp" --tools-dir "$tools"
	--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
expect_verify_failure production-rejects-private "${production_args[@]}"

printf 'Private Sigstore end-to-end chain passed for %s\n' "$output/sev-snp"