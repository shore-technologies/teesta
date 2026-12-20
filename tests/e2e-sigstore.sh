#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# teesta runs the Packer and the cosign of the PATH and downloads neither.
for tool in packer cosign; do
	command -v "$tool" > /dev/null 2>&1 || {
		printf '%s is required and was not found in the PATH; see CONTRIBUTING.md for the versions\n' "$tool" >&2
		exit 1
	}
done

source "$repo_root/images/sigstore/bootstrap.sh"

registry_container=""
published_image=""
cleanup() {
	# The registry of the builder-image chain and the name that it gave to an
	# image of the Docker daemon. The image itself stays: it is the builder
	# image that later builds reuse.
	if [[ -n "$registry_container" ]]; then docker rm --force "$registry_container" > /dev/null 2>&1 || true; fi
	if [[ -n "$published_image" ]]; then docker image rm "$published_image" > /dev/null 2>&1 || true; fi
	sigstore_stop || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sigstore_start
state="$TEESTA_SIGSTORE_STATE_DIR"
# The working files of the CLI of this test: no command writes into the cache
# directory of the user.
export TEESTA_CACHE_DIR="$state/cache"
binary="$state/teesta-linux-amd64"
output="$state/output"

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -X main.version=e2e' -o "$binary" ./cmd/teesta
private_args=(--trusted-root "$TEESTA_PRIVATE_ROOT" --signing-config "$TEESTA_PRIVATE_SIGNING_CONFIG" --identity-token "$SIGSTORE_ID_TOKEN")
builder_identity=(--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY" --certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER")
# The checksum signatures use cosign's default algorithm unless one is named.
agility_flags=(--checksums sha384)

# A directory payload: a start script. The build is signed and verified. Its
# qemu profile adds run-qemu.sh, which boots the image further down.
scripted="$state/scripted"
mkdir -p "$scripted/payload"
# shellcheck disable=SC2016 # the script expands these in the guest
printf '%s\n' '#!/bin/sh' 'echo "e2e payload: $(uname -m) $*"' > "$scripted/payload/run"
chmod 0755 "$scripted/payload/run"
"$binary" build sev-snp "$scripted/payload" --profile qemu --output "$scripted/output" \
	--setting payload_args=started "${private_args[@]}" --sign "${agility_flags[@]}"
"$binary" verify "$scripted/output/sev-snp" --trusted-root "$TEESTA_PRIVATE_ROOT" "${builder_identity[@]}"
if [[ "$(jq -c '.payload' "$scripted/output/sev-snp/manifest.json")" != '{"kind":"dir","reference":"payload"}' ]] ||
	[[ "$(jq -r '[.inputs[].name] | join(",")' "$scripted/output/sev-snp/manifest.json")" != payload,busybox,module-tsm,module-sev-guest,kernel,firmware,builder-image ]]; then
	printf 'the record of the image names other inputs than the payload, busybox, the modules, the kernel, the firmware and the builder image\n' >&2
	exit 1
fi
for file in firmware.fd launch.json run-qemu.sh; do
	grep -q "  ${file}\$" "$scripted/output/sev-snp/SHA256SUMS" || { printf '%s is not covered by SHA256SUMS\n' "$file" >&2; exit 1; }
done
# The image holds the payload and nothing of TEESTA.
initrd_files="$(gzip -dc "$scripted/output/sev-snp/initrd.cpio.gz" | cpio -t --quiet 2>/dev/null)"
grep -qx payload/run <<< "$initrd_files" || { printf 'the image has no payload/run\n' >&2; exit 1; }
if grep -q '^teesta' <<< "$initrd_files"; then
	printf 'the image holds a program that is not part of the payload\n' >&2
	exit 1
fi
# A changed payload file is a changed image: the signed record no longer fits.
cp -a "$scripted/output/sev-snp" "$scripted/tampered"
printf 'x' >> "$scripted/tampered/initrd.cpio.gz"
if "$binary" verify "$scripted/tampered" --trusted-root "$TEESTA_PRIVATE_ROOT" "${builder_identity[@]}" > "$scripted/tampered.log" 2>&1; then
	printf 'a modified image passed verification\n' >&2
	exit 1
fi
# Boot the image outside a TEE with the runner of the qemu profile: the guest
# starts the payload with its arguments and powers off when it exits. The
# runner boots the files of the build only: it refuses the modified copy.
qemu="${QEMU:-qemu-system-x86_64}"
if command -v "$qemu" >/dev/null 2>&1; then
	"$scripted/output/sev-snp/run-qemu.sh" --timeout 600 --qemu "$qemu" < /dev/null > "$scripted/console.log" 2> "$scripted/run-qemu.log" ||
		{ printf 'the image did not boot and power off under QEMU\n' >&2; cat "$scripted/run-qemu.log" >&2; tail -n 40 "$scripted/console.log" >&2; exit 1; }
	if [[ "$(head -n 1 "$scripted/console.log")" != 'Booting sev-snp under QEMU, outside a TEE: nothing is measured' ]]; then
		printf 'run-qemu.sh did not say first that it boots outside a TEE\n' >&2
		exit 1
	fi
	for line in 'tee-guest: starting /payload/run' 'e2e payload: x86_64 started' 'tee-guest: payload exited with 0'; do
		grep -q -F -- "$line" "$scripted/console.log" ||
			{ printf 'the console of the image has no line: %s\n' "$line" >&2; tail -n 40 "$scripted/console.log" >&2; exit 1; }
	done
	status=0
	"$scripted/tampered/run-qemu.sh" --timeout 600 --qemu "$qemu" < /dev/null > "$scripted/tampered-console.log" 2> "$scripted/tampered-run-qemu.log" || status=$?
	if [[ "$status" -ne 1 ]] || ! grep -q -F -- 'initrd.cpio.gz does not match SHA256SUMS' "$scripted/tampered-run-qemu.log" ||
		grep -q -F -- 'tee-guest' "$scripted/tampered-console.log"; then
		printf 'run-qemu.sh booted a modified image (exit %s)\n' "$status" >&2
		exit 1
	fi
	printf 'The image booted under QEMU through run-qemu.sh (%s): payload started with its arguments, guest powered off\n' \
		"$(tail -n 1 "$scripted/run-qemu.log")"
else
	printf 'WARNING: %s is not installed; the image was built, signed and verified but not booted\n' "$qemu" >&2
fi

# The disk of the cvm target with a software TPM: the stub of the UKI extends
# PCR 11 while the disk boots, and the build recorded the value that it
# expects there for the Azure services. The guest prints the register; the
# two have to be equal.
if command -v "$qemu" >/dev/null 2>&1 && command -v swtpm >/dev/null 2>&1; then
	disk="$state/disk"
	mkdir -p "$disk/payload"
	# shellcheck disable=SC2016 # the script expands this in the guest
	printf '%s\n' '#!/bin/sh' 'echo "e2e pcr11: $(cat /sys/class/tpm/tpm0/pcr-sha256/11)"' > "$disk/payload/run"
	chmod 0755 "$disk/payload/run"
	# The two AWS values are not part of this build, so the builder image
	# needs no tool of AWS.
	"$binary" build cvm "$disk/payload" --profile azure-snp --profile qemu --feature feature_nitro_tpm_pcr_compute=false \
		--output "$disk/output"
	"$disk/output/cvm/run-qemu.sh" --timeout 600 --qemu "$qemu" < /dev/null > "$disk/console.log" 2> "$disk/run-qemu.log" ||
		{ printf 'the cvm disk did not boot and power off under QEMU\n' >&2; cat "$disk/run-qemu.log" >&2; tail -n 40 "$disk/console.log" >&2; exit 1; }
	reported="$(tr -d '\r' < "$disk/console.log" | sed -n 's/^e2e pcr11: \([0-9A-Fa-f]\{64\}\)$/\1/p' | tr 'A-F' 'a-f' | head -n 1)"
	recorded="$(jq -r '.measurements["azure-snp.PCR11"].value' "$disk/output/cvm/measurements.json")"
	if [[ ! "$recorded" =~ ^[0-9a-f]{64}$ ]] || [[ "$reported" != "$recorded" ]]; then
		printf 'PCR 11 of the booted cvm disk is %s, the build recorded %s\n' "${reported:-not printed}" "$recorded" >&2
		cat "$disk/run-qemu.log" >&2
		exit 1
	fi
	printf 'The cvm disk booted with a software TPM: PCR 11 is the recorded azure-snp.PCR11 (%s)\n' "$recorded"
else
	printf 'WARNING: %s or swtpm is not installed; PCR 11 of the cvm disk was not compared\n' "$qemu" >&2
fi
actual_binary="sha256:$(sha256sum "$binary" | cut -d ' ' -f 1)"

# A build with a signed binary payload, verified before it is packed. The
# payload here is the teesta binary, started as `teesta version`.
cosign sign-blob --yes --bundle "$binary.sigstore.json" \
	--trusted-root "$TEESTA_PRIVATE_ROOT" --signing-config "$TEESTA_PRIVATE_SIGNING_CONFIG" \
	--identity-token "$SIGSTORE_ID_TOKEN" "$binary"

"$binary" build sev-snp "$binary" --output "$output" \
	--setting payload_args=version \
	--verify-payload "${builder_identity[@]}" "${private_args[@]}" --sign "${agility_flags[@]}"

verify_args=(
	verify "$output/sev-snp" --trusted-root "$TEESTA_PRIVATE_ROOT"
	--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
	--payload "$binary"
	--payload-certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--payload-certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)

# The first verification checks cosign's default checksum-signing algorithm.
"$binary" "${verify_args[@]}" --checksums sha384 | tee "$state/verify-default.log"

expect_default_fact() {
	local pattern="$1"
	if ! grep -Eq "$pattern" "$state/verify-default.log"; then
		printf 'default verification output has no line matching: %s\n' "$pattern" >&2
		exit 1
	fi
}
expect_default_fact '^build certificate SHA256SUMS\.sigstore\.json: .* public key ECDSA P-256; '
expect_default_fact '^build certificate SHA384SUMS\.sigstore\.json: .* public key ECDSA P-256; '

# P-384 remains available when explicitly selected.
"$binary" sign "$output/sev-snp" \
	"${private_args[@]}" --checksums sha384 --signing-algorithm ecdsa-sha2-384-nistp384
"$binary" "${verify_args[@]}" --checksums sha384 | tee "$state/verify.log"

# The verdict states the algorithms that the explicitly selected P-384 bundles carry.
expect_fact() {
	local pattern="$1"
	if ! grep -Eq "$pattern" "$state/verify.log"; then
		printf 'verification output has no line matching: %s\n' "$pattern" >&2
		exit 1
	fi
}
expect_fact '^checksum-list SHA384SUMS: SHA-384, [1-9][0-9]* files verified$'
expect_fact '^build bundle SHA256SUMS\.sigstore\.json: pass; .* digest=SHA2_384 '
expect_fact '^build bundle SHA384SUMS\.sigstore\.json: pass; .* digest=SHA2_384 '
expect_fact '^build certificate SHA256SUMS\.sigstore\.json: .* public key ECDSA P-384; '
expect_fact '^build certificate SHA384SUMS\.sigstore\.json: .* public key ECDSA P-384; '
expect_fact '^build certificate provenance\.sigstore\.json: .* public key ECDSA P-256; '

recorded_payload="$(jq -r '.inputs[] | select(.name == "payload") | .digest' "$output/sev-snp/manifest.json")"
if [[ "$recorded_payload" != "$actual_binary" ]]; then
	printf 'manifest payload digest %s does not match binary digest %s\n' "$recorded_payload" "$actual_binary" >&2
	exit 1
fi
# The kernel modules of the TEE guest interface are packaged with the payload.
if ! jq -e '.inputs[] | select(.name == "module-sev-guest")' "$output/sev-snp/manifest.json" >/dev/null; then
	printf 'the build did not package the sev-guest module\n' >&2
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
	verify "$output/sev-snp" --trusted-root "$TEESTA_PRIVATE_ROOT"
	--certificate-identity wrong@invalid.test
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
expect_verify_failure wrong-builder-identity "${wrong_builder_args[@]}"

wrong_payload_args=(
	verify "$output/sev-snp" --trusted-root "$TEESTA_PRIVATE_ROOT"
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
		verify "$output/sev-snp" --trusted-root "$root"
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
	verify "$output/sev-snp"
	--certificate-identity "$TEESTA_PRIVATE_OIDC_IDENTITY"
	--certificate-oidc-issuer "$TEESTA_PRIVATE_OIDC_ISSUER"
)
expect_verify_failure production-rejects-private "${production_args[@]}"

# The builder images of a release. A CLI with a release version, whose
# published builder images are in a registry on this machine and are signed
# on the private stack, prepares a builder image, which is then pushed and
# signed with teesta. A build pulls and verifies it by default, runs the
# builder script of an add-on on top of it, and records both. A CLI that
# expects another signer refuses the same image.
registry_container="teesta-e2e-registry-$$"
docker run --detach --rm --name "$registry_container" --publish 127.0.0.1::5000 \
	registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a > /dev/null
registry_port="$(docker port "$registry_container" 5000/tcp | sed -n 's/^127\.0\.0\.1://p' | head -n 1)"
[[ "$registry_port" =~ ^[0-9]+$ ]] || { printf 'the registry of the builder images has no port\n' >&2; exit 1; }
for _ in $(seq 1 50); do
	if curl --silent --fail --output /dev/null "http://127.0.0.1:${registry_port}/v2/"; then break; fi
	sleep 0.2
done
release_version=0.0.1
builder_repository="localhost:${registry_port}/teesta"
published_repository="${builder_repository}/builder-sev-snp"
published_image="${published_repository}:${release_version}"
release_cli() {
	local name="$1" signer="$2"
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$state/$name" -ldflags "-s -w \
		-X main.version=${release_version} \
		-X main.builderRepository=${builder_repository} \
		-X main.builderSigner=${signer} \
		-X main.builderIssuer=${TEESTA_PRIVATE_OIDC_ISSUER} \
		-X main.builderTrustedRoot=${TEESTA_PRIVATE_ROOT}" ./cmd/teesta
}
release_cli teesta-release "$TEESTA_PRIVATE_OIDC_IDENTITY"
release="$state/teesta-release"
# The release keeps its working files apart: it must not find what the CLI
# above verified or fetched.
release_cache="$state/release-cache"
export TEESTA_CACHE_DIR="$release_cache"

# Nothing is published yet: the release builds the image of the target here.
"$release" build sev-snp > "$state/prepare.out" 2> "$state/prepare.err"
prepared="$(tail -n 1 "$state/prepare.out")"
prepared="${prepared#Builder image: }"
if [[ ! "$prepared" =~ ^tee-builder-sev-snp:[0-9a-f]{12}$ ]] || ! grep -q '^The published builder image is not available' "$state/prepare.err"; then
	printf 'a release without a published builder image did not prepare one here: %s\n' "$prepared" >&2
	cat "$state/prepare.err" >&2
	exit 1
fi
if [[ -e "$release_cache/builders" ]]; then
	printf 'a builder image that was built here was remembered as verified\n' >&2
	exit 1
fi

# Publish it: push, then sign by digest. A tag is no name to sign.
docker tag "$prepared" "$published_image"
docker push --quiet "$published_image" > /dev/null
published_digest="$(docker image inspect --format '{{json .RepoDigests}}' "$published_image" |
	jq -r --arg repository "$published_repository" '.[] | select(startswith($repository + "@")) | sub("^.*@"; "")' | head -n 1)"
[[ "$published_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { printf 'the pushed builder image has no registry digest\n' >&2; exit 1; }
status=0
"$release" sign "$published_image" "${private_args[@]}" > "$state/sign-tag.log" 2>&1 || status=$?
if [[ "$status" -ne 2 ]] || ! grep -q 'requires an image digest' "$state/sign-tag.log"; then
	printf 'teesta sign accepted a tag in place of a digest (exit %s)\n' "$status" >&2
	exit 1
fi
"$release" sign "${published_repository}@${published_digest}" "${private_args[@]}" \
	--bundle "$state/builder-sev-snp.sigstore.json"
[[ -s "$state/builder-sev-snp.sigstore.json" ]] || { printf 'the signature of the builder image has no bundle file\n' >&2; exit 1; }
"$release" verify "${published_repository}@${published_digest}" \
	--trusted-root "$TEESTA_PRIVATE_ROOT" "${builder_identity[@]}"

# A build pulls the image, verifies it and runs in it by its digest.
docker image rm "$published_image" > /dev/null
"$release" build sev-snp "$scripted/payload" --output "$state/released" \
	"${private_args[@]}" --sign | tee "$state/released.log"
for line in "Pulling the builder image ${published_image}" "Verified the builder image ${published_repository}@${published_digest} with cosign" \
	"Builder image: ${published_repository}@${published_digest}"; do
	grep -q -F -- "$line" "$state/released.log" || { printf 'the build with the published builder image has no line: %s\n' "$line" >&2; exit 1; }
done
if grep -q 'Building the builder image' "$state/released.log"; then
	printf 'a release built a builder image although its published one verified\n' >&2
	exit 1
fi
recorded_builder="$(jq -cS '[.inputs[] | select(.name | startswith("builder-"))]' "$state/released/sev-snp/manifest.json")"
expected_builder="$(jq -cnS --arg reference "$published_image" --arg digest "$published_digest" \
	'[{name: "builder-image", kind: "image", reference: $reference, digest: $digest}]')"
if [[ "$recorded_builder" != "$expected_builder" ]]; then
	printf 'the record names the builder image as %s, want %s\n' "$recorded_builder" "$expected_builder" >&2
	exit 1
fi
if [[ "$(jq -r '.digest' "$release_cache/builders/sev-snp-${release_version}.json")" != "$published_digest" ]]; then
	printf 'the verified digest of the builder image was not remembered\n' >&2
	exit 1
fi
# The signed provenance carries the builder image, and the chain verifies.
"$release" verify "$state/released/sev-snp" --trusted-root "$TEESTA_PRIVATE_ROOT" "${builder_identity[@]}"
jq -c '.predicate.buildDefinition.resolvedDependencies' "$state/released/sev-snp/provenance.json" | grep -q -F -- "${published_digest#sha256:}" ||
	{ printf 'the provenance does not carry the digest of the builder image\n' >&2; exit 1; }

# The builder script of an add-on runs on top of the verified image, which
# is now used without the registry; the record names both images.
"$release" build sev-snp "$scripted/payload" --output "$state/layered" \
	--extension "$repo_root/tests/fixtures/extensions/guest-banner" | tee "$state/layered.log"
if grep -q 'Pulling the builder image' "$state/layered.log"; then
	printf 'a verified builder image was pulled again\n' >&2
	exit 1
fi
derived_pattern='^tee-builder-sev-snp:[0-9a-f]{12} sha256:[0-9a-f]{64}$'
if [[ "$(jq -r '.inputs[] | select(.name == "builder-base") | .reference + " " + .digest' "$state/layered/sev-snp/manifest.json")" != "${published_image} ${published_digest}" ]] ||
	[[ ! "$(jq -r '.inputs[] | select(.name == "builder-image") | .reference + " " + .digest' "$state/layered/sev-snp/manifest.json")" =~ $derived_pattern ]]; then
	printf 'the record of the layered build does not name the derived image and its published base:\n' >&2
	jq -c '.inputs' "$state/layered/sev-snp/manifest.json" >&2
	exit 1
fi

# A CLI that expects another signer refuses the image: nothing is built,
# and the pulled image is removed.
release_cli teesta-other-signer wrong@invalid.test
status=0
TEESTA_CACHE_DIR="$state/other-signer-cache" "$state/teesta-other-signer" build sev-snp > "$state/other-signer.out" 2> "$state/other-signer.err" || status=$?
if [[ "$status" -ne 1 ]] || ! grep -q 'was not verified for the signer wrong@invalid.test' "$state/other-signer.err" ||
	grep -q -e 'Builder image:' -e 'Building the builder image' "$state/other-signer.out"; then
	printf 'a builder image of another signer was not refused (exit %s)\n' "$status" >&2
	cat "$state/other-signer.out" "$state/other-signer.err" >&2
	exit 1
fi
if docker image inspect "$published_image" > /dev/null 2>&1 || [[ -e "$state/other-signer-cache/builders" ]]; then
	printf 'a refused builder image stayed in the Docker daemon or was remembered\n' >&2
	exit 1
fi
printf 'Rejected expected negative case: builder-image-of-another-signer\n'
printf 'The published builder image was pulled, verified, layered and recorded\n'

printf 'Private Sigstore end-to-end chain passed for %s\n' "$output/sev-snp"
