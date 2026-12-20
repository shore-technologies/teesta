#!/usr/bin/env bash
# Builds everything a release publishes into an empty directory: the four
# binaries, Debian and RPM packages, one SBOM per binary, the checksum list,
# the Homebrew formula of a release, and a record of what was built.
#
#   .github/release/build.sh VERSION [COMMIT] [OUTPUT_DIR]
#
# VERSION is what `teesta version` prints: canary-<12 hex>, X.Y.Z-rc.N or
# X.Y.Z. The file names are the same for every version, so that a download
# address does not change from one release to the next.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
version="${1:?version is required}"
commit="${2:-$(git -C "$root" rev-parse HEAD)}"
output="${3:-${DIST_DIR:-$root/dist}}"
go_bin="${GO:-go}"
nfpm_version="v2.49.1"
cyclonedx_version="v1.12.0"

[[ "$version" =~ ^(canary-[[:xdigit:]]{12}|(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?)$ ]] || {
	printf 'unsupported distribution version %q\n' "$version" >&2
	exit 2
}
[[ "$commit" =~ ^[[:xdigit:]]{12,40}$ ]] || { printf 'commit must be a full or shortened hexadecimal SHA\n' >&2; exit 2; }
[[ "$output" = /* ]] || output="$root/$output"
mkdir -p "$output"
if [[ -n "$(find "$output" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
	printf 'distribution directory must be empty: %s\n' "$output" >&2
	exit 2
fi

# A package version starts with a number; a canary sorts before every release.
package_version="$version"
if [[ "$version" == canary-* ]]; then
	package_version="0.0.0-canary.${version#canary-}"
fi

# Packages carry the time of the commit, so that a rebuild gives the same files.
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
	SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct "$commit" 2>/dev/null || printf 0)"
fi
export SOURCE_DATE_EPOCH

# The packaging tools are pinned by version and may need a newer Go toolchain
# than the one that builds teesta; Go fetches and verifies it for them only.
tool() {
	GOTOOLCHAIN=auto GOFLAGS='' "$go_bin" run "$@"
}

platforms=(linux-amd64 linux-arm64 darwin-amd64 darwin-arm64)
files=()
for platform in "${platforms[@]}"; do
	asset="teesta-${platform}"
	printf 'Building %s\n' "$asset"
	GOOS="${platform%%-*}" GOARCH="${platform##*-}" CGO_ENABLED=0 "$go_bin" build -trimpath \
		-ldflags="-s -w -X main.version=${version}" -o "$output/$asset" ./cmd/teesta
	chmod 0755 "$output/$asset"
	tool "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@${cyclonedx_version}" \
		bin -noserial -notimestamp -json -output "$output/${asset}.cdx.json" -version "$version" "$output/$asset"
	files+=("$asset" "${asset}.cdx.json")
done

for arch in amd64 arm64; do
	for packager in deb rpm; do
		TEESTA_PACKAGE_BINARY="$output/teesta-linux-${arch}" NFPM_ARCH="$arch" VERSION="$package_version" \
			tool "github.com/goreleaser/nfpm/v2/cmd/nfpm@${nfpm_version}" package \
			--config "$root/.github/release/nfpm.yaml" --packager "$packager" --target "$output/teesta-${arch}.${packager}"
		files+=("teesta-${arch}.${packager}")
	done
done

(
	cd "$output"
	sha256sum "${files[@]}" > teesta_checksums.txt
)

if [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
	bash "$root/.github/release/formula.sh" "$version" "$output" "$output/teesta.rb"
fi
python3 "$root/.github/release/provenance.py" "$root" "$output" "$version" "$commit" "$nfpm_version" "$cyclonedx_version"
printf 'Release artifacts written to %s\n' "$output"
