#!/bin/sh
# Installs the teesta binary of a release.
#
#   curl -fsSL https://teesta.io/install.sh | sh
#   curl -fsSL https://teesta.io/install.sh | TEESTA_VERSION=0.1.0 sh
#
# Settings, as environment variables:
#   TEESTA_VERSION      latest (default), canary, or a version such as 0.1.0 or 0.1.0-rc.1
#   TEESTA_INSTALL_DIR  where the binary goes (default /usr/local/bin when it
#                       can be written, otherwise $HOME/.local/bin)
#   TEESTA_VERIFY       auto (default): check the signature when cosign is installed
#                       cosign: fail unless the signature was checked
#                       checksum: compare the checksum only
#
# The checksum of the download is always compared with the checksum list of
# the release. That list is signed; without cosign its signature is not
# checked, and the script says so.
set -eu

# Everything runs from main, called on the last line, so that a script cut off
# in transit does nothing.
main() {
	repository="shore-technologies/teesta"
	base_url="${TEESTA_BASE_URL:-https://github.com/${repository}/releases}"
	version="${TEESTA_VERSION:-latest}"
	verify="${TEESTA_VERIFY:-auto}"
	issuer="https://token.actions.githubusercontent.com"
	# Releases are signed by the publish workflow on a release branch, canaries by
	# the same workflow on main. These are regular expressions for cosign.
	signer='^https://github\.com/shore-technologies/teesta/\.github/workflows/publish\.yml@refs/heads/'
	release_signer="${signer}release/[0-9]+\\.[0-9]+\\.0\$"
	canary_signer="${signer}main\$"

	say() {
		printf 'teesta-install: %s\n' "$*" >&2
	}

	fail() {
		say "$*"
		exit 1
	}

	need() {
		command -v "$1" >/dev/null 2>&1 || fail "$1 is required"
	}

	case "$verify" in
	auto | cosign | checksum) ;;
	*) fail "TEESTA_VERIFY must be auto, cosign or checksum, not '$verify'" ;;
	esac

	case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "unsupported operating system $(uname -s); releases exist for Linux and macOS" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "unsupported architecture $(uname -m); releases exist for amd64 and arm64" ;;
	esac
	asset="teesta-${os}-${arch}"

	case "$version" in
	latest)
		channel=release
		download="${base_url}/latest/download"
		;;
	canary)
		channel=canary
		download="${base_url}/download/canary"
		;;
	*)
		version="${version#v}"
		if ! printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'; then
			fail "TEESTA_VERSION must be latest, canary or a version such as 0.1.0 or 0.1.0-rc.1, not '$version'"
		fi
		channel=release
		download="${base_url}/download/v${version}"
		;;
	esac

	need curl
	if command -v sha256sum >/dev/null 2>&1; then
		digest() { sha256sum "$1" | cut -d ' ' -f 1; }
	elif command -v shasum >/dev/null 2>&1; then
		digest() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
	else
		fail "sha256sum or shasum is required"
	fi

	if [ "$verify" = cosign ] && ! command -v cosign >/dev/null 2>&1; then
		fail "TEESTA_VERIFY=cosign needs cosign on PATH; see https://docs.sigstore.dev/cosign/system_config/installation/"
	fi

	directory="${TEESTA_INSTALL_DIR:-}"
	if [ -z "$directory" ]; then
		if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
			directory=/usr/local/bin
		else
			[ -n "${HOME:-}" ] || fail "set TEESTA_INSTALL_DIR; HOME is not set"
			directory="${HOME}/.local/bin"
		fi
	fi

	work="$(mktemp -d)"
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM

	# Only HTTPS, also after a redirect, unless the base address was set to plain
	# HTTP on purpose.
	case "$base_url" in
	http://*) protocols='=http,https' ;;
	*) protocols='=https' ;;
	esac
	fetch() {
		curl --fail --silent --show-error --location --proto "$protocols" --proto-redir "$protocols" --retry 3 --output "$2" "$1" ||
			fail "download failed: $1${3:+; $3}"
	}

	say "downloading ${asset} (${version}) from ${download}"
	# There is no latest release until the first release is made.
	hint=
	[ "$version" != latest ] || hint="if TEESTA has no release yet, install the canary with TEESTA_VERSION=canary"
	fetch "${download}/${asset}" "${work}/${asset}" "$hint"
	fetch "${download}/teesta_checksums.txt" "${work}/teesta_checksums.txt"

	expected="$(awk -v name="$asset" '$2 == name || $2 == "*" name { print $1 }' "${work}/teesta_checksums.txt")"
	case "$expected" in
	"") fail "the checksum list of the release has no entry for ${asset}" ;;
	*[!0-9a-f]*) fail "the checksum list of the release has more than one entry, or a malformed one, for ${asset}" ;;
	esac
	[ "${#expected}" -eq 64 ] || fail "the checksum list of the release has a malformed entry for ${asset}"
	actual="$(digest "${work}/${asset}")"
	[ "$actual" = "$expected" ] || fail "checksum mismatch for ${asset}: expected ${expected}, got ${actual}; nothing was installed"

	if [ "$verify" != checksum ] && command -v cosign >/dev/null 2>&1; then
		fetch "${download}/teesta_checksums.txt.sigstore.json" "${work}/teesta_checksums.txt.sigstore.json"
		if [ "$channel" = canary ]; then
			# Canaries are signed on the Sigstore staging instance, from main. Its
			# trust data goes to a directory of its own, not to the user's.
			TUF_ROOT="${work}/sigstore-staging"
			export TUF_ROOT
			cosign initialize --staging >/dev/null 2>&1 || fail "cosign could not fetch the trust data of the Sigstore staging instance"
			identity="$canary_signer"
		else
			identity="$release_signer"
		fi
		cosign verify-blob \
			--bundle "${work}/teesta_checksums.txt.sigstore.json" \
			--certificate-identity-regexp "$identity" \
			--certificate-oidc-issuer "$issuer" \
			"${work}/teesta_checksums.txt" >/dev/null 2>"${work}/cosign.log" || {
			cat "${work}/cosign.log" >&2
			fail "the signature of the checksum list did not verify; nothing was installed"
		}
		say "checksum and signature verified"
	else
		say "checksum verified; the signature of the checksum list was NOT checked (install cosign, or set TEESTA_VERIFY=cosign to require it)"
	fi

	mkdir -p "$directory" || fail "cannot create ${directory}; set TEESTA_INSTALL_DIR"
	[ -w "$directory" ] || fail "cannot write to ${directory}; set TEESTA_INSTALL_DIR or run with the rights to write there"
	chmod 0755 "${work}/${asset}"
	# Written next to the destination and renamed, so a running teesta is never
	# half replaced.
	cp "${work}/${asset}" "${directory}/.teesta.install.$$"
	mv -f "${directory}/.teesta.install.$$" "${directory}/teesta"

	installed="$("${directory}/teesta" version 2>/dev/null)" || fail "${directory}/teesta was installed but does not run on this machine"
	say "installed ${installed} to ${directory}/teesta"
	case ":${PATH}:" in
	*":${directory}:"*) ;;
	*) say "${directory} is not on PATH; add it to run teesta by name" ;;
	esac
}

main "$@"
