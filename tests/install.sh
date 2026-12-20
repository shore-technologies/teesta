#!/usr/bin/env bash
# Tests docs/public/install.sh against releases served from a local directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
installer="${TEESTA_INSTALLER:-${root}/docs/public/install.sh}"
tmp="$(mktemp -d)"
server_pid=""
cleanup() {
	[[ -z "$server_pid" ]] || kill "$server_pid" 2>/dev/null || true
	rm -rf -- "$tmp"
}
trap cleanup EXIT

checks=0
ok() {
	checks=$((checks + 1))
	printf 'ok %d - %s\n' "$checks" "$1"
}
die() {
	printf 'install test failed: %s\n' "$*" >&2
	exit 1
}

# A release: the four binaries (scripts that print their version), the
# checksum list and a stand-in for its signature bundle.
release() {
	local directory="${tmp}/releases/$1" version="$2" name
	mkdir -p "$directory"
	for name in teesta-linux-amd64 teesta-linux-arm64 teesta-darwin-amd64 teesta-darwin-arm64; do
		printf '#!/bin/sh\necho "teesta %s (%s, fixture)"\n' "$version" "${name#teesta-}" > "${directory}/${name}"
	done
	(cd "$directory" && sha256sum teesta-* > teesta_checksums.txt)
	printf '{"fixture":"bundle of %s"}\n' "$version" > "${directory}/teesta_checksums.txt.sigstore.json"
}
release latest/download 0.2.0
release download/v0.1.0 0.1.0
release download/v0.2.0 0.2.0
release download/v0.3.0-rc.1 0.3.0-rc.1
release download/canary canary-0123456789ab

python3 - "$tmp" <<'PY' &
import functools, http.server, pathlib, sys
root = pathlib.Path(sys.argv[1])
class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        with open(root / "requests.log", "a") as log:
            log.write(self.path + "\n")
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(root / "releases")))
(root / "port").write_text(str(server.server_address[1]))
server.serve_forever()
PY
server_pid=$!
for _ in $(seq 100); do [[ -s "${tmp}/port" ]] && break; sleep 0.1; done
[[ -s "${tmp}/port" ]] || die "the fixture server did not start"
base="http://127.0.0.1:$(<"${tmp}/port")"

# Only the tools named here are on PATH, so that a cosign or a second checksum
# tool of the machine does not change what a case tests.
toolbin() {
	local directory="$1" tool path
	shift
	mkdir -p "$directory"
	for tool in "$@"; do
		path="$(command -v "$tool")" || die "the test needs ${tool}"
		ln -sf "$path" "${directory}/${tool}"
	done
}
common=(sh curl awk cut grep mktemp rm cp mv chmod mkdir cat uname sed)
toolbin "${tmp}/bin" "${common[@]}" sha256sum

cat > "${tmp}/cosign" <<'EOF'
#!/bin/sh
{
	printf 'TUF_ROOT=%s\n' "${TUF_ROOT:-}"
	for argument in "$@"; do printf 'arg=%s\n' "$argument"; done
	printf 'end\n'
} >> "$COSIGN_LOG"
if [ "$1" = verify-blob ] && [ -n "${COSIGN_FAIL:-}" ]; then
	echo "Error: none of the expected identities matched what was in the certificate" >&2
	exit 1
fi
exit 0
EOF
chmod +x "${tmp}/cosign"
toolbin "${tmp}/bin-cosign" "${common[@]}" sha256sum
ln -s "${tmp}/cosign" "${tmp}/bin-cosign/cosign"

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) platform=linux-amd64 ;;
Linux-aarch64 | Linux-arm64) platform=linux-arm64 ;;
Darwin-x86_64) platform=darwin-amd64 ;;
Darwin-arm64) platform=darwin-arm64 ;;
*) die "the test does not know this platform" ;;
esac

# run SHELL PATH_DIR [VAR=VALUE ...]: installs into a fresh directory.
shell="sh"
install_dir=""
run() {
	local path="$1"
	shift
	install_dir="$(mktemp -d "${tmp}/install.XXXXXX")"
	: > "${tmp}/cosign.log"
	env -i PATH="$path" HOME="${tmp}/home" COSIGN_LOG="${tmp}/cosign.log" TEESTA_BASE_URL="$base" \
		TEESTA_INSTALL_DIR="$install_dir" "$@" "$shell" "$installer" > "${tmp}/stdout" 2> "${tmp}/stderr"
}
expect_failure() {
	local label="$1" pattern="$2"
	shift 2
	if run "$@"; then
		die "${label}: the installer succeeded: $(<"${tmp}/stderr")"
	fi
	grep -q -- "$pattern" "${tmp}/stderr" || die "${label}: the message does not contain '${pattern}': $(<"${tmp}/stderr")"
	[[ -z "$(ls -A "$install_dir")" ]] || die "${label}: something was installed: $(ls -A "$install_dir")"
	ok "$label"
}
installed() {
	[[ -x "${install_dir}/teesta" ]] || die "$1: no executable teesta in the install directory: $(<"${tmp}/stderr")"
	[[ "$("${install_dir}/teesta" version)" == "teesta $2 (${platform}, fixture)" ]] ||
		die "$1: installed $("${install_dir}/teesta" version), want version $2 for ${platform}"
	[[ "$(ls -A "$install_dir")" == teesta ]] || die "$1: left other files behind: $(ls -A "$install_dir")"
	[[ ! -s "${tmp}/stdout" ]] || die "$1: wrote to standard output: $(<"${tmp}/stdout")"
}

shells=(sh)
for candidate in dash bash; do
	if command -v "$candidate" >/dev/null 2>&1; then shells+=("$candidate"); fi
done
for shell in "${shells[@]}"; do
	toolbin "${tmp}/bin" "$shell"
	run "${tmp}/bin" || die "latest with ${shell}: $(<"${tmp}/stderr")"
	installed "latest with ${shell}" 0.2.0
	grep -q 'signature of the checksum list was NOT checked' "${tmp}/stderr" || die "${shell}: no note that the signature was not checked"
	grep -q "installed teesta 0.2.0 .* to ${install_dir}/teesta" "${tmp}/stderr" || die "${shell}: no installation line"
	ok "${shell}: the latest release is installed after a checksum comparison, with a note that no signature was checked"
done
shell="sh"

for version in 0.1.0 v0.1.0 0.3.0-rc.1; do
	run "${tmp}/bin" TEESTA_VERSION="$version" || die "version ${version}: $(<"${tmp}/stderr")"
	installed "version ${version}" "${version#v}"
done
ok "a release and a release candidate are installed by version, with or without the v"

run "${tmp}/bin-cosign" || die "latest with cosign: $(<"${tmp}/stderr")"
installed "latest with cosign" 0.2.0
grep -q 'checksum and signature verified' "${tmp}/stderr" || die "no line that the signature was verified"
identity="$(sed -n '/^arg=--certificate-identity-regexp$/{n;s/^arg=//p;}' "${tmp}/cosign.log")"
[[ "$(grep -c '^arg=verify-blob$' "${tmp}/cosign.log")" == 1 ]] || die "cosign verify-blob was not run once: $(<"${tmp}/cosign.log")"
issuer="$(sed -n '/^arg=--certificate-oidc-issuer$/{n;s/^arg=//p;}' "${tmp}/cosign.log")"
[[ "$issuer" == https://token.actions.githubusercontent.com ]] || die "the issuer was not required: $(<"${tmp}/cosign.log")"
if grep -q '^arg=initialize$' "${tmp}/cosign.log"; then die "a release was checked against other trust data than cosign's default"; fi
grep -q '^TUF_ROOT=$' "${tmp}/cosign.log" || die "TUF_ROOT was set for a release"
bundle="$(sed -n '/^arg=--bundle$/{n;s/^arg=//p;}' "${tmp}/cosign.log")"
[[ "$bundle" == */teesta_checksums.txt.sigstore.json ]] || die "the bundle of the checksum list was not passed: ${bundle}"
for accepted in release/0.1.0 release/1.0.0 release/12.0.0; do
	grep -Eq -- "$identity" <<< "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/${accepted}" ||
		die "the release identity ${identity} does not accept ${accepted}"
done
for rejected in \
	"https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/main" \
	"https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/release/0.1.1" \
	"https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/release/0.1.0-x" \
	"https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/feature/release/0.1.0" \
	"https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/tags/release/0.1.0" \
	"https://github.com/shore-technologies/teesta/.github/workflows/ci.yml@refs/heads/release/0.1.0" \
	"https://github.com/shore-technologies/teesta/.github/workflows/publishXyml@refs/heads/release/0.1.0" \
	"https://github.com/someone-else/teesta/.github/workflows/publish.yml@refs/heads/release/0.1.0" \
	"https://github.com/shore-technologies/teesta-fork/.github/workflows/publish.yml@refs/heads/release/0.1.0" \
	"xhttps://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/release/0.1.0"; do
	if grep -Eq -- "$identity" <<< "$rejected"; then die "the release identity ${identity} accepts ${rejected}"; fi
done
ok "with cosign, a release must be signed by the publish workflow on a release branch"

run "${tmp}/bin-cosign" TEESTA_VERSION=canary || die "canary with cosign: $(<"${tmp}/stderr")"
installed canary canary-0123456789ab
grep -q '^arg=--staging$' "${tmp}/cosign.log" || die "the canary was not checked against the staging instance: $(<"${tmp}/cosign.log")"
tuf_roots="$(grep '^TUF_ROOT=' "${tmp}/cosign.log" | sort -u)"
[[ "$tuf_roots" == TUF_ROOT=/*/sigstore-staging && "$tuf_roots" != *"${tmp}/home"* ]] || die "staging trust data went to ${tuf_roots}"
[[ ! -e "${tmp}/home/.sigstore" ]] || die "the trust data of the user was touched"
identity="$(sed -n '/^arg=--certificate-identity-regexp$/{n;s/^arg=//p;}' "${tmp}/cosign.log")"
grep -Eq -- "$identity" <<< "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/main" || die "the canary identity ${identity} does not accept main"
if grep -Eq -- "$identity" <<< "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/release/0.1.0"; then
	die "the canary identity accepts a release branch"
fi
if grep -Eq -- "$identity" <<< "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/main-2"; then
	die "the canary identity accepts another branch"
fi
ok "a canary is checked against the staging instance and main, in trust data of its own"

expect_failure "a signature that does not verify installs nothing" 'signature of the checksum list did not verify' "${tmp}/bin-cosign" COSIGN_FAIL=1
grep -q 'none of the expected identities matched' "${tmp}/stderr" || die "cosign's message was not shown"
expect_failure "TEESTA_VERIFY=cosign without cosign installs nothing" 'needs cosign on PATH' "${tmp}/bin" TEESTA_VERIFY=cosign

run "${tmp}/bin-cosign" TEESTA_VERIFY=checksum || die "checksum only: $(<"${tmp}/stderr")"
installed "checksum only" 0.2.0
[[ ! -s "${tmp}/cosign.log" ]] || die "cosign ran although TEESTA_VERIFY=checksum"
ok "TEESTA_VERIFY=checksum does not run cosign"

expect_failure "an unknown TEESTA_VERIFY is refused" 'TEESTA_VERIFY must be' "${tmp}/bin" TEESTA_VERIFY=none

# A binary that differs from the checksum list, in a release of its own.
release download/v9.9.9 9.9.9
printf '#!/bin/sh\necho tampered\n' > "${tmp}/releases/download/v9.9.9/teesta-${platform}"
expect_failure "a download that differs from the checksum list installs nothing" 'checksum mismatch' "${tmp}/bin" TEESTA_VERSION=9.9.9
expect_failure "the mismatch is found before cosign is asked" 'checksum mismatch' "${tmp}/bin-cosign" TEESTA_VERSION=9.9.9
[[ ! -s "${tmp}/cosign.log" ]] || die "cosign ran for a download with a wrong checksum"

release download/v9.9.8 9.9.8
grep -v "teesta-${platform}\$" "${tmp}/releases/download/v9.9.8/teesta_checksums.txt" > "${tmp}/list"
cp "${tmp}/list" "${tmp}/releases/download/v9.9.8/teesta_checksums.txt"
expect_failure "a checksum list without the binary installs nothing" 'has no entry' "${tmp}/bin" TEESTA_VERSION=9.9.8
release download/v9.9.7 9.9.7
printf '%064d  teesta-%s\n' 0 "$platform" >> "${tmp}/releases/download/v9.9.7/teesta_checksums.txt"
expect_failure "a checksum list with two entries for the binary installs nothing" 'more than one entry' "${tmp}/bin" TEESTA_VERSION=9.9.7
release download/v9.9.6 9.9.6
printf 'short  teesta-%s\n' "$platform" > "${tmp}/releases/download/v9.9.6/teesta_checksums.txt"
expect_failure "a malformed checksum installs nothing" 'malformed' "${tmp}/bin" TEESTA_VERSION=9.9.6

expect_failure "a release that does not exist installs nothing" 'download failed' "${tmp}/bin" TEESTA_VERSION=7.7.7
mv "${tmp}/releases/latest" "${tmp}/releases/latest.away"
expect_failure "without a latest release the message names the canary" 'TEESTA_VERSION=canary' "${tmp}/bin"
mv "${tmp}/releases/latest.away" "${tmp}/releases/latest"
for version in 1.0 1.0.0.0 01.0.0 1.0.0-beta 1.0.0-rc.0 ../canary 'canary/../v0.1.0' '0.1.0;id' latest/x; do
	: > "${tmp}/requests.log"
	expect_failure "the version '${version}' is refused" 'TEESTA_VERSION must be' "${tmp}/bin" TEESTA_VERSION="$version"
	[[ ! -s "${tmp}/requests.log" ]] || die "a request was made for the version '${version}': $(<"${tmp}/requests.log")"
done

# Other machines, by the answers of uname.
fake_uname() {
	local directory="${tmp}/bin-$1-$2"
	toolbin "$directory" "${common[@]}" sha256sum
	rm "${directory}/uname"
	# shellcheck disable=SC2016 # the stand-in reads its own arguments when it runs
	printf '#!/bin/sh\ncase "$1" in -s) echo %s ;; -m) echo %s ;; esac\n' "$1" "$2" > "${directory}/uname"
	chmod +x "${directory}/uname"
	printf '%s\n' "$directory"
}
for machine in "Linux aarch64 linux-arm64" "Linux arm64 linux-arm64" "Darwin arm64 darwin-arm64" "Darwin x86_64 darwin-amd64" "Linux amd64 linux-amd64"; do
	read -r system hardware want <<< "$machine"
	run "$(fake_uname "$system" "$hardware")" || die "${system} ${hardware}: $(<"${tmp}/stderr")"
	[[ "$("${install_dir}/teesta" version)" == "teesta 0.2.0 (${want}, fixture)" ]] || die "${system} ${hardware} got $("${install_dir}/teesta" version)"
done
ok "the binary of the machine is chosen from the answers of uname"
expect_failure "another operating system is refused" 'unsupported operating system FreeBSD' "$(fake_uname FreeBSD x86_64)"
expect_failure "another architecture is refused" 'unsupported architecture riscv64' "$(fake_uname Linux riscv64)"

# shasum where there is no sha256sum, as on macOS.
toolbin "${tmp}/bin-shasum" "${common[@]}"
real_sha256sum="$(command -v sha256sum)"
# shellcheck disable=SC2016 # the stand-in reads its own arguments when it runs
printf '#!/bin/sh\n[ "$1" = -a ] && [ "$2" = 256 ] || exit 2\nexec %s "$3"\n' "$real_sha256sum" > "${tmp}/bin-shasum/shasum"
chmod +x "${tmp}/bin-shasum/shasum"
run "${tmp}/bin-shasum" || die "shasum: $(<"${tmp}/stderr")"
installed shasum 0.2.0
ok "shasum is used where sha256sum is missing"
toolbin "${tmp}/bin-nosum" "${common[@]}"
expect_failure "without a checksum tool nothing is installed" 'sha256sum or shasum is required' "${tmp}/bin-nosum"

# An installed binary is replaced, and kept when the new one is refused.
run "${tmp}/bin" TEESTA_VERSION=0.1.0 || die "first installation: $(<"${tmp}/stderr")"
kept="$install_dir"
env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="$kept" sh "$installer" 2> "${tmp}/stderr" ||
	die "upgrade: $(<"${tmp}/stderr")"
[[ "$("${kept}/teesta" version)" == "teesta 0.2.0 (${platform}, fixture)" && "$(ls -A "$kept")" == teesta ]] || die "the binary was not replaced"
if env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="$kept" TEESTA_VERSION=9.9.9 sh "$installer" 2> "${tmp}/stderr"; then
	die "a tampered upgrade succeeded"
fi
[[ "$("${kept}/teesta" version)" == "teesta 0.2.0 (${platform}, fixture)" && "$(ls -A "$kept")" == teesta ]] || die "a refused upgrade changed the installed binary"
ok "an installed binary is replaced by a good download and kept when the download is refused"

# The directory is created, and the note about PATH is given when needed.
target="${tmp}/new/nested/bin"
env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="$target" sh "$installer" 2> "${tmp}/stderr" || die "new directory: $(<"${tmp}/stderr")"
[[ -x "${target}/teesta" ]] || die "no binary in a new directory: $(<"${tmp}/stderr")"
grep -q "${target} is not on PATH" "${tmp}/stderr" || die "no note about PATH: $(<"${tmp}/stderr")"
env -i PATH="${tmp}/bin:${target}" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="$target" sh "$installer" 2> "${tmp}/stderr" || die "directory on PATH: $(<"${tmp}/stderr")"
if grep -q 'is not on PATH' "${tmp}/stderr"; then die "a note about PATH for a directory that is on it"; fi
mkdir -p "${tmp}/readonly"
chmod 0555 "${tmp}/readonly"
if [[ "$(id -u)" != 0 ]]; then
	if env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="${tmp}/readonly" sh "$installer" 2> "${tmp}/stderr"; then
		die "an installation into a read-only directory succeeded"
	fi
	grep -q 'cannot write to' "${tmp}/stderr" || die "read-only directory: $(<"${tmp}/stderr")"
fi
chmod 0755 "${tmp}/readonly"
if [[ ! -w /usr/local/bin ]]; then
	env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" sh "$installer" 2> "${tmp}/stderr" || die "default directory: $(<"${tmp}/stderr")"
	[[ -x "${tmp}/home/.local/bin/teesta" ]] || die "the default directory of a user without rights on /usr/local/bin is not \$HOME/.local/bin"
fi
ok "the install directory is created, refused when read-only, and defaults to \$HOME/.local/bin"

# A script that was cut off in transit does nothing.
size="$(wc -c < "$installer")"
for part in 4 2; do
	head -c "$((size / part))" "$installer" > "${tmp}/cut.sh"
	target="${tmp}/cut-${part}"
	mkdir "$target"
	env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="$target" sh "${tmp}/cut.sh" > /dev/null 2>&1 || true
	[[ -z "$(ls -A "$target")" ]] || die "a script cut to 1/${part} installed something"
done
head -n -1 "$installer" > "${tmp}/cut.sh"
: > "${tmp}/requests.log"
env -i PATH="${tmp}/bin" HOME="${tmp}/home" TEESTA_BASE_URL="$base" TEESTA_INSTALL_DIR="${tmp}/cut-last" sh "${tmp}/cut.sh" > /dev/null 2>&1 || true
[[ ! -e "${tmp}/cut-last" && ! -s "${tmp}/requests.log" ]] || die "a script without its last line did something"
ok "a script that was cut off in transit does nothing"

# Without a base address the releases of the repository are asked, over HTTPS
# only. A stand-in for curl records what it is asked for.
toolbin "${tmp}/bin-curl" "${common[@]}" sha256sum
rm "${tmp}/bin-curl/curl"
cat > "${tmp}/bin-curl/curl" <<'EOF'
#!/bin/sh
output="" address=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--output) output="$2"; shift ;;
	--proto | --proto-redir) printf '%s %s\n' "$1" "$2" >> "$CURL_LOG"; shift ;;
	--retry) shift ;;
	http*) address="$1" ;;
	esac
	shift
done
printf 'address %s\n' "$address" >> "$CURL_LOG"
cp "${FIXTURE}/latest/download/${address##*/}" "$output"
EOF
chmod +x "${tmp}/bin-curl/curl"
target="${tmp}/default-address"
env -i PATH="${tmp}/bin-curl" HOME="${tmp}/home" CURL_LOG="${tmp}/curl.log" FIXTURE="${tmp}/releases" TEESTA_INSTALL_DIR="$target" \
	sh "$installer" 2> "${tmp}/stderr" || die "default address: $(<"${tmp}/stderr")"
[[ "$(grep -c '^address https://github.com/shore-technologies/teesta/releases/latest/download/' "${tmp}/curl.log")" == 2 ]] ||
	die "the releases of the repository were not asked: $(<"${tmp}/curl.log")"
if grep -v -e '^address https://' -e '^--proto =https$' -e '^--proto-redir =https$' "${tmp}/curl.log"; then
	die "a download was not limited to HTTPS"
fi
[[ "$(grep -c '^--proto-redir =https$' "${tmp}/curl.log")" == 2 ]] || die "redirects were not limited to HTTPS: $(<"${tmp}/curl.log")"
ok "without a base address the releases of the repository are asked, over HTTPS only"

printf 'install: %d checks passed\n' "$checks"
