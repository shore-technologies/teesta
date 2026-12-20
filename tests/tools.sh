#!/usr/bin/env bash
# Installs the pinned tools of `make lint` and `make vuln` into a directory
# (default .tools/bin): golangci-lint, govulncheck, actionlint and ShellCheck.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
destination="${1:-${root}/.tools/bin}"
mkdir -p "$destination"
destination="$(cd "$destination" && pwd)"

golangci_lint_version=v2.14.0
govulncheck_version=v1.11.0
actionlint_version=v1.7.12
shellcheck_version=v0.11.0

# Built with the Go toolchain; a tool that needs a newer one than the project
# gets it from Go, which verifies what it downloads.
go_tool() {
	printf 'Installing %s\n' "$1"
	GOBIN="$destination" GOTOOLCHAIN=auto GOFLAGS='' go install "$1"
}
go_tool "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${golangci_lint_version}"
go_tool "golang.org/x/vuln/cmd/govulncheck@${govulncheck_version}"
go_tool "github.com/rhysd/actionlint/cmd/actionlint@${actionlint_version}"

case "$(uname -s).$(uname -m)" in
Linux.x86_64) platform=linux.x86_64 digest=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198 ;;
Linux.aarch64 | Linux.arm64) platform=linux.aarch64 digest=12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588 ;;
Darwin.arm64) platform=darwin.aarch64 digest=56affdd8de5527894dca6dc3d7e0a99a873b0f004d7aabc30ae407d3f48b0a79 ;;
Darwin.x86_64) platform=darwin.x86_64 digest=3c89db4edcab7cf1c27bff178882e0f6f27f7afdf54e859fa041fca10febe4c6 ;;
*)
	printf 'no pinned ShellCheck for %s %s; install ShellCheck %s yourself\n' "$(uname -s)" "$(uname -m)" "$shellcheck_version" >&2
	exit 1
	;;
esac
if [[ "$("${destination}/shellcheck" --version 2>/dev/null | sed -n 's/^version: //p')" == "${shellcheck_version#v}" ]]; then
	printf 'ShellCheck %s is installed\n' "$shellcheck_version"
	exit 0
fi
printf 'Installing ShellCheck %s\n' "$shellcheck_version"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
archive="shellcheck-${shellcheck_version}.${platform}.tar.xz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --output "${work}/${archive}" \
	"https://github.com/koalaman/shellcheck/releases/download/${shellcheck_version}/${archive}"
if command -v sha256sum >/dev/null 2>&1; then
	actual="$(sha256sum "${work}/${archive}" | cut -d ' ' -f 1)"
else
	actual="$(shasum -a 256 "${work}/${archive}" | cut -d ' ' -f 1)"
fi
if [[ "$actual" != "$digest" ]]; then
	printf 'ShellCheck archive checksum mismatch: expected %s, got %s\n' "$digest" "$actual" >&2
	exit 1
fi
tar -xJf "${work}/${archive}" -C "$work"
install -m 0755 "${work}/shellcheck-${shellcheck_version}/shellcheck" "${destination}/shellcheck"
