#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: fetch-packer.sh VERSION DESTINATION}"
destination="${2:?usage: fetch-packer.sh VERSION DESTINATION}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  printf 'invalid Packer version: %s\n' "$version" >&2
  exit 2
}

binary_has_expected_version() {
  local binary="$1" output
  output="$("$binary" version 2>/dev/null)" || return 1
  [[ "${output%%$'\n'*}" == "Packer v${version}" ]]
}

if [[ -x "$destination" ]] && binary_has_expected_version "$destination"; then
  printf 'Packer %s is already available at %s\n' "$version" "$destination"
  exit 0
fi

for command in curl unzip tr; do
  command -v "$command" >/dev/null 2>&1 || {
    printf 'required command is missing: %s\n' "$command" >&2
    exit 1
  }
done

os="$(uname -s)"
case "$os" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) printf 'unsupported Packer host operating system: %s\n' "$os" >&2; exit 1 ;;
esac

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) printf 'unsupported Packer host architecture: %s\n' "$arch" >&2; exit 1 ;;
esac

platform="${os}_${arch}"
archive_name="packer_${version}_${platform}.zip"
expected_sha256="${PACKER_SHA256:-}"
if [[ -z "$expected_sha256" ]]; then
  case "${version}:${platform}" in
    1.16.3:linux_amd64) expected_sha256=9d625866a239583652e6ea210234abfd6416a27459cd482e5a03a845b9726d6c ;;
    1.16.3:linux_arm64) expected_sha256=47f27ba2f2b313fc259e549d6bf9512b8f2a10fda9fdf4abd6aff8f267e7a032 ;;
    1.16.3:darwin_amd64) expected_sha256=b524e8aba9083ecc1945a9c1de28846e141caad36dca8ee6700b24d3bac580b3 ;;
    1.16.3:darwin_arm64) expected_sha256=ff6184d8c9c633c177d6b6e96965cf735fdfb797d9401d14ab0d7644850a2e08 ;;
    *)
      printf 'no pinned SHA-256 for Packer %s on %s; set PACKER_SHA256 or use PACKER=<system packer>\n' \
        "$version" "$platform" >&2
      exit 1
      ;;
  esac
fi
[[ "$expected_sha256" =~ ^[[:xdigit:]]{64}$ ]] || {
  printf 'PACKER_SHA256 must be a 64-character hexadecimal digest\n' >&2
  exit 2
}
expected_sha256="$(printf '%s' "$expected_sha256" | tr '[:upper:]' '[:lower:]')"

if command -v sha256sum >/dev/null 2>&1; then
  checksum_command=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  checksum_command=shasum
else
  printf 'required command is missing: sha256sum or shasum\n' >&2
  exit 1
fi

destination_dir="$(dirname "$destination")"
tools_dir="$(dirname "$destination_dir")"
mkdir -p "$tools_dir"
tmp_dir="$(mktemp -d "${tools_dir}/.packer-download.XXXXXX")"
trap 'rm -rf -- "$tmp_dir"' EXIT

releases_url="${PACKER_RELEASES_URL:-https://releases.hashicorp.com/packer/${version}}"
archive="${tmp_dir}/${archive_name}"
curl --fail --location --silent --show-error \
  "${releases_url%/}/${archive_name}" --output "$archive"

if [[ "$checksum_command" == sha256sum ]]; then
  actual_sha256="$(sha256sum "$archive")"
else
  actual_sha256="$(shasum -a 256 "$archive")"
fi
actual_sha256="${actual_sha256%% *}"
actual_sha256="$(printf '%s' "$actual_sha256" | tr '[:upper:]' '[:lower:]')"
[[ "$actual_sha256" == "$expected_sha256" ]] || {
  printf 'Packer archive checksum mismatch: expected %s, got %s\n' \
    "$expected_sha256" "$actual_sha256" >&2
  exit 1
}

unzip -p "$archive" packer > "${tmp_dir}/packer"
chmod 0755 "${tmp_dir}/packer"
binary_has_expected_version "${tmp_dir}/packer" || {
  printf 'downloaded Packer binary does not report version %s\n' "$version" >&2
  exit 1
}

mkdir -p "$destination_dir"
mv -f -- "${tmp_dir}/packer" "$destination"
printf 'Installed Packer %s at %s\n' "$version" "$destination"
