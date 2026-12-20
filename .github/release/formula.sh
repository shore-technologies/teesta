#!/usr/bin/env bash
set -euo pipefail

version="${1:?version is required}"
dist_dir="${2:?distribution directory is required}"
output="${3:?output formula path is required}"
version="${version#v}"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
	printf 'Homebrew formula requires a stable MAJOR.MINOR.PATCH version\n' >&2
	exit 2
}
tag="v${version}"
digest() {
	sha256sum "$dist_dir/$1" | cut -d ' ' -f 1
}
mkdir -p "$(dirname "$output")"
cat > "$output" <<EOF
class Teesta < Formula
  desc "Build and verify trusted execution environment images"
  homepage "https://teesta.io"
  version "${version}"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/shore-technologies/teesta/releases/download/${tag}/teesta-darwin-arm64"
      sha256 "$(digest teesta-darwin-arm64)"
    end
    on_intel do
      url "https://github.com/shore-technologies/teesta/releases/download/${tag}/teesta-darwin-amd64"
      sha256 "$(digest teesta-darwin-amd64)"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/shore-technologies/teesta/releases/download/${tag}/teesta-linux-arm64"
      sha256 "$(digest teesta-linux-arm64)"
    end
    on_intel do
      url "https://github.com/shore-technologies/teesta/releases/download/${tag}/teesta-linux-amd64"
      sha256 "$(digest teesta-linux-amd64)"
    end
  end

  def install
    os = OS.mac? ? "darwin" : "linux"
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "teesta-#{os}-#{arch}" => "teesta"
  end

  test do
    assert_match "teesta #{version}", shell_output("#{bin}/teesta version")
  end
end
EOF