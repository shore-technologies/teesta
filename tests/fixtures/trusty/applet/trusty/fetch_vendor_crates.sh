#!/usr/bin/env bash
set -euo pipefail
vendor_dir="$1"
for crate in alpha beta; do
  mkdir -p "$vendor_dir/$crate/src"
  printf '%s\n' '// fixture vendor source' > "$vendor_dir/$crate/src/lib.rs"
done
