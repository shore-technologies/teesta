#!/usr/bin/env bash
set -euo pipefail

fuzz_time="${FUZZTIME:-3s}"
packages=(
	./internal/pipeline
	./internal/provenance
	./internal/signing
)

for package in "${packages[@]}"; do
	while IFS= read -r target; do
		[[ "$target" == Fuzz* ]] || continue
		printf 'Fuzzing %s/%s for %s\n' "$package" "$target" "$fuzz_time"
		go test "$package" -run='^$' -fuzz="^${target}$" -fuzztime="$fuzz_time"
	done < <(go test "$package" -list '^Fuzz')
done