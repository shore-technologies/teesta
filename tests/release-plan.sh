#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=.github/release/plan.sh
source "${root}/.github/release/plan.sh"

checks=0
assert_plan() {
	local expected="$1"
	shift
	local actual
	actual="$(release_plan "$@")"
	if [[ "$actual" != "$expected" ]]; then
		printf 'release plan mismatch\nexpected:\n%s\nactual:\n%s\n' "$expected" "$actual" >&2
		exit 1
	fi
	checks=$((checks + 1))
}

expect_failure() {
	local expected="$1"
	shift
	local output
	if output="$(release_plan "$@" 2>&1)"; then
		printf 'expected release plan failure, got:\n%s\n' "$output" >&2
		exit 1
	fi
	if [[ "$output" != *"$expected"* ]]; then
		printf 'failure %q did not contain %q\n' "$output" "$expected" >&2
		exit 1
	fi
	checks=$((checks + 1))
}

assert_plan $'channel=canary\nversion=canary-0123456789ab\ntag=canary\nsigstore_instance=staging\nlatest=false' \
	main push "" 0123456789abcdef0123456789abcdef01234567 ""
assert_plan $'channel=rc\nversion=0.1.0-rc.1\ntag=v0.1.0-rc.1\nsigstore_instance=production\nlatest=false' \
	release/0.1.0 push "" "" ""
assert_plan $'channel=rc\nversion=0.1.1-rc.4\ntag=v0.1.1-rc.4\nsigstore_instance=production\nlatest=false' \
	release/0.1.0 push "" "" $'v0.1.0\nv0.1.1-rc.1\nv0.1.1-rc.3'
assert_plan $'channel=rc\nversion=0.1.2-rc.1\ntag=v0.1.2-rc.1\nsigstore_instance=production\nlatest=false' \
	release/0.1.0 push "" "" $'v0.1.0\nv0.1.1'
assert_plan $'channel=rc\nversion=2.1.4-rc.1\ntag=v2.1.4-rc.1\nsigstore_instance=production\nlatest=false' \
	release/2.0.0 push "" "" $'v1.9.9\nv2.0.0\nv2.1.3'
assert_plan $'channel=release\nversion=0.1.0\ntag=v0.1.0\nsigstore_instance=production\nlatest=true' \
	release/0.1.0 release "" "" ""
assert_plan $'channel=release\nversion=0.1.0\ntag=v0.1.0\nsigstore_instance=production\nlatest=true' \
	release/0.1.0 release "" "" $'v0.1.0-rc.1\nv0.1.0-rc.2\ncanary'
assert_plan $'channel=release\nversion=0.1.1\ntag=v0.1.1\nsigstore_instance=production\nlatest=true' \
	release/0.1.0 release "" "" $'v0.1.0'
assert_plan $'channel=release\nversion=0.1.1\ntag=v0.1.1\nsigstore_instance=production\nlatest=false' \
	release/0.1.0 release "" "" $'v0.1.0\nv0.2.0'
assert_plan $'channel=release\nversion=1.2.0\ntag=v1.2.0\nsigstore_instance=production\nlatest=false' \
	release/1.0.0 release 1.2.0 "" $'v1.1.4\nv2.0.0'
assert_plan $'channel=release\nversion=0.1.3\ntag=v0.1.3\nsigstore_instance=production\nlatest=true' \
	release/0.1.0 release 0.1.3 "" $'v0.1.0\nv0.1.2'
assert_plan $'channel=release\nversion=1.0.4\ntag=v1.0.4\nsigstore_instance=production\nlatest=false' \
	release/1.0.0 release 1.0.4 "" $'v1.0.3\nv2.0.0'
assert_plan $'channel=release\nversion=2.2.0\ntag=v2.2.0\nsigstore_instance=production\nlatest=true' \
	release/2.0.0 release 2.2.0 "" $'v2.0.0\nv2.1.3'

expect_failure 'unsupported release branch' dev push "" "" ""
expect_failure 'outside branch line' release/1.0.0 release 2.0.0 "" ""
expect_failure 'already exists' release/2.0.0 release 2.0.0 "" v2.0.0
expect_failure 'must be newer' release/1.0.0 release 1.0.2 "" $'v1.0.1\nv1.0.3'
expect_failure 'without leading zeroes' release/1.0.0 release 1.01.0 "" ""
expect_failure 'main supports push canaries only' main release "" 0123456789abcdef ""
expect_failure 'at least 12 hexadecimal' main push "" bad-sha ""
expect_failure 'unknown release mode' release/1.0.0 nightly "" "" ""

printf 'release-plan: %d cases passed\n' "$checks"