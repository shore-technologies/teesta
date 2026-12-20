#!/usr/bin/env bash
# Decides what a commit on a branch is published as.
#
#   .github/release/plan.sh BRANCH [push|release] [VERSION] [SHA]
#
# main                 push     the rolling canary, signed on Sigstore staging
# release/MAJOR.MINOR.0  push     the next release candidate of the line
# release/MAJOR.MINOR.0  release  the next release of the line, or VERSION
#
# release/0.X.0 carries the versions 0.X.*; release/N.0.0 carries N.*.* from
# 1.0 on. The next version is the patch after the newest release tag of the
# line, or the version of the branch when the line has no release yet. Prints
# channel, version, tag, sigstore_instance and latest as name=value lines.
set -euo pipefail

release_latest_stable() {
	local tags="$1" line_major="$2" line_minor="$3" tag version major minor
	local versions=()
	while IFS= read -r tag; do
		[[ "$tag" =~ ^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || continue
		major="${BASH_REMATCH[1]}"
		minor="${BASH_REMATCH[2]}"
		version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
		if (( line_major == 0 )); then
			(( major == line_major && minor == line_minor )) || continue
		else
			(( major == line_major )) || continue
		fi
		versions+=("$version")
	done <<< "$tags"
	((${#versions[@]} > 0)) || return 1
	printf '%s\n' "${versions[@]}" | sort -V | tail -n 1
}

release_highest_stable() {
	local tags="$1" tag
	local versions=()
	while IFS= read -r tag; do
		[[ "$tag" =~ ^v((0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8}))$ ]] || continue
		versions+=("${BASH_REMATCH[1]}")
	done <<< "$tags"
	((${#versions[@]} > 0)) || return 1
	printf '%s\n' "${versions[@]}" | sort -V | tail -n 1
}

release_branch_version() {
	local branch="$1"
	[[ "$branch" =~ ^release/(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.0$ ]] || return 1
	printf '%s.%s.0\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
}

release_next_version() {
	local branch_version="$1" tags="$2" major minor patch latest
	major="${branch_version%%.*}"
	minor="${branch_version#*.}"
	minor="${minor%%.*}"
	if latest="$(release_latest_stable "$tags" "$major" "$minor")"; then
		IFS=. read -r major minor patch <<< "$latest"
		printf '%s.%s.%s\n' "$major" "$minor" "$((patch + 1))"
	else
		printf '%s\n' "$branch_version"
	fi
}

release_plan() {
	local branch="$1" mode="${2:-push}" requested="${3:-}" sha="${4:-}" tags="${5:-}"
	local branch_version next version tag channel instance latest=false rc_number=0 rc_tag rc_prefix
	if [[ "$branch" == "main" ]]; then
		[[ "$mode" == "push" && -z "$requested" ]] || { printf 'main supports push canaries only\n' >&2; return 2; }
		[[ "$sha" =~ ^[[:xdigit:]]{12,}$ ]] || { printf 'a commit SHA of at least 12 hexadecimal characters is required\n' >&2; return 2; }
		version="canary-${sha:0:12}"
		printf 'channel=canary\nversion=%s\ntag=canary\nsigstore_instance=staging\nlatest=false\n' "$version"
		return 0
	fi
	if ! branch_version="$(release_branch_version "$branch")"; then
		printf 'unsupported release branch %q; expected release/MAJOR.MINOR.0\n' "$branch" >&2
		return 2
	fi
	if [[ "$mode" == "push" ]]; then
		[[ -z "$requested" ]] || { printf 'push builds do not accept a version override\n' >&2; return 2; }
		next="$(release_next_version "$branch_version" "$tags")"
		rc_prefix="v${next}-rc."
		while IFS= read -r rc_tag; do
			[[ "$rc_tag" == "$rc_prefix"* ]] || continue
			rc_tag="${rc_tag#"$rc_prefix"}"
			[[ "$rc_tag" =~ ^[1-9][0-9]{0,8}$ ]] || continue
			(( rc_tag > rc_number )) && rc_number="$rc_tag"
		done <<< "$tags"
		version="${next}-rc.$((rc_number + 1))"
		channel=rc
		instance=production
	elif [[ "$mode" == "release" ]]; then
		next="$(release_next_version "$branch_version" "$tags")"
		version="${requested:-$next}"
		[[ "$version" =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || { printf 'release version must be MAJOR.MINOR.PATCH without leading zeroes\n' >&2; return 2; }
		while IFS= read -r tag; do
			[[ "$tag" != "v$version" ]] || { printf 'tag v%s already exists\n' "$version" >&2; return 2; }
		done <<< "$tags"
		local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" release_major="${branch_version%%.*}" release_minor="${branch_version#*.}"
		release_minor="${release_minor%%.*}"
		if (( release_major == 0 )); then
			(( major == release_major && minor == release_minor )) || { printf 'version %s is outside branch line %s\n' "$version" "$branch" >&2; return 2; }
		else
			(( major == release_major )) || { printf 'version %s is outside branch line %s\n' "$version" "$branch" >&2; return 2; }
		fi
		local current
		if current="$(release_latest_stable "$tags" "$release_major" "$release_minor")"; then
			[[ "$(printf '%s\n' "$current" "$version" | sort -V | tail -n 1)" == "$version" && "$version" != "$current" ]] || { printf 'release version %s must be newer than %s\n' "$version" "$current" >&2; return 2; }
		fi
		# The newest release of the repository is "latest": a release of an
		# older line never takes that over.
		local highest
		latest=true
		if highest="$(release_highest_stable "$tags")" && [[ "$(printf '%s\n' "$highest" "$version" | sort -V | tail -n 1)" != "$version" ]]; then
			latest=false
		fi
		channel=release
		instance=production
	else
		printf 'unknown release mode %q; expected push or release\n' "$mode" >&2
		return 2
	fi
	tag="v${version}"
	printf 'channel=%s\nversion=%s\ntag=%s\nsigstore_instance=%s\nlatest=%s\n' "$channel" "$version" "$tag" "$instance" "$latest"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	if (($# < 1 || $# > 4)); then
		printf 'Usage: %s BRANCH [push|release] [VERSION] [SHA]\n' "$0" >&2
		exit 2
	fi
	branch="$1"
	mode="${2:-push}"
	requested="${3:-}"
	sha="${4:-${GITHUB_SHA:-}}"
	# The tags of the repository, one per line. Without TEESTA_RELEASE_TAGS they
	# are the tags of this checkout.
	if [[ -n "${TEESTA_RELEASE_TAGS+set}" ]]; then
		tags="$TEESTA_RELEASE_TAGS"
	else
		tags="$(git tag --list 'v*')"
	fi
	release_plan "$branch" "$mode" "$requested" "$sha" "$tags"
fi