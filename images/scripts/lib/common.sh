#!/usr/bin/env bash

log() {
  printf '[images] %s\n' "$*"
}

die() {
  printf '[images] ERROR: %s\n' "$*" >&2
  exit 1
}

require_value() {
  local name="$1"
  [[ -n "${!name:-}" ]] || die "required environment variable ${name} is not set"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

sha256_file() {
  sha256sum "$1" | cut -d' ' -f1
}

sha384_file() {
  sha384sum "$1" | cut -d' ' -f1
}

# Digest of a directory tree: the SHA-256 of the sorted per-file SHA-256 list.
sha256_tree() {
  (
    cd "$1" || exit 1
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1
  )
}

verify_sha256() {
  local file="$1" expected="$2" label="$3" actual
  [[ -n "$expected" ]] || die "no SHA-256 pin supplied for ${label}"
  actual="$(sha256_file "$file")"
  [[ "$actual" == "$expected" ]] || die "SHA-256 mismatch for ${label}: got ${actual}, expected ${expected}"
}

record_line() {
  local file="$1" field line=""
  shift
  for field in "$@"; do
    field="${field//$'\t'/ }"
    line+="${field//$'\n'/ }"$'\t'
  done
  printf '%s\n' "${line%$'\t'}" >> "${PIPELINE_TMP}/${file}"
}

# record_input NAME KIND REFERENCE DIGEST
record_input() {
  record_line inputs.tsv "$1" "$2" "$3" "$4"
}

# record_tool NAME VERSION
record_tool() {
  record_line tools.tsv "$1" "$2"
}

# record_measurement NAME ALGORITHM VALUE METHOD
record_measurement() {
  record_line measurements.tsv "$1" computed "$2" "$3" "$4"
}

# record_not_computed NAME REASON
record_not_computed() {
  log "measurement ${1} not computed: ${2}"
  record_line measurements.tsv "$1" not-computed "" "" "$2"
}

# record_extra_file NAME (a non-artifact file in OUTPUT_DIR covered by SHA256SUMS)
record_extra_file() {
  record_line extras.tsv "$1"
}

load_extension_directories() {
	local directory
	EXTENSION_DIRECTORIES=()
	[[ -n "${EXTENSIONS_DIR:-}" ]] || return 0
	IFS=: read -r -a EXTENSION_DIRECTORIES <<< "$EXTENSIONS_DIR"
	for directory in "${EXTENSION_DIRECTORIES[@]}"; do
		[[ -d "$directory" ]] || die "extension directory is not mounted: ${directory}"
	done
}

record_extensions() {
	local extension name digest
	[[ -n "${EXTENSIONS_DIR:-}" ]] || return 0
	[[ ! -e "${PIPELINE_TMP}/extensions-recorded" ]] || return 0
	for extension in "${EXTENSION_DIRECTORIES[@]}"; do
		name="$(basename "$extension")"
		digest="$(sha256_tree "$extension")"
		record_input "extension-${name}" extension "$name" "sha256:${digest}"
	done
	: > "${PIPELINE_TMP}/extensions-recorded"
}

extension_stage_paths() {
	local extension stage
	for extension in "${EXTENSION_DIRECTORIES[@]}"; do
		for stage in "$extension"/stages/*.sh; do
			[[ -f "$stage" ]] && printf '%s\n' "$stage"
		done
	done
}

run_extension_stages_before() {
	local target_stage="$1" stage_number extension_stage extension_number marker
	[[ "$target_stage" =~ ^([0-9]+)- ]] || die "target stage must start with a number: ${target_stage}"
	stage_number=$((10#${BASH_REMATCH[1]}))
	while IFS= read -r extension_stage; do
		[[ "$(basename "$extension_stage")" =~ ^([0-9]+)- ]] || die "extension stage must start with a number: ${extension_stage}"
		extension_number=$((10#${BASH_REMATCH[1]}))
		((extension_number < stage_number)) || continue
		marker="${PIPELINE_TMP}/extension-stages/$(basename "$(dirname "$(dirname "$extension_stage")")")/$(basename "$extension_stage").done"
		[[ ! -e "$marker" ]] || continue
		log "running extension stage $(basename "$extension_stage")"
		bash "$extension_stage"
		mkdir -p "$(dirname "$marker")"
		: > "$marker"
	done < <(extension_stage_paths | LC_ALL=C sort)
}

verify_extension_stages() {
	local extension_stage marker
	load_extension_directories
	while IFS= read -r extension_stage; do
		marker="${PIPELINE_TMP}/extension-stages/$(basename "$(dirname "$(dirname "$extension_stage")")")/$(basename "$extension_stage").done"
		[[ -e "$marker" ]] || die "extension stage $(basename "$extension_stage") did not run before the target pipeline's final stage; choose a lower stage number"
  done < <(extension_stage_paths)
}

warn_unused_guest_hooks() {
	local extension
	# trusty and nitro build no guest root filesystem. Another target that
	# builds none sets GUEST_HOOKS=unused before run_stages.
	case "${GUEST_HOOKS:-}:${PIPELINE:-}" in
		unused:* | :trusty | :nitro) ;;
		*) return 0 ;;
	esac
	[[ ! -e "${PIPELINE_TMP}/guest-hooks-unused-warning" ]] || return 0
	for extension in "${EXTENSION_DIRECTORIES[@]}"; do
		if [[ -d "${extension}/rootfs" || -f "${extension}/init.sh" ]]; then
			log "target pipeline ${PIPELINE:-unknown} does not use rootfs/ or init.sh hooks from extension $(basename "$extension")"
			: > "${PIPELINE_TMP}/guest-hooks-unused-warning"
		fi
	done
}

run_stages() {
	local stage_dir="$1" stage
	shift
	load_extension_directories
	record_extensions
	warn_unused_guest_hooks
	for stage in "$@"; do
		run_extension_stages_before "$stage"
		log "running ${stage}"
		bash "${stage_dir}/${stage}"
	done
}
