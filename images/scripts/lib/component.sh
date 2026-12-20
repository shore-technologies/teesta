#!/usr/bin/env bash
# Helpers for the pinned source components of a stack that is built from
# source (cca, optee). Each component is built once per pin in the cache
# directory: its outputs carry a stamp with the repositories and commits they
# were built from.

# fetch_component DIR URL COMMIT: a shallow checkout of exactly COMMIT.
fetch_component() {
  local directory="${CACHE_DIR}/src/$1" url="$2" commit="$3"
  require_command git
  rm -rf -- "$directory"
  git init -q "$directory"
  git -C "$directory" remote add origin "$url"
  GIT_TERMINAL_PROMPT=0 git -C "$directory" fetch -q --depth 1 origin "$commit" ||
    die "could not fetch $1 commit ${commit} from ${url}"
  git -C "$directory" checkout -q FETCH_HEAD
  [[ "$(git -C "$directory" rev-parse HEAD)" == "$commit" ]] ||
    die "$1 checkout is not at the pinned commit ${commit}"
}

# component_cached NAME STAMP FILE...: true when every FILE was built from STAMP.
component_cached() {
  local name="$1" stamp="$2" file
  shift 2
  [[ -f "${CACHE_DIR}/out/${name}.stamp" && "$(<"${CACHE_DIR}/out/${name}.stamp")" == "$stamp" ]] || return 1
  for file in "$@"; do
    [[ -s "${CACHE_DIR}/out/${file}" ]] || return 1
  done
  log "reusing cached ${name}"
}

component_done() {
  printf '%s\n' "$2" > "${CACHE_DIR}/out/$1.stamp"
}
