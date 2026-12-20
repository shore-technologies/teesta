#!/usr/bin/env bash

TEESTA_SIGSTORE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEESTA_SIGSTORE_SCAFFOLDING_SHA="368d1df944f8e577a805785c851389a49f84fd49"
TEESTA_SIGSTORE_CREATED_COSIGN_IMAGE=false
TEESTA_SIGSTORE_COSIGN_IMAGE_ID=""
TEESTA_SIGSTORE_STATE_EPHEMERAL=false

sigstore_pin_repository() {
	local name="$1" remote="$2" commit="$3" destination="$4"
	if [[ -e "$destination" ]]; then
		printf 'refusing to overwrite existing Sigstore source directory: %s\n' "$destination" >&2
		return 1
	fi
	git clone --quiet --filter=blob:none --no-checkout "$remote" "$destination"
	git -C "$destination" fetch --quiet --depth 1 origin "$commit"
	git -C "$destination" checkout --quiet --detach "$commit"
	if [[ "$(git -C "$destination" rev-parse HEAD)" != "$commit" ]]; then
		printf 'unexpected %s source revision\n' "$name" >&2
		return 1
	fi
	return 0
}

# The address that the stack publishes its ports on. Only loopback addresses
# are accepted: the fake issuer hands a token to anyone who can reach it.
sigstore_bind_address() {
	local address="${TEESTA_SIGSTORE_BIND_ADDRESS:-127.0.0.1}"
	local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
	if [[ ! "$address" =~ ^127\.${octet}\.${octet}\.${octet}$ ]]; then
		printf 'TEESTA_SIGSTORE_BIND_ADDRESS must be an IPv4 loopback address (127.x.y.z): %s\n' "$address" >&2
		return 1
	fi
	printf '%s\n' "$address"
}

sigstore_check_ports() {
	local address="$1"
	python3 - "$address" 8080 5555 3000 3003 3004 2113 <<'PY'
import socket
import sys

address = sys.argv[1]
busy = []
for value in sys.argv[2:]:
	port = int(value)
	with socket.socket() as sock:
		try:
			sock.bind((address, port))
		except OSError:
			busy.append(str(port))
if busy:
	print("Sigstore test stack ports are already in use on " + address + ": " + ", ".join(busy), file=sys.stderr)
	print("Stop the service that holds them, or set TEESTA_SIGSTORE_BIND_ADDRESS to another loopback address such as 127.0.0.2", file=sys.stderr)
	sys.exit(1)
PY
}

sigstore_check_resources() {
	local address="$1"
	local name
	for name in fakeoidc fulcio rekor timestamp-authority rekor-tiles; do
		if docker container inspect "$name" >/dev/null 2>&1; then
			printf 'refusing to replace existing Docker container %s\n' "$name" >&2
			return 1
		fi
		if docker network inspect "${name}_default" >/dev/null 2>&1; then
			printf 'refusing to reuse existing Docker network %s_default\n' "$name" >&2
			return 1
		fi
		if [[ -n "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$name")" ]]; then
			printf 'refusing to remove existing Docker volumes for Compose project %s\n' "$name" >&2
			return 1
		fi
	done
	if docker image inspect cosign >/dev/null 2>&1; then
		printf 'refusing to overwrite the existing Docker image tag cosign\n' >&2
		return 1
	fi
	sigstore_check_ports "$address"
}

sigstore_bind_compose_to_loopback() {
	python3 - "$@" <<'PY'
from pathlib import Path
import re
import sys

address = sys.argv[1]
ports = {8080, 5555, 3000, 3003, 3004, 2113}
pattern = re.compile(r'''(?m)^(\s*-\s*["']?)(\d+):(\d+)(/\w+)?(["']?\s*)$''')
for root in map(Path, sys.argv[2:]):
	for compose in (*root.rglob("docker-compose.yml"), *root.rglob("docker-compose.yaml")):
		text = compose.read_text()
		def local_binding(match):
			host, container = int(match.group(2)), match.group(3)
			if host not in ports:
				return match.group(0)
			return f"{match.group(1)}{address}:{host}:{container}{match.group(4) or ''}{match.group(5)}"
		updated = pattern.sub(local_binding, text)
		if updated != text:
			compose.write_text(updated)
PY
}

# The pinned scaffolding reaches the published ports through localhost. With
# another bind address its start script has to use that address instead.
sigstore_point_scaffolding_at() {
	local address="$1" script="$2"
	if [[ "$address" == 127.0.0.1 ]]; then return 0; fi
	if ! grep -q 'http://localhost:' "$script"; then
		printf 'the pinned Sigstore scaffolding no longer addresses its services through localhost: %s\n' "$script" >&2
		return 1
	fi
	sed -i "s#http://localhost:#http://${address}:#g" "$script"
}

sigstore_start() {
	local root="$TEESTA_SIGSTORE_ROOT"
	local state services scaffold setup_dir start_dir was_errexit status name remote commit dependency address
	local -a repositories
	address="$(sigstore_bind_address)" || return 1
	if ! command -v docker >/dev/null || ! docker compose version >/dev/null; then
		printf 'Docker Compose is required for the private Sigstore test stack\n' >&2
		return 1
	fi
	for dependency in git curl python3; do
		if ! command -v "$dependency" >/dev/null; then
			printf 'required command not found: %s\n' "$dependency" >&2
			return 1
		fi
	done
	if [[ -n "${TEESTA_SIGSTORE_STATE_DIR:-}" ]]; then
		state="$(mkdir -p "$TEESTA_SIGSTORE_STATE_DIR" && cd "$TEESTA_SIGSTORE_STATE_DIR" && pwd)"
		shopt -s nullglob dotglob
		local -a state_entries=("$state"/*)
		shopt -u nullglob dotglob
		if ((${#state_entries[@]})); then
			printf 'Sigstore state directory must be empty: %s\n' "$state" >&2
			return 1
		fi
	else
		mkdir -p "$root/.tools"
		state="$(mktemp -d "$root/.tools/private-sigstore-e2e.XXXXXX")"
		TEESTA_SIGSTORE_STATE_EPHEMERAL=true
	fi
	chmod 0700 "$state"
	TEESTA_SIGSTORE_STATE_DIR="$state"
	export TEESTA_SIGSTORE_STATE_DIR
	services="$state/services"
	scaffold="$state/scaffolding"
	mkdir -p "$services"
	chmod 0700 "$services"
	sigstore_check_resources "$address" || return 1

	sigstore_pin_repository scaffolding https://github.com/sigstore/scaffolding.git "$TEESTA_SIGSTORE_SCAFFOLDING_SHA" "$scaffold" || return 1
	repositories=(
		"fulcio https://github.com/sigstore/fulcio.git e742ea2c686a11848fde01e8294297989117d167"
		"rekor https://github.com/sigstore/rekor.git cb5b1d5f364a8437e1c6c857b200283e2dcc2b29"
		"timestamp-authority https://github.com/sigstore/timestamp-authority.git d520dd5c62f43b82e13f8bd4030a4ffecc1296a7"
		"rekor-tiles https://github.com/sigstore/rekor-tiles.git 181c7ad344db2919a358fcc29b2a9210a3d530b0"
	)
	for repository in "${repositories[@]}"; do
		read -r name remote commit <<< "$repository"
		sigstore_pin_repository "$name" "$remote" "$commit" "$services/$name" || return 1
	done
	setup_dir="$scaffold/actions/setup-sigstore-env"
	sigstore_bind_compose_to_loopback "$address" "$scaffold/actions/setup-sigstore-env/fakeoidc" "$services"
	sigstore_point_scaffolding_at "$address" "$setup_dir/run-containers.sh" || return 1
	start_dir="$PWD"
	cd "$setup_dir" || return 1
	export CLONE_DIR="$services"
	TEESTA_SIGSTORE_CREATED_COSIGN_IMAGE=true
	# shellcheck disable=SC2329 # the pinned upstream run-containers.sh invokes this exported wrapper
	git() {
		if [[ "${1:-}" == pull ]]; then
			return 0
		fi
		command git "$@"
	}
	export -f git
	was_errexit=false
	[[ "$-" == *e* ]] && was_errexit=true
	set +e
	# shellcheck disable=SC1091 # downloaded pinned scaffolding provides this script in setup_dir
	source ./run-containers.sh
	status=$?
	if [[ "$was_errexit" == true ]]; then set -e; fi
	TEESTA_SIGSTORE_COSIGN_IMAGE_ID="$(docker image inspect cosign --format '{{.Id}}' 2>/dev/null || true)"
	unset -f git
	cd "$start_dir" || return 1
	if [[ "$status" -ne 0 ]]; then
		printf 'Sigstore scaffolding failed to start (exit %s)\n' "$status" >&2
		return "$status"
	fi
	for file in "$TRUSTED_ROOT" "$SIGNING_CONFIG"; do
		if [[ ! -s "$file" ]]; then
			printf 'Sigstore scaffolding did not create %s\n' "$file" >&2
			return 1
		fi
		chmod 0600 "$file"
	done
	if [[ -n "${OIDC_TOKEN:-}" && -f "$OIDC_TOKEN" ]]; then chmod 0600 "$OIDC_TOKEN"; fi
	export TEESTA_PRIVATE_ROOT="$TRUSTED_ROOT"
	export TEESTA_PRIVATE_SIGNING_CONFIG="$SIGNING_CONFIG"
	export TEESTA_PRIVATE_OIDC_ISSUER="http://fakeoidc:8080"
	export TEESTA_PRIVATE_OIDC_IDENTITY="foo@bar.com"
	printf 'Private Sigstore test stack is ready; generated trust material is under %s\n' "$state"
}

sigstore_stop() {
	if [[ -z "${TEESTA_SIGSTORE_STATE_DIR:-}" ]]; then return 0; fi
	local setup_dir="$TEESTA_SIGSTORE_STATE_DIR/scaffolding/actions/setup-sigstore-env"
	if [[ -d "$setup_dir" ]]; then
		if declare -F stop_services >/dev/null; then
			(cd "$setup_dir" && stop_services) >/dev/null 2>&1 || true
		else
			for directory in "$setup_dir/fakeoidc" "$TEESTA_SIGSTORE_STATE_DIR/services/fulcio" "$TEESTA_SIGSTORE_STATE_DIR/services/rekor" "$TEESTA_SIGSTORE_STATE_DIR/services/timestamp-authority" "$TEESTA_SIGSTORE_STATE_DIR/services/rekor-tiles"; do
				if [[ -f "$directory/docker-compose.yml" ]]; then docker compose -f "$directory/docker-compose.yml" down --volumes >/dev/null 2>&1 || true; fi
				if [[ -f "$directory/docker-compose.yaml" ]]; then docker compose -f "$directory/docker-compose.yaml" down --volumes >/dev/null 2>&1 || true; fi
			done
		fi
	fi
	if [[ "$TEESTA_SIGSTORE_CREATED_COSIGN_IMAGE" == true && -n "$TEESTA_SIGSTORE_COSIGN_IMAGE_ID" ]]; then
		local current_image_id
		current_image_id="$(docker image inspect cosign --format '{{.Id}}' 2>/dev/null || true)"
		if [[ "$current_image_id" == "$TEESTA_SIGSTORE_COSIGN_IMAGE_ID" ]]; then docker image rm cosign >/dev/null 2>&1 || true; fi
	fi
	if [[ -n "${OIDC_TOKEN:-}" && -f "$OIDC_TOKEN" ]]; then rm -f -- "$OIDC_TOKEN"; fi
	if [[ "$TEESTA_SIGSTORE_STATE_EPHEMERAL" == true && "$TEESTA_SIGSTORE_STATE_DIR" == "$TEESTA_SIGSTORE_ROOT/.tools/private-sigstore-e2e."* ]]; then
		rm -rf -- "$TEESTA_SIGSTORE_STATE_DIR"
	fi
	unset SIGSTORE_ID_TOKEN TRUSTED_ROOT SIGNING_CONFIG TRUST_CONFIG OIDC_TOKEN CLONE_DIR
	unset TEESTA_PRIVATE_ROOT TEESTA_PRIVATE_SIGNING_CONFIG TEESTA_PRIVATE_OIDC_ISSUER TEESTA_PRIVATE_OIDC_IDENTITY
	TEESTA_SIGSTORE_COSIGN_IMAGE_ID=""
}