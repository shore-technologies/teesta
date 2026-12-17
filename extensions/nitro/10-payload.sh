#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

require_command docker

# An enclave has no disk and, outside debug mode, no console. The guest tool
# gets its request from the parent and returns its evidence over vsock: it
# connects to ATTEST_VSOCK_PORT of the parent (CID 3) and waits REQUEST_WAIT
# for a listener there.
ATTEST_VSOCK_PORT="${ATTEST_VSOCK_PORT:-9100}"
REQUEST_WAIT="${REQUEST_WAIT:-60s}"
[[ "$ATTEST_VSOCK_PORT" =~ ^[1-9][0-9]{0,8}$ ]] || die "attest_vsock_port must be a vsock port number, got: ${ATTEST_VSOCK_PORT}"
[[ "$ATTEST_VSOCK_PORT" != 9000 ]] || die "attest_vsock_port 9000 is the port of the enclave's boot heartbeat"
[[ "$REQUEST_WAIT" =~ ^[1-9][0-9]*s$ ]] || die "request_wait must be a number of seconds such as 60s, got: ${REQUEST_WAIT}"

# Without a payload the enclave image is the teesta guest tool alone.
if [[ -z "$PAYLOAD_SOURCE" && -n "${GUEST_TOOL:-}" ]]; then
  [[ -f "$GUEST_TOOL" ]] || die "guest tool not found: ${GUEST_TOOL}"
  log "no payload: the image only runs the guest tool"
  context="${PIPELINE_TMP}/context"
  mkdir -p "$context"
  install -m 0755 "$GUEST_TOOL" "${context}/teesta"
  printf '%s\n' 'FROM scratch' 'COPY teesta /teesta/teesta' \
    "CMD [\"/teesta/teesta\", \"attest\", \"evidence\", \"--vsock\", \"3:${ATTEST_VSOCK_PORT}\", \"--wait\", \"${REQUEST_WAIT}\"]" > "${context}/Dockerfile"
  image="tee-payload-${TARGET}:build"
  docker build -t "$image" "$context"
  image_id="$(docker image inspect --format '{{.Id}}' "$image")"
  [[ -n "$image_id" ]] || die "could not resolve the image ID of ${image}"
  record_input guest-tool binary "${GUEST_TOOL_REF:-teesta}" "sha256:$(sha256_file "$GUEST_TOOL")"
  printf '%s\n' "$image" > "${PIPELINE_TMP}/payload-image"
  exit 0
fi
[[ -n "$PAYLOAD_SOURCE" ]] || die "payload_source is not set; pass PAYLOAD=<dir|image|binary>"

# An EIF is built from a container image: a directory payload is a build
# context with a Dockerfile, a binary payload becomes a scratch image.
case "$PAYLOAD_KIND" in
  image)
    image="$PAYLOAD_SOURCE"
    docker image inspect "$image" >/dev/null 2>&1 ||
      die "payload image not found in the Docker daemon: ${image}"
    ;;
  dir)
    [[ -f "${PAYLOAD_SOURCE}/Dockerfile" ]] || die "payload directory has no Dockerfile: ${PAYLOAD_SOURCE}"
    image="tee-payload-${TARGET}:build"
    docker build -t "$image" "$PAYLOAD_SOURCE"
    ;;
  binary)
    [[ -f "$PAYLOAD_SOURCE" ]] || die "payload binary not found: ${PAYLOAD_SOURCE}"
    [[ -x "$PAYLOAD_SOURCE" ]] || die "payload binary is not executable: ${PAYLOAD_SOURCE}"
    context="${PIPELINE_TMP}/context"
    mkdir -p "$context"
    install -m 0755 "$PAYLOAD_SOURCE" "${context}/payload"
    # nitro-cli's init runs the image's CMD only; ENTRYPOINT is ignored. So
    # PAYLOAD_ARGS (split on whitespace) become part of CMD.
    require_command python3
    read -r -a payload_args <<< "${PAYLOAD_ARGS:-}"
    payload_command="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' /payload ${payload_args[@]+"${payload_args[@]}"})"
    printf '%s\n' 'FROM scratch' 'COPY payload /payload' "CMD ${payload_command}" > "${context}/Dockerfile"
    image="tee-payload-${TARGET}:build"
    docker build -t "$image" "$context"
    ;;
  *) die "PAYLOAD_KIND must be dir, image or binary, got: ${PAYLOAD_KIND}" ;;
esac

image_id="$(docker image inspect --format '{{.Id}}' "$image")"
[[ -n "$image_id" ]] || die "could not resolve the image ID of ${image}"
record_input payload "$PAYLOAD_KIND" "${PAYLOAD_REF:-$image}" "$image_id"

# The guest tool goes into the image of the payload at /teesta/teesta. The
# command of the image stays the payload's: the payload calls the tool, for
# example `/teesta/teesta attest evidence --vsock 3:PORT`, when it wants
# evidence.
if [[ -n "${GUEST_TOOL:-}" ]]; then
  [[ -f "$GUEST_TOOL" ]] || die "guest tool not found: ${GUEST_TOOL}"
  tool_context="${PIPELINE_TMP}/tool-context"
  mkdir -p "$tool_context"
  install -m 0755 "$GUEST_TOOL" "${tool_context}/teesta"
  printf '%s\n' "FROM ${image}" 'COPY teesta /teesta/teesta' > "${tool_context}/Dockerfile"
  image="tee-payload-${TARGET}:guest-tool"
  docker build -t "$image" "$tool_context"
  docker image inspect "$image" >/dev/null || die "could not build the image with the guest tool"
  record_input guest-tool binary "${GUEST_TOOL_REF:-teesta}" "sha256:$(sha256_file "$GUEST_TOOL")"
fi
printf '%s\n' "$image" > "${PIPELINE_TMP}/payload-image"
