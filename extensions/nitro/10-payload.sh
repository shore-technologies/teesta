#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

require_command docker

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

printf '%s\n' "$image" > "${PIPELINE_TMP}/payload-image"
