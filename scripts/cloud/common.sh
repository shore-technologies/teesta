#!/usr/bin/env bash
# Shared by the provider scripts of this directory, which register the disk of
# a cvm output as an image, launch an instance of one service with a request
# disk, read the evidence from its console and remove what they created.
#
# The guard rails are here:
#   - nothing runs without an explicit account, an explicit region and a
#     confirmation that names both;
#   - everything that a run creates is tagged with the run and recorded in a
#     state file, and is removed in reverse order by the teardown;
#   - only files of an output directory that matches its SHA256SUMS are
#     uploaded;
#   - no inbound port is opened and no credentials are placed on an instance.
#
# Source this file; it defines functions and changes no shell option.

cloud_log() {
  printf '[cloud] %s\n' "$*" >&2
}

cloud_die() {
  printf '[cloud] ERROR: %s\n' "$*" >&2
  exit 1
}

cloud_require_command() {
  command -v "$1" >/dev/null 2>&1 || cloud_die "required command not found: $1"
}

# cloud_confirm PROVIDER ACCOUNT REGION
#
# The account is the profile, project or subscription that pays for the run.
# TEESTA_CLOUD_CONFIRM must name exactly this provider, account and region:
# a run cannot start by accident or against an account that was not meant.
cloud_confirm() {
  local provider="$1" account="$2" region="$3" expected
  [[ -n "$account" ]] || cloud_die "no ${provider} account: name the profile, project or subscription explicitly"
  [[ -n "$region" ]] || cloud_die "no ${provider} region: name it explicitly"
  expected="${provider}:${account}:${region}"
  [[ "${TEESTA_CLOUD_CONFIRM:-}" == "$expected" ]] ||
    cloud_die "this creates billable resources in ${provider} account ${account}, region ${region}; set TEESTA_CLOUD_CONFIRM=${expected} to go ahead"
}

# cloud_load_service OUTPUT_DIR SERVICE PROVIDER
#
# Checks the output directory against its SHA256SUMS and reads the profile of
# the service from services.json into SERVICE_* variables. The service must be
# one of the given provider.
cloud_load_service() {
  local output="$1" service="$2" provider="$3" fields
  cloud_require_command python3
  cloud_require_command sha256sum
  [[ -f "${output}/SHA256SUMS" && -f "${output}/services.json" ]] ||
    cloud_die "${output} is not an output directory with service profiles"
  grep -q '  services.json$' "${output}/SHA256SUMS" || cloud_die "services.json is not listed in SHA256SUMS of ${output}"
  (cd "$output" && sha256sum --quiet -c SHA256SUMS >&2) || cloud_die "${output} does not match its SHA256SUMS; nothing is uploaded from it"
  fields="$(python3 - "${output}/services.json" "$service" "$provider" <<'PYEOF'
import json
import shlex
import sys

services = json.load(open(sys.argv[1]))["services"]
name, provider = sys.argv[2:]
if name not in services:
    raise SystemExit(f"the output has no service {name!r}; its services are: " + ", ".join(sorted(services)))
service = services[name]
if service.get("provider") != provider:
    raise SystemExit(f"service {name} is a service of {service.get('provider')}, not of {provider}")
for key, value in (
    ("SERVICE_NAME", name),
    ("SERVICE_EVIDENCE", service["evidence"]),
    ("SERVICE_IMAGE_LINK", service["imageLink"]),
    ("SERVICE_ARTIFACT", service["artifact"]),
    ("SERVICE_FORMAT", service["format"]),
    ("SERVICE_REGISTER", json.dumps(service["register"], sort_keys=True)),
    ("SERVICE_INSTANCE", json.dumps(service["instance"], sort_keys=True)),
):
    print(f"{key}={shlex.quote(value)}")
PYEOF
)" || cloud_die "could not read the profile of service ${service}"
  eval "$fields"
  grep -q "  ${SERVICE_ARTIFACT}\$" "${output}/SHA256SUMS" ||
    cloud_die "the disk artifact ${SERVICE_ARTIFACT} of service ${service} is not listed in SHA256SUMS"
  SERVICE_OUTPUT="$(cd "$output" && pwd)"
  export SERVICE_NAME SERVICE_EVIDENCE SERVICE_IMAGE_LINK SERVICE_ARTIFACT SERVICE_FORMAT SERVICE_REGISTER SERVICE_INSTANCE SERVICE_OUTPUT
}

# cloud_service_field JSON KEY: one value of SERVICE_REGISTER or
# SERVICE_INSTANCE; a list is printed as its items separated by spaces, and a
# missing key as nothing.
cloud_service_field() {
  python3 -c '
import json
import sys

value = json.loads(sys.argv[1]).get(sys.argv[2], "")
if isinstance(value, list):
    value = " ".join(str(item) for item in value)
elif isinstance(value, bool):
    value = "true" if value else "false"
print(value)' "$1" "$2"
}

# cloud_run_start PROVIDER: a new run. Its name tags every resource, and its
# state file lists them for the teardown.
cloud_run_start() {
  local provider="$1" directory="${TEESTA_CLOUD_STATE_DIR:-.tools/cloud}"
  CLOUD_RUN="teesta-$(date -u +%Y%m%dt%H%M%S)-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  mkdir -p "$directory" || cloud_die "cannot create the state directory ${directory}"
  CLOUD_STATE="$(cd "$directory" && pwd)/${CLOUD_RUN}.${provider}.resources"
  : > "$CLOUD_STATE"
  cloud_log "run ${CLOUD_RUN}; its resources are listed in ${CLOUD_STATE}"
}

# cloud_run_resume STATE_FILE: continue with the resources of an earlier run,
# for a teardown in a later invocation.
cloud_run_resume() {
  [[ -f "$1" ]] || cloud_die "no state file: $1"
  CLOUD_STATE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
  CLOUD_RUN="$(basename "$1")"
  CLOUD_RUN="${CLOUD_RUN%%.*}"
}

# cloud_created KIND ID: record a resource right after it was created. KIND
# selects the function cloud_delete_KIND of the provider script.
cloud_created() {
  [[ -n "${CLOUD_STATE:-}" ]] || cloud_die "no run was started"
  [[ "$1" =~ ^[a-z_]+$ && -n "$2" && "$2" != *$'\n'* && "$2" != *$'\t'* ]] || cloud_die "invalid resource record: $1 $2"
  printf '%s\t%s\n' "$1" "$2" >> "$CLOUD_STATE"
  cloud_log "created ${1//_/ } ${2}"
}

# cloud_teardown: remove the recorded resources, the last one first. A
# resource that cannot be removed stays in the state file and is reported; the
# function then returns 1.
cloud_teardown() {
  local kind id remaining=() failed=0 lines=()
  [[ -n "${CLOUD_STATE:-}" && -f "$CLOUD_STATE" ]] || return 0
  mapfile -t lines < "$CLOUD_STATE"
  for ((index = ${#lines[@]} - 1; index >= 0; index--)); do
    IFS=$'\t' read -r kind id <<< "${lines[index]}"
    [[ -n "$kind" ]] || continue
    if declare -F "cloud_delete_${kind}" >/dev/null && "cloud_delete_${kind}" "$id"; then
      cloud_log "removed ${kind//_/ } ${id}"
    else
      cloud_log "NOT removed: ${kind//_/ } ${id}"
      remaining=("${lines[index]}" "${remaining[@]}")
      failed=1
    fi
  done
  if ((failed)); then
    printf '%s\n' "${remaining[@]}" > "$CLOUD_STATE"
    cloud_log "resources remain; they are listed in ${CLOUD_STATE}. Remove them, or run the teardown again"
    return 1
  fi
  rm -f -- "$CLOUD_STATE"
  cloud_log "everything that run ${CLOUD_RUN} created was removed"
}

# cloud_cli NAME IMAGE ARGUMENT...: run the command-line client of a provider
# from PATH, or from its container image when it is not installed and Docker
# is. The image gets the caller's configuration directory of that client
# (read-only for aws) and the current directory.
cloud_cli() {
  local name="$1" image="$2" config
  shift 2
  if command -v "$name" >/dev/null 2>&1; then
    # In an EXIT trap a bare `return` would give the status from before the
    # trap, not that of the client.
    "$name" "$@"
    return "$?"
  fi
  command -v docker >/dev/null 2>&1 || cloud_die "${name} is not installed, and neither is Docker to run it from ${image}"
  case "$name" in
    aws) config=(-v "${HOME}/.aws:/root/.aws:ro" -e AWS_PROFILE -e AWS_REGION -e AWS_DEFAULT_REGION) ;;
    gcloud) config=(-v "${HOME}/.config/gcloud:/root/.config/gcloud" -e CLOUDSDK_CORE_PROJECT) ;;
    az) config=(-v "${HOME}/.azure:/root/.azure") ;;
    *) cloud_die "no container image is known for ${name}" ;;
  esac
  docker run --rm "${config[@]}" -v "${PWD}:${PWD}" -w "$PWD" "$image" "$@"
}

# cloud_wait_for_evidence FETCH CONSOLE_LOG [TIMEOUT_SECONDS [FINISHED]]
#
# Calls the function FETCH, which prints the console output of the instance so
# far, until the output holds a complete evidence document. The last output is
# kept in CONSOLE_LOG, which `teesta verify --evidence` and `teesta attest
# inspect` take as it is. FINISHED is a text that the instance prints when it
# is done: a console that has it without evidence ends the wait as a failure.
cloud_wait_for_evidence() {
  local fetch="$1" log="$2" timeout="${3:-600}" finished="${4:-}" interval="${TEESTA_CLOUD_POLL_SECONDS:-10}" waited=0
  while :; do
    if "$fetch" > "${log}.partial" 2>/dev/null; then
      if grep -q -- '-----END TEESTA EVIDENCE-----' "${log}.partial"; then
        mv -- "${log}.partial" "$log"
        cloud_log "the console holds an evidence document: ${log}"
        return 0
      fi
      if [[ -n "$finished" ]] && grep -q -F -- "$finished" "${log}.partial"; then
        mv -- "${log}.partial" "$log"
        cloud_log "the instance finished without evidence; its console output is in ${log}"
        return 1
      fi
    fi
    if ((waited >= timeout)); then
      [[ ! -f "${log}.partial" ]] || mv -- "${log}.partial" "$log"
      cloud_log "no evidence on the console after ${timeout} seconds; the last console output is in ${log}"
      return 1
    fi
    sleep "$interval"
    waited=$((waited + interval))
  done
}
