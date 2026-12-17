#!/usr/bin/env bash
# Shared by the validation runs of this directory. Source it.
#
# A run establishes up to three levels, each `pass`, `fail`, `not-run` or
# `not-applicable`, checks that evidence which must not pass is rejected, and
# writes result.json into its results directory.
# shellcheck disable=SC2034 # the scripts that source this file read its variables

hardware_note() {
  printf '%s: %s\n' "$HARDWARE_RUN" "$1"
}

# hardware_begin NAME: the results directory and the state of the run.
hardware_begin() {
  HARDWARE_RUN="$1"
  HARDWARE_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  HARDWARE_RESULTS="${RESULT_DIR:-${HARDWARE_DIR}/results/${HARDWARE_RUN}-$(date -u +%Y%m%dT%H%M%SZ)}"
  mkdir -p "$HARDWARE_RESULTS" || exit 2
  HARDWARE_RESULTS="$(cd "$HARDWARE_RESULTS" && pwd)"
  HARDWARE_COLLECTION=not-run
  HARDWARE_PLATFORM=not-run
  HARDWARE_IMAGE=not-run
  HARDWARE_NEGATIVES=()
  HARDWARE_FAILED=0
}

hardware_require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { printf '%s: %s is required\n' "${HARDWARE_RUN:-hardware}" "$tool" >&2; exit 2; }
  done
}

hardware_nonce() {
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

# hardware_level NAME STATUS [DETAIL]: record a level.
hardware_level() {
  case "$1" in
    collection) HARDWARE_COLLECTION="$2" ;;
    platform) HARDWARE_PLATFORM="$2" ;;
    image) HARDWARE_IMAGE="$2" ;;
  esac
  [[ "$2" != fail ]] || HARDWARE_FAILED=1
  hardware_note "$1: $2${3:+ ($3)}"
}

# hardware_reject NAME TEXT COMMAND...: the command must exit with status 1
# and print the text; anything else is a failed negative case.
hardware_reject() {
  local name="$1" text="$2" status=0
  shift 2
  "$@" > "${HARDWARE_RESULTS}/negative-${name}.log" 2>&1 || status=$?
  if [[ "$status" -eq 1 ]] && grep -q -F -- "$text" "${HARDWARE_RESULTS}/negative-${name}.log"; then
    HARDWARE_NEGATIVES+=("${name}:rejected")
    hardware_note "rejected as expected: ${name}"
  else
    HARDWARE_NEGATIVES+=("${name}:NOT-REJECTED")
    HARDWARE_FAILED=1
    hardware_note "NOT rejected: ${name} (status ${status}, see negative-${name}.log)"
  fi
}

# hardware_extract_evidence CONSOLE_LOG EVIDENCE_JSON: the evidence document
# between the markers of a console log.
hardware_extract_evidence() {
  python3 - "$1" "$2" <<'PYEOF'
import base64
import re
import sys

console = open(sys.argv[1], "rb").read().decode("ascii", "replace")
end = console.rfind("-----END TEESTA EVIDENCE-----")
begin = console.rfind("-----BEGIN TEESTA EVIDENCE-----", 0, end)
if begin < 0 or end < 0:
    raise SystemExit("the console log holds no evidence document")
body = console[begin + len("-----BEGIN TEESTA EVIDENCE-----"):end]
lines = [line.strip() for line in body.splitlines()]
encoded = "".join(line for line in lines if re.fullmatch(r"[A-Za-z0-9+/=]+", line))
open(sys.argv[2], "wb").write(base64.b64decode(encoded))
PYEOF
}

# hardware_modify_evidence EVIDENCE_JSON MODIFIED_JSON: flip one bit in the
# middle of the report.
hardware_modify_evidence() {
  python3 - "$1" "$2" <<'PYEOF'
import base64
import json
import sys

evidence = json.load(open(sys.argv[1]))
report = bytearray(base64.b64decode(evidence["report"]))
report[len(report) // 2] ^= 0x01
evidence["report"] = base64.b64encode(bytes(report)).decode()
json.dump(evidence, open(sys.argv[2], "w"))
PYEOF
}

# hardware_result ENVIRONMENT OUTPUT_DIR [KEY VALUE]...: write result.json.
# Further pairs go into the result as they are.
hardware_result() {
  local environment="$1" output="$2" extra="{}" verdict image_verdict
  shift 2
  while [[ $# -ge 2 ]]; do
    extra="$(jq -c --arg key "$1" --arg value "$2" '. + {($key): $value}' <<< "$extra")"
    shift 2
  done
  verdict="${HARDWARE_RESULTS}/platform-verdict.json"
  [[ -f "$verdict" ]] || verdict=/dev/null
  image_verdict="${HARDWARE_RESULTS}/verdict.json"
  [[ -f "$image_verdict" ]] || image_verdict=/dev/null
  jq -n \
    --arg run "$HARDWARE_RUN" --arg environment "$environment" \
    --arg started "$HARDWARE_STARTED" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg version "$("$TEESTA" version 2>/dev/null)" --arg output "$output" \
    --arg collection "$HARDWARE_COLLECTION" --arg platform "$HARDWARE_PLATFORM" --arg image "$HARDWARE_IMAGE" \
    --arg negatives "${HARDWARE_NEGATIVES[*]:-}" --arg results "$HARDWARE_RESULTS" \
    --argjson extra "$extra" --slurpfile verdict "$verdict" --slurpfile imageVerdict "$image_verdict" \
    '{
      run: $run, environment: $environment, started: $started, finished: $finished, teesta: $version, output: $output,
      levels: {collection: $collection, platform: $platform, image: $image},
      keyType: ($verdict[0].keyType // ""), rooted: ($verdict[0].rooted // ""), dependsOn: ($verdict[0].dependsOn // []),
      tcb: ($verdict[0].tcb // {}),
      notCompared: [($imageVerdict[0].measurements // [])[] | select(.status == "not-compared") | .name],
      negativeCases: ($negatives | split(" ") | map(select(length > 0) | split(":") | {name: .[0], outcome: .[1]})),
      files: {
        console: ($results + "/console.log"), evidence: ($results + "/evidence.json"),
        platformVerdict: ($results + "/platform-verdict.json"), verdict: ($results + "/verdict.json")
      }
    } + $extra' > "${HARDWARE_RESULTS}/result.json" || exit 2
  hardware_note "result: collection ${HARDWARE_COLLECTION}, platform ${HARDWARE_PLATFORM}, image ${HARDWARE_IMAGE} (${HARDWARE_RESULTS}/result.json)"
}
