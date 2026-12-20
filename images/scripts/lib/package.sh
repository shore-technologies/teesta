#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${script_dir}/common.sh"

require_value TARGET
require_value PIPELINE
require_value ARTIFACT_NAMES
require_value MEASUREMENT_NAMES
require_value OUTPUT_DIR
require_value PIPELINE_TMP
require_command python3
verify_extension_stages

# The image that the build ran in, when the driver of the build names it, and
# the image that the builder scripts of add-on extensions were run on top of.
if [[ -n "${BUILDER_IMAGE_REF:-}" ]]; then
  image_digest='^sha256:[0-9a-f]{64}$'
  [[ "${BUILDER_IMAGE_DIGEST:-}" =~ $image_digest ]] || die "the builder image ${BUILDER_IMAGE_REF} has no SHA-256 digest"
  if [[ -n "${BUILDER_BASE_REF:-}" ]]; then
    [[ "${BUILDER_BASE_DIGEST:-}" =~ $image_digest ]] || die "the base of the builder image, ${BUILDER_BASE_REF}, has no SHA-256 digest"
    record_input builder-base image "$BUILDER_BASE_REF" "$BUILDER_BASE_DIGEST"
  fi
  record_input builder-image image "$BUILDER_IMAGE_REF" "$BUILDER_IMAGE_DIGEST"
elif [[ -n "${BUILDER_BASE_REF:-}" ]]; then
  die "the base of a builder image is named, ${BUILDER_BASE_REF}, but not the builder image"
fi

# shellcheck disable=SC2153
IFS=',' read -r -a artifact_names <<< "$ARTIFACT_NAMES"
for artifact in "${artifact_names[@]}"; do
  [[ -n "$artifact" ]] || continue
  [[ -f "${OUTPUT_DIR}/${artifact}" ]] || die "declared artifact ${artifact} was not produced in ${OUTPUT_DIR}"
done

TARGET="$TARGET" PIPELINE="$PIPELINE" ARTIFACT_NAMES="$ARTIFACT_NAMES" \
  MEASUREMENT_NAMES="$MEASUREMENT_NAMES" PAYLOAD_KIND="${PAYLOAD_KIND:-}" \
  PAYLOAD_REF="${PAYLOAD_REF:-}" \
  python3 - "$OUTPUT_DIR" "$PIPELINE_TMP" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import re
import sys

output, tmp = map(pathlib.Path, sys.argv[1:])


def rows(name: str, width: int) -> list[list[str]]:
    path = tmp / name
    if not path.is_file():
        return []
    return [(line.split("\t") + [""] * width)[:width] for line in path.read_text().splitlines() if line]


def names(variable: str) -> list[str]:
    return [item for item in os.environ[variable].split(",") if item]


measurements = {}
for name, status, algorithm, value, detail in rows("measurements.tsv", 5):
    if status == "computed":
        if not re.fullmatch(r"[0-9a-f]+", value) or len(value) % 2:
            raise SystemExit(f"measurement {name} is not a lowercase hex digest: {value!r}")
        measurements[name] = {"status": status, "algorithm": algorithm, "value": value, "method": detail}
    elif status == "not-computed":
        if not detail:
            raise SystemExit(f"measurement {name} is not computed but gives no reason")
        measurements[name] = {"status": status, "reason": detail}
    else:
        raise SystemExit(f"measurement {name} has unknown status {status!r}")
missing = [name for name in names("MEASUREMENT_NAMES") if name not in measurements]
if missing:
    raise SystemExit(f"declared measurements were not recorded: {', '.join(missing)}")
measurement_record = {"target": os.environ["TARGET"], "measurements": measurements}
if os.environ["PIPELINE"] != os.environ["TARGET"]:
    measurement_record["pipeline"] = os.environ["PIPELINE"]
(output / "measurements.json").write_text(json.dumps(measurement_record, indent=2, sort_keys=True) + "\n")

artifacts = []
for name in names("ARTIFACT_NAMES"):
    digest, size = hashlib.sha256(), 0
    with open(output / name, "rb") as artifact:
        while chunk := artifact.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
    artifacts.append({"name": name, "sha256": digest.hexdigest(), "size": size})
manifest = {
    "target": os.environ["TARGET"],
    "payload": {"kind": os.environ["PAYLOAD_KIND"], "reference": os.environ["PAYLOAD_REF"]},
    "inputs": [
        {"name": name, "kind": kind, "reference": reference, "digest": digest}
        for name, kind, reference, digest in rows("inputs.tsv", 4)
    ],
    "tools": {name: version for name, version in rows("tools.tsv", 2)},
    "artifacts": artifacts,
    "measurements": "measurements.json",
}
if os.environ["PIPELINE"] != os.environ["TARGET"]:
    manifest["pipeline"] = os.environ["PIPELINE"]
pipeline_file = tmp / "pipeline.json"
if pipeline_file.is_file():
    manifest[os.environ["PIPELINE"]] = json.loads(pipeline_file.read_text())
(output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
PYEOF

(
  cd "$OUTPUT_DIR"
  files=()
  for artifact in "${artifact_names[@]}"; do
    [[ -z "$artifact" ]] || files+=("$artifact")
  done
  if [[ -f "${PIPELINE_TMP}/extras.tsv" ]]; then
    while IFS= read -r extra; do
      [[ ! -f "$extra" ]] || files+=("$extra")
    done < "${PIPELINE_TMP}/extras.tsv"
  fi
  files+=(measurements.json manifest.json)
  sha256sum "${files[@]}" > SHA256SUMS
)

if [[ -n "${HOST_UID:-}" && -n "${HOST_GID:-}" ]]; then
  chown -R "${HOST_UID}:${HOST_GID}" "$OUTPUT_DIR"
fi
log "artifacts written to ${OUTPUT_DIR}"
