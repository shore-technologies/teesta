#!/usr/bin/env bash
# Runs the cvm image on Google Cloud with the gcloud command-line client:
# uploads the disk archive of a cvm output, creates an image from it, launches
# a Confidential VM instance of one of its Google Cloud services with a
# request disk, reads the evidence from the serial port of the instance, and
# removes what it created.
#
# Usage:
#   gcp.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG
#       register, launch and wait for the evidence; everything that was
#       created is removed when the command ends, unless TEESTA_CLOUD_KEEP=1
#   gcp.sh register OUTPUT_DIR SERVICE
#       upload the disk archive and create an image; prints its name
#   gcp.sh launch OUTPUT_DIR SERVICE IMAGE REQUEST_DISK CONSOLE_LOG
#       launch an instance of the image with the request disk as its second
#       disk and wait for the evidence on its serial port
#   gcp.sh teardown STATE_FILE
#       remove the resources that a run recorded
#
# SERVICE is gcp-tdx or gcp-snp. REQUEST_DISK is written by `teesta attest
# request`. CONSOLE_LOG receives the serial port output, which `teesta verify
# --evidence` and `teesta attest inspect` take as it is.
#
# Environment:
#   GCP_PROJECT, GCP_ZONE     required: the project and the zone of the run
#   TEESTA_CLOUD_CONFIRM      required: gcp:<GCP_PROJECT>:<GCP_ZONE>
#   TEESTA_CLOUD_STATE        state file of a run to continue (register, launch)
#   TEESTA_CLOUD_KEEP=1       keep the resources of `run`
#   TEESTA_CLOUD_TIMEOUT      seconds to wait for the evidence (default 900)
#   INSTANCE_TYPE             machine type (default c3-standard-4 for gcp-tdx,
#                             n2d-standard-2 for gcp-snp)
#   GCLOUD_IMAGE              container image of the client when it is not
#                             installed
#
# The instance gets no external address, no service account and no access
# scopes. Nothing here has an effect without the confirmation.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/cloud/common.sh
source "${script_dir}/common.sh"

GCLOUD_IMAGE="${GCLOUD_IMAGE:-gcr.io/google.com/cloudsdktool/google-cloud-cli:slim}"

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

gcloud_cli() {
  cloud_cli gcloud "$GCLOUD_IMAGE" --project "$GCP_PROJECT" --quiet "$@"
}

gcp_begin() {
  cloud_require_command tar
  cloud_confirm gcp "${GCP_PROJECT:-}" "${GCP_ZONE:-}"
  [[ "$GCP_ZONE" =~ ^[a-z]+-[a-z]+[0-9]+-[a-z]$ ]] || cloud_die "GCP_ZONE must be a zone such as us-central1-a, got: ${GCP_ZONE}"
  GCP_REGION="${GCP_ZONE%-*}"
  if [[ -n "${TEESTA_CLOUD_STATE:-}" ]]; then
    cloud_run_resume "$TEESTA_CLOUD_STATE"
  else
    cloud_run_start gcp
  fi
  CLOUD_TMP="${CLOUD_STATE}.tmp"
  mkdir -p "$CLOUD_TMP"
}

gcp_end() {
  local status=$?
  rm -rf -- "${CLOUD_TMP:-}"
  if [[ "${TEESTA_CLOUD_KEEP:-}" == 1 ]]; then
    cloud_log "TEESTA_CLOUD_KEEP=1: the resources of run ${CLOUD_RUN} stay; remove them with: $0 teardown ${CLOUD_STATE}"
  else
    cloud_teardown || status=1
  fi
  exit "$status"
}

# gcp_bucket: the bucket of the run, created on first use. Prints its name.
gcp_bucket() {
  local bucket
  bucket="$(awk -F '\t' '$1 == "bucket" { print $2 }' "$CLOUD_STATE" | tail -n 1)"
  if [[ -z "$bucket" ]]; then
    bucket="$CLOUD_RUN"
    gcloud_cli storage buckets create "gs://${bucket}" --location "$GCP_REGION" --uniform-bucket-level-access >&2 ||
      cloud_die "could not create the bucket gs://${bucket}"
    cloud_created bucket "$bucket"
  fi
  printf '%s\n' "$bucket"
}

# gcp_image_from_archive ARCHIVE NAME [FEATURES]: upload a disk archive (a
# gzip-compressed tar archive in the old GNU format that holds disk.raw) and
# create an image from it. Prints the image name.
gcp_image_from_archive() {
  local archive="$1" name="$2" features="${3:-}" bucket arguments
  bucket="$(gcp_bucket)"
  gcloud_cli storage cp "$archive" "gs://${bucket}/${name}.tar.gz" >&2 || cloud_die "could not upload ${archive}"
  arguments=(compute images create "$name" --source-uri "gs://${bucket}/${name}.tar.gz"
    --labels "teesta-run=${CLOUD_RUN}" --description "TEESTA image of run ${CLOUD_RUN}")
  [[ -z "$features" ]] || arguments+=(--guest-os-features "$features")
  gcloud_cli "${arguments[@]}" >&2 || cloud_die "could not create the image ${name}"
  cloud_created image "$name"
  printf '%s\n' "$name"
}

# gcp_register: the disk archive of the loaded service becomes an image.
gcp_register() {
  local features
  [[ "$SERVICE_FORMAT" == raw-tar-gz ]] || cloud_die "service ${SERVICE_NAME} names a ${SERVICE_FORMAT} disk; Google Cloud takes the disk archive"
  features="$(cloud_service_field "$SERVICE_REGISTER" guestOsFeatures)"
  gcp_image_from_archive "${SERVICE_OUTPUT}/${SERVICE_ARTIFACT}" "${CLOUD_RUN}-${SERVICE_NAME}" "${features// /,}"
}

gcp_console() {
  gcloud_cli compute instances get-serial-port-output "$GCP_INSTANCE" --zone "$GCP_ZONE" --port 1
}

# gcp_check_request REQUEST_DISK: refuse a file that is no request disk before
# anything is created.
gcp_check_request() {
  [[ -f "$1" ]] || cloud_die "no request disk: $1"
  [[ "$(head -c 16 "$1")" == TEESTA-REQUEST-1 ]] || cloud_die "$1 is not a request disk of teesta attest request"
}

# gcp_launch IMAGE REQUEST_DISK CONSOLE_LOG: an instance of the loaded service
# with the request as its second disk.
gcp_launch() {
  local image="$1" request_disk="$2" console_log="$3" request_image machine requirement arguments
  gcp_check_request "$request_disk"
  # A disk on Google Cloud comes from an image, and an image from an archive
  # that holds disk.raw in a whole number of GiB.
  mkdir -p "${CLOUD_TMP}/request"
  cp -- "$request_disk" "${CLOUD_TMP}/request/disk.raw"
  truncate -s 1G "${CLOUD_TMP}/request/disk.raw"
  tar --format=oldgnu -S -C "${CLOUD_TMP}/request" -czf "${CLOUD_TMP}/request.tar.gz" disk.raw
  request_image="$(gcp_image_from_archive "${CLOUD_TMP}/request.tar.gz" "${CLOUD_RUN}-request")"

  case "$SERVICE_NAME" in
    gcp-tdx) machine="${INSTANCE_TYPE:-c3-standard-4}" ;;
    *) machine="${INSTANCE_TYPE:-n2d-standard-2}" ;;
  esac
  GCP_INSTANCE="$CLOUD_RUN"
  arguments=(compute instances create "$GCP_INSTANCE" --zone "$GCP_ZONE" --machine-type "$machine"
    --create-disk "boot=yes,auto-delete=yes,image=projects/${GCP_PROJECT}/global/images/${image},interface=NVME"
    --create-disk "auto-delete=yes,name=${CLOUD_RUN}-request,image=projects/${GCP_PROJECT}/global/images/${request_image},interface=NVME"
    --network-interface "no-address,nic-type=GVNIC" --no-service-account --no-scopes
    --no-shielded-secure-boot --labels "teesta-run=${CLOUD_RUN}")
  # The requirements of the profile are options of the client: name=value.
  for requirement in $(cloud_service_field "$SERVICE_INSTANCE" requires); do
    [[ "$requirement" =~ ^[a-z-]+=[A-Za-z0-9_]+$ ]] || cloud_die "service ${SERVICE_NAME} states an instance requirement that is no option: ${requirement}"
    arguments+=("--${requirement}")
    [[ "$requirement" != confidential-compute-type=SEV_SNP ]] || arguments+=(--min-cpu-platform "AMD Milan")
  done
  gcloud_cli "${arguments[@]}" >&2 || cloud_die "could not launch an instance of ${SERVICE_NAME}"
  cloud_created instance "$GCP_INSTANCE"
  cloud_wait_for_evidence gcp_console "$console_log" "${TEESTA_CLOUD_TIMEOUT:-900}"
}

# What the teardown calls for each kind of resource. The disks of an instance
# are deleted with it.
cloud_delete_instance() {
  gcloud_cli compute instances delete "$1" --zone "$GCP_ZONE" > /dev/null
}
cloud_delete_image() {
  gcloud_cli compute images delete "$1" > /dev/null
}
cloud_delete_bucket() {
  gcloud_cli storage rm --recursive "gs://$1" > /dev/null
}

command="${1:-}"
[[ $# -eq 0 ]] || shift
case "$command" in
  run)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    cloud_load_service "$1" "$2" gcp
    gcp_check_request "$3"
    gcp_begin
    trap gcp_end EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    gcp_launch "$(gcp_register)" "$3" "$4"
    ;;
  register)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    cloud_load_service "$1" "$2" gcp
    gcp_begin
    image="$(gcp_register)"
    rm -rf -- "$CLOUD_TMP"
    printf 'image=%s\nstate=%s\n' "$image" "$CLOUD_STATE"
    ;;
  launch)
    [[ $# -eq 5 ]] || { usage >&2; exit 2; }
    [[ -n "${TEESTA_CLOUD_STATE:-}" ]] || cloud_die "launch continues a run: set TEESTA_CLOUD_STATE to the state file that register printed"
    cloud_load_service "$1" "$2" gcp
    gcp_check_request "$4"
    gcp_begin
    status=0
    gcp_launch "$3" "$4" "$5" || status=1
    rm -rf -- "$CLOUD_TMP"
    printf 'state=%s\n' "$CLOUD_STATE"
    exit "$status"
    ;;
  teardown)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    cloud_confirm gcp "${GCP_PROJECT:-}" "${GCP_ZONE:-}"
    cloud_run_resume "$1"
    cloud_teardown
    ;;
  -h | --help | help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
