#!/usr/bin/env bash
# Runs the cvm image on Azure with the az command-line client: uploads the
# fixed-size VHD of a cvm output, creates a Compute Gallery image version for
# confidential VMs from it, launches a confidential VM of one of its Azure
# services with a request disk, reads the evidence from the serial log of the
# VM, and removes what it created.
#
# Usage:
#   azure.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG
#       register, launch and wait for the evidence; everything that was
#       created is removed when the command ends, unless TEESTA_CLOUD_KEEP=1
#   azure.sh register OUTPUT_DIR SERVICE
#       upload the VHD and create an image version; prints its ID
#   azure.sh launch OUTPUT_DIR SERVICE IMAGE_ID REQUEST_DISK CONSOLE_LOG
#       launch a VM of the image version with the request disk as its data
#       disk and wait for the evidence in its serial log
#   azure.sh teardown STATE_FILE
#       remove the resources that a run recorded
#
# SERVICE is azure-snp or azure-tdx. REQUEST_DISK is written by `teesta attest
# request`. CONSOLE_LOG receives the serial log, which `teesta verify
# --evidence` and `teesta attest inspect` take as it is.
#
# Environment:
#   AZURE_SUBSCRIPTION, AZURE_LOCATION   required: the subscription (name or
#                             ID) and the region of the run
#   TEESTA_CLOUD_CONFIRM      required: azure:<AZURE_SUBSCRIPTION>:<AZURE_LOCATION>
#   TEESTA_CLOUD_STATE        state file of a run to continue (register, launch)
#   TEESTA_CLOUD_KEEP=1       keep the resources of `run`
#   TEESTA_CLOUD_TIMEOUT      seconds to wait for the evidence (default 900)
#   INSTANCE_TYPE             VM size (default Standard_DC2as_v5 for azure-snp,
#                             Standard_DC2es_v5 for azure-tdx)
#   AZ_IMAGE                  container image of the client when it is not
#                             installed
#
# Everything of a run lives in one resource group of its own, which the
# teardown deletes as a whole. The VM gets no public address, no inbound rule,
# no managed identity and no login: the image is registered as specialized,
# so Azure provisions no user into it. Nothing here has an effect without the
# confirmation.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/cloud/common.sh
source "${script_dir}/common.sh"

AZ_IMAGE="${AZ_IMAGE:-mcr.microsoft.com/azure-cli:latest}"

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

az_cli() {
  cloud_cli az "$AZ_IMAGE" "$@" --subscription "$AZURE_SUBSCRIPTION" --only-show-errors --output tsv
}

azure_begin() {
  cloud_require_command python3
  cloud_confirm azure "${AZURE_SUBSCRIPTION:-}" "${AZURE_LOCATION:-}"
  [[ "$AZURE_LOCATION" =~ ^[a-z0-9]+$ ]] || cloud_die "AZURE_LOCATION must be a region name such as westeurope, got: ${AZURE_LOCATION}"
  if [[ -n "${TEESTA_CLOUD_STATE:-}" ]]; then
    cloud_run_resume "$TEESTA_CLOUD_STATE"
  else
    cloud_run_start azure
  fi
  CLOUD_TMP="${CLOUD_STATE}.tmp"
  mkdir -p "$CLOUD_TMP"
  # Names that Azure restricts: a storage account takes 3 to 24 lower-case
  # letters and digits, a gallery no hyphen.
  AZURE_GROUP="$CLOUD_RUN"
  AZURE_ACCOUNT="$(printf '%s' "$CLOUD_RUN" | tr -d -c 'a-z0-9' | tail -c 24)"
  AZURE_GALLERY="${CLOUD_RUN//-/_}"
  [[ "${#AZURE_ACCOUNT}" -ge 3 ]] || cloud_die "the run name ${CLOUD_RUN} gives no storage account name"
}

azure_end() {
  local status=$?
  rm -rf -- "${CLOUD_TMP:-}"
  if [[ "${TEESTA_CLOUD_KEEP:-}" == 1 ]]; then
    cloud_log "TEESTA_CLOUD_KEEP=1: the resources of run ${CLOUD_RUN} stay; remove them with: $0 teardown ${CLOUD_STATE}"
  else
    cloud_teardown || status=1
  fi
  exit "$status"
}

# azure_storage: the resource group of the run and, in it, the storage account
# and the container for the VHDs, created on first use. Sets AZURE_BLOBS to
# the URL of the container.
azure_storage() {
  local endpoint
  if ! grep -q "^resource_group	${AZURE_GROUP}\$" "$CLOUD_STATE"; then
    az_cli group create --name "$AZURE_GROUP" --location "$AZURE_LOCATION" --tags "teesta-run=${CLOUD_RUN}" > /dev/null ||
      cloud_die "could not create the resource group ${AZURE_GROUP}"
    cloud_created resource_group "$AZURE_GROUP"
    az_cli storage account create --resource-group "$AZURE_GROUP" --name "$AZURE_ACCOUNT" --location "$AZURE_LOCATION" \
      --sku Standard_LRS --kind StorageV2 --allow-blob-public-access false --min-tls-version TLS1_2 \
      --tags "teesta-run=${CLOUD_RUN}" > /dev/null || cloud_die "could not create the storage account ${AZURE_ACCOUNT}"
    az_cli storage container create --account-name "$AZURE_ACCOUNT" --name disks --auth-mode key > /dev/null ||
      cloud_die "could not create the container for the disks"
  fi
  endpoint="$(az_cli storage account show --resource-group "$AZURE_GROUP" --name "$AZURE_ACCOUNT" --query primaryEndpoints.blob)"
  [[ "$endpoint" == https://*/ ]] || cloud_die "the storage account ${AZURE_ACCOUNT} has no blob endpoint"
  AZURE_BLOBS="${endpoint}disks"
}

# azure_upload_vhd FILE NAME: upload a fixed-size VHD as a page blob. Prints
# its URL.
azure_upload_vhd() {
  local file="$1" name="$2"
  az_cli storage blob upload --account-name "$AZURE_ACCOUNT" --container-name disks --name "${name}.vhd" \
    --file "$file" --type page --auth-mode key > /dev/null || cloud_die "could not upload ${file}"
  printf '%s/%s.vhd\n' "$AZURE_BLOBS" "$name"
}

# azure_register: the VHD of the loaded service becomes an image version of a
# gallery of the run. Prints the ID of the image version.
azure_register() {
  local uri definition="${SERVICE_NAME}" generation security architecture image
  [[ "$SERVICE_FORMAT" == vhd-fixed ]] || cloud_die "service ${SERVICE_NAME} names a ${SERVICE_FORMAT} disk; Azure takes the fixed-size VHD"
  generation="$(cloud_service_field "$SERVICE_REGISTER" hyperVGeneration)"
  security="$(cloud_service_field "$SERVICE_REGISTER" securityType)"
  architecture="$(cloud_service_field "$SERVICE_REGISTER" architecture)"
  [[ -n "$generation" && -n "$security" && -n "$architecture" ]] ||
    cloud_die "service ${SERVICE_NAME} does not state the generation, the security type and the architecture of its image"
  azure_storage
  uri="$(azure_upload_vhd "${SERVICE_OUTPUT}/${SERVICE_ARTIFACT}" "${SERVICE_NAME}")"
  az_cli sig create --resource-group "$AZURE_GROUP" --gallery-name "$AZURE_GALLERY" --location "$AZURE_LOCATION" \
    --tags "teesta-run=${CLOUD_RUN}" > /dev/null || cloud_die "could not create the gallery ${AZURE_GALLERY}"
  # A specialized image is booted as it is: Azure waits for no provisioning
  # agent and places no user or key in it.
  az_cli sig image-definition create --resource-group "$AZURE_GROUP" --gallery-name "$AZURE_GALLERY" \
    --gallery-image-definition "$definition" --publisher teesta --offer cvm --sku "$SERVICE_NAME" \
    --os-type Linux --os-state Specialized --hyper-v-generation "$generation" --architecture "$architecture" \
    --features "SecurityType=${security}" --location "$AZURE_LOCATION" > /dev/null ||
    cloud_die "could not create the image definition of ${SERVICE_NAME}"
  image="$(az_cli sig image-version create --resource-group "$AZURE_GROUP" --gallery-name "$AZURE_GALLERY" \
    --gallery-image-definition "$definition" --gallery-image-version 1.0.0 --location "$AZURE_LOCATION" \
    --os-vhd-storage-account "$AZURE_ACCOUNT" --os-vhd-uri "$uri" --replica-count 1 --query id)" ||
    cloud_die "could not create the image version of ${SERVICE_NAME}"
  [[ "$image" == /subscriptions/*/versions/1.0.0 ]] || cloud_die "could not create the image version of ${SERVICE_NAME}"
  printf '%s\n' "$image"
}

azure_console() {
  az_cli vm boot-diagnostics get-boot-log --resource-group "$AZURE_GROUP" --name "$AZURE_VM"
}

# azure_launch IMAGE REQUEST_DISK CONSOLE_LOG: a confidential VM of the loaded
# service with the request as its data disk.
azure_launch() {
  local image="$1" request_disk="$2" console_log="$3" uri disk size requirement arguments
  [[ -f "$request_disk" ]] || cloud_die "no request disk: ${request_disk}"
  [[ "$(head -c 16 "$request_disk")" == TEESTA-REQUEST-1 ]] || cloud_die "${request_disk} is not a request disk of teesta attest request"
  azure_storage
  # A managed disk comes from a fixed-size VHD: the request, padded to a whole
  # MiB, and the 512-byte footer of the format.
  python3 - "$request_disk" "${CLOUD_TMP}/request.vhd" <<'PYEOF'
import hashlib
import struct
import sys

data = open(sys.argv[1], "rb").read()
size = max(1 << 20, -(-len(data) // (1 << 20)) * (1 << 20))
data = data.ljust(size, b"\0")
sectors = size // 512
per_track = 17
cylinders_times_heads = sectors // per_track
heads = max((cylinders_times_heads + 1023) // 1024, 4)
if cylinders_times_heads >= heads * 1024 or heads > 16:
    per_track, heads = 31, 16
    cylinders_times_heads = sectors // per_track
if cylinders_times_heads >= heads * 1024:
    per_track, heads = 63, 16
    cylinders_times_heads = sectors // per_track
footer = bytearray(512)
struct.pack_into(
    ">8sIIQI4sI4sQQHBBII16sB", footer, 0,
    b"conectix", 2, 0x00010000, 0xFFFFFFFFFFFFFFFF, 0, b"qem2", 0x00010000, b"Wi2k",
    size, size, cylinders_times_heads // heads, heads, per_track, 2, 0, hashlib.sha256(data).digest()[:16], 0,
)
struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
open(sys.argv[2], "wb").write(data + bytes(footer))
PYEOF
  uri="$(azure_upload_vhd "${CLOUD_TMP}/request.vhd" "${CLOUD_RUN}-request")"
  disk="$(az_cli disk create --resource-group "$AZURE_GROUP" --name "${CLOUD_RUN}-request" --location "$AZURE_LOCATION" \
    --source "$uri" --sku Standard_LRS --tags "teesta-run=${CLOUD_RUN}" --query id)" || cloud_die "could not create the request disk"
  [[ "$disk" == /subscriptions/*/disks/* ]] || cloud_die "could not create the request disk"

  case "$SERVICE_NAME" in
    azure-tdx) size="${INSTANCE_TYPE:-Standard_DC2es_v5}" ;;
    *) size="${INSTANCE_TYPE:-Standard_DC2as_v5}" ;;
  esac
  AZURE_VM="$CLOUD_RUN"
  arguments=(vm create --resource-group "$AZURE_GROUP" --name "$AZURE_VM" --location "$AZURE_LOCATION"
    --image "$image" --specialized --size "$size" --attach-data-disks "$disk"
    --os-disk-security-encryption-type VMGuestStateOnly
    --public-ip-address "" --nsg-rule NONE --tags "teesta-run=${CLOUD_RUN}")
  # The requirements of the profile, as options of the client.
  for requirement in $(cloud_service_field "$SERVICE_INSTANCE" requires); do
    case "$requirement" in
      security-type=ConfidentialVM) arguments+=(--security-type ConfidentialVM) ;;
      secure-boot=disabled) arguments+=(--enable-secure-boot false) ;;
      vtpm=enabled) arguments+=(--enable-vtpm true) ;;
      *) cloud_die "service ${SERVICE_NAME} states an instance requirement that this script does not know: ${requirement}" ;;
    esac
  done
  az_cli "${arguments[@]}" > /dev/null || cloud_die "could not launch a VM of ${SERVICE_NAME}"
  # The serial log is kept from the moment boot diagnostics are on. The guest
  # answers the request at every boot, so the VM is restarted once they are.
  az_cli vm boot-diagnostics enable --resource-group "$AZURE_GROUP" --name "$AZURE_VM" > /dev/null ||
    cloud_die "could not enable boot diagnostics of ${AZURE_VM}"
  az_cli vm restart --resource-group "$AZURE_GROUP" --name "$AZURE_VM" > /dev/null || cloud_die "could not restart ${AZURE_VM}"
  cloud_wait_for_evidence azure_console "$console_log" "${TEESTA_CLOUD_TIMEOUT:-900}"
}

# What the teardown calls. The resource group holds everything of the run.
cloud_delete_resource_group() {
  az_cli group delete --name "$1" --yes > /dev/null
}

command="${1:-}"
[[ $# -eq 0 ]] || shift
case "$command" in
  run)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    cloud_load_service "$1" "$2" azure
    azure_begin
    trap azure_end EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    image="$(azure_register)"
    azure_launch "$image" "$3" "$4"
    ;;
  register)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    cloud_load_service "$1" "$2" azure
    azure_begin
    image="$(azure_register)"
    rm -rf -- "$CLOUD_TMP"
    printf 'image=%s\nstate=%s\n' "$image" "$CLOUD_STATE"
    ;;
  launch)
    [[ $# -eq 5 ]] || { usage >&2; exit 2; }
    [[ -n "${TEESTA_CLOUD_STATE:-}" ]] || cloud_die "launch continues a run: set TEESTA_CLOUD_STATE to the state file that register printed"
    cloud_load_service "$1" "$2" azure
    azure_begin
    status=0
    azure_launch "$3" "$4" "$5" || status=1
    rm -rf -- "$CLOUD_TMP"
    printf 'state=%s\n' "$CLOUD_STATE"
    exit "$status"
    ;;
  teardown)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    cloud_confirm azure "${AZURE_SUBSCRIPTION:-}" "${AZURE_LOCATION:-}"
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
