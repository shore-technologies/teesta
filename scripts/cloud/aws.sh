#!/usr/bin/env bash
# Runs TEESTA images on AWS with the AWS command-line client: registers the
# disk of a cvm output as an AMI, launches an instance of one of its AWS
# services with a request disk, reads the evidence from the serial console of
# the instance, and removes what it created. For the nitro target it runs the
# enclave image on an enclave-enabled parent instance instead.
#
# Usage:
#   aws.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG
#       register, launch and wait for the evidence; everything that was
#       created is removed when the command ends, unless TEESTA_CLOUD_KEEP=1
#   aws.sh register OUTPUT_DIR SERVICE
#       import the disk as a snapshot and register an AMI; prints its ID
#   aws.sh launch OUTPUT_DIR SERVICE IMAGE_ID REQUEST_DISK CONSOLE_LOG
#       launch an instance of the AMI with the request disk as its second
#       volume and wait for the evidence on its console
#   aws.sh enclave OUTPUT_DIR TEESTA_BINARY NONCE CONSOLE_LOG
#       run enclave.eif of a nitro output on a parent instance; the parent
#       hands the request to the enclave over vsock and prints its evidence
#   aws.sh teardown STATE_FILE
#       remove the resources that a run recorded
#
# SERVICE is aws-ec2 or aws-snp. REQUEST_DISK is written by `teesta attest
# request`. CONSOLE_LOG receives the console output, which `teesta verify
# --evidence` and `teesta attest inspect` take as it is.
#
# Environment:
#   AWS_PROFILE, AWS_REGION   required: the account and the region of the run
#   TEESTA_CLOUD_CONFIRM      required: aws:<AWS_PROFILE>:<AWS_REGION>
#   TEESTA_CLOUD_STATE        state file of a run to continue (register, launch)
#   TEESTA_CLOUD_KEEP=1       keep the resources of `run` and `enclave`
#   TEESTA_CLOUD_TIMEOUT      seconds to wait for the evidence (default 900)
#   INSTANCE_TYPE             instance type (default m6a.large; m5.xlarge for
#                             the parent of an enclave)
#   SUBNET_ID                 subnet to launch in (default: the default VPC)
#   ENCLAVE_DEBUG=1           run the enclave in debug mode; its evidence must
#                             then be rejected
#   KEY_HASH                  key hash for the request of `enclave` (optional)
#   AWS_CLI_IMAGE             container image of the client when it is not
#                             installed
#
# The script opens no inbound port, attaches no key pair and no instance
# profile, and disables the instance metadata service on the instances that
# boot a TEESTA image. Nothing here has an effect without the confirmation.
set -euo pipefail
# A failure inside a function whose output is captured ends the script too.
shopt -s inherit_errexit

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/cloud/common.sh
source "${script_dir}/common.sh"

AWS_CLI_IMAGE="${AWS_CLI_IMAGE:-public.ecr.aws/aws-cli/aws-cli:latest}"
EBS_BLOCK_SIZE=524288
ENCLAVE_VSOCK_PORT=9100

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

aws_cli() {
  cloud_cli aws "$AWS_CLI_IMAGE" --profile "$AWS_PROFILE" --region "$AWS_REGION" --output text "$@"
}

aws_tags() {
  # Tags for --tag-specifications of the given resource type.
  printf 'ResourceType=%s,Tags=[{Key=teesta-run,Value=%s},{Key=Name,Value=%s}]' "$1" "$CLOUD_RUN" "$CLOUD_RUN"
}

aws_begin() {
  cloud_require_command python3
  cloud_confirm aws "${AWS_PROFILE:-}" "${AWS_REGION:-}"
  if [[ -n "${TEESTA_CLOUD_STATE:-}" ]]; then
    cloud_run_resume "$TEESTA_CLOUD_STATE"
  else
    cloud_run_start aws
  fi
  CLOUD_TMP="${CLOUD_STATE}.tmp"
  mkdir -p "$CLOUD_TMP"
}

# aws_keep: for the commands that leave their resources for a later command,
# say where they are recorded when the command fails.
aws_keep() {
  local status=$?
  rm -rf -- "${CLOUD_TMP:-}"
  ((status == 0)) || cloud_log "the command failed; what it created is listed in ${CLOUD_STATE}. Remove it with: $0 teardown ${CLOUD_STATE}"
  exit "$status"
}

aws_end() {
  local status=$?
  rm -rf -- "${CLOUD_TMP:-}"
  if [[ "${TEESTA_CLOUD_KEEP:-}" == 1 ]]; then
    cloud_log "TEESTA_CLOUD_KEEP=1: the resources of run ${CLOUD_RUN} stay; remove them with: $0 teardown ${CLOUD_STATE}"
  else
    cloud_teardown || status=1
  fi
  exit "$status"
}

# aws_snapshot_from_file FILE NAME: create an EBS snapshot with the content
# of the file through the EBS direct APIs, block by block; blocks of zeros are
# left out. Prints the snapshot ID.
aws_snapshot_from_file() {
  local file="$1" name="$2" size gib snapshot blocks="${CLOUD_TMP}/blocks-$2" changed=0 index checksum
  size="$(stat -c %s "$file")"
  gib=$(((size + (1 << 30) - 1) >> 30))
  snapshot="$(aws_cli ebs start-snapshot --volume-size "$gib" --description "TEESTA ${name}" \
    --tags "Key=teesta-run,Value=${CLOUD_RUN}" "Key=Name,Value=${name}" --query SnapshotId)"
  [[ "$snapshot" == snap-* ]] || cloud_die "could not start a snapshot for ${file}"
  cloud_created snapshot "$snapshot"
  mkdir -p "$blocks"
  python3 - "$file" "$blocks" "$EBS_BLOCK_SIZE" > "${blocks}/index" <<'PYEOF'
import base64
import hashlib
import pathlib
import sys

source, target, size = sys.argv[1], pathlib.Path(sys.argv[2]), int(sys.argv[3])
with open(source, "rb") as disk:
    index = 0
    while True:
        block = disk.read(size)
        if not block:
            break
        if block.strip(b"\0"):
            block = block.ljust(size, b"\0")
            (target / f"block-{index}").write_bytes(block)
            print(index, base64.b64encode(hashlib.sha256(block).digest()).decode())
        index += 1
PYEOF
  while read -r index checksum; do
    aws_cli ebs put-snapshot-block --snapshot-id "$snapshot" --block-index "$index" \
      --block-data "${blocks}/block-${index}" --data-length "$EBS_BLOCK_SIZE" \
      --checksum "$checksum" --checksum-algorithm SHA256 > /dev/null
    changed=$((changed + 1))
  done < "${blocks}/index"
  rm -rf -- "$blocks"
  aws_cli ebs complete-snapshot --snapshot-id "$snapshot" --changed-blocks-count "$changed" > /dev/null
  aws_cli ec2 wait snapshot-completed --snapshot-ids "$snapshot"
  cloud_log "snapshot ${snapshot} holds ${file} (${changed} blocks with data)"
  printf '%s\n' "$snapshot"
}

# aws_register: the disk of the loaded service becomes an AMI. Prints its ID.
aws_register() {
  local snapshot image name="${CLOUD_RUN}-${SERVICE_NAME}" tpm arguments
  [[ "$SERVICE_FORMAT" == raw ]] || cloud_die "service ${SERVICE_NAME} names a ${SERVICE_FORMAT} disk; AWS takes the raw disk"
  snapshot="$(aws_snapshot_from_file "${SERVICE_OUTPUT}/${SERVICE_ARTIFACT}" "$name")"
  arguments=(ec2 register-image --name "$name" --description "TEESTA ${SERVICE_NAME} image of run ${CLOUD_RUN}"
    --architecture "$(cloud_service_field "$SERVICE_REGISTER" architecture)" --virtualization-type hvm
    --boot-mode "$(cloud_service_field "$SERVICE_REGISTER" bootMode)"
    --root-device-name /dev/xvda
    --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=${snapshot},VolumeType=gp3,DeleteOnTermination=true}"
    --tag-specifications "$(aws_tags image)" --query ImageId)
  [[ "$(cloud_service_field "$SERVICE_REGISTER" enaSupport)" != true ]] || arguments+=(--ena-support)
  tpm="$(cloud_service_field "$SERVICE_REGISTER" tpmSupport)"
  [[ -z "$tpm" ]] || arguments+=(--tpm-support "$tpm")
  image="$(aws_cli "${arguments[@]}")"
  [[ "$image" == ami-* ]] || cloud_die "could not register an image for ${SERVICE_NAME}"
  cloud_created image "$image"
  aws_cli ec2 wait image-available --image-ids "$image"
  printf '%s\n' "$image"
}

# aws_security_group: a security group for the run, without inbound rules.
# Prints its ID.
aws_security_group() {
  local group arguments=(ec2 create-security-group --group-name "$CLOUD_RUN"
    --description "TEESTA run ${CLOUD_RUN}: no inbound access"
    --tag-specifications "$(aws_tags security-group)" --query GroupId)
  if [[ -n "${SUBNET_ID:-}" ]]; then
    arguments+=(--vpc-id "$(aws_cli ec2 describe-subnets --subnet-ids "$SUBNET_ID" --query 'Subnets[0].VpcId')")
  fi
  group="$(aws_cli "${arguments[@]}")"
  [[ "$group" == sg-* ]] || cloud_die "could not create a security group"
  cloud_created security_group "$group"
  printf '%s\n' "$group"
}

aws_console() {
  aws_cli ec2 get-console-output --instance-id "$AWS_INSTANCE" --latest --query Output
}

# aws_launch IMAGE REQUEST_DISK CONSOLE_LOG: an instance of the loaded service
# with the request disk as its second volume.
aws_launch() {
  local image="$1" request_disk="$2" console_log="$3" request_snapshot group arguments
  request_snapshot="$(aws_snapshot_from_file "$request_disk" "${CLOUD_RUN}-request")"
  group="$(aws_security_group)"
  arguments=(ec2 run-instances --image-id "$image" --instance-type "${INSTANCE_TYPE:-m6a.large}" --count 1
    --security-group-ids "$group" --instance-initiated-shutdown-behavior terminate
    --block-device-mappings "DeviceName=/dev/sdf,Ebs={SnapshotId=${request_snapshot},VolumeType=gp3,DeleteOnTermination=true}"
    --metadata-options HttpEndpoint=disabled
    --tag-specifications "$(aws_tags instance)" "$(aws_tags volume)" --query 'Instances[0].InstanceId')
  case " $(cloud_service_field "$SERVICE_INSTANCE" requires) " in
    *" AmdSevSnp=enabled "*) arguments+=(--cpu-options AmdSevSnp=enabled) ;;
  esac
  [[ -z "${SUBNET_ID:-}" ]] || arguments+=(--subnet-id "$SUBNET_ID")
  AWS_INSTANCE="$(aws_cli "${arguments[@]}")"
  [[ "$AWS_INSTANCE" == i-* ]] || cloud_die "could not launch an instance of ${SERVICE_NAME}"
  cloud_created instance "$AWS_INSTANCE"
  cloud_wait_for_evidence aws_console "$console_log" "${TEESTA_CLOUD_TIMEOUT:-900}"
}

# aws_enclave OUTPUT_DIR TEESTA_BINARY NONCE CONSOLE_LOG: the enclave image of
# a nitro output on a parent instance. The parent gets the image, the teesta
# binary and the request on a second volume and runs the script below at its
# first boot; nobody logs in.
aws_enclave() {
  local output="$1" teesta="$2" nonce="$3" console_log="$4" bundle snapshot group image arguments debug=""
  [[ -f "${output}/SHA256SUMS" && -f "${output}/enclave.eif" ]] || cloud_die "${output} is not a nitro output directory"
  grep -q '  enclave.eif$' "${output}/SHA256SUMS" || cloud_die "enclave.eif is not listed in SHA256SUMS of ${output}"
  (cd "$output" && sha256sum --quiet -c SHA256SUMS >&2) || cloud_die "${output} does not match its SHA256SUMS; nothing is uploaded from it"
  [[ -x "$teesta" ]] || cloud_die "no teesta binary for the parent instance: ${teesta}"
  [[ "$nonce" =~ ^[0-9a-f]{32,128}$ ]] || cloud_die "the nonce must be 16 to 64 bytes in lower-case hexadecimal"
  [[ -z "${KEY_HASH:-}" || "$KEY_HASH" =~ ^[0-9a-f]{64}$ ]] || cloud_die "KEY_HASH must be 32 bytes in lower-case hexadecimal"
  [[ "${ENCLAVE_DEBUG:-}" != 1 ]] || debug=--debug-mode

  bundle="${CLOUD_TMP}/enclave-bundle"
  mkdir -p "$bundle"
  cp -- "${output}/enclave.eif" "${bundle}/enclave.eif"
  install -m 0755 -- "$teesta" "${bundle}/teesta"
  printf 'NONCE=%s\nKEY_HASH=%s\nDEBUG=%s\nPORT=%s\n' "$nonce" "${KEY_HASH:-}" "$debug" "$ENCLAVE_VSOCK_PORT" > "${bundle}/run.env"
  tar -C "$bundle" -cf "${CLOUD_TMP}/enclave-bundle.tar" run.env teesta enclave.eif
  snapshot="$(aws_snapshot_from_file "${CLOUD_TMP}/enclave-bundle.tar" "${CLOUD_RUN}-enclave-bundle")"
  group="$(aws_security_group)"
  image="$(aws_cli ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value)"
  [[ "$image" == ami-* ]] || cloud_die "could not resolve the Amazon Linux 2023 image for the parent instance"
  cat > "${CLOUD_TMP}/parent.sh" <<'PARENTEOF'
#!/bin/bash
# First boot of the parent instance of a TEESTA enclave run. Everything goes
# to the serial console, which is all that leaves this instance.
exec > /dev/ttyS0 2>&1
set -u
echo "teesta-parent: starting"
dnf install -y aws-nitro-enclaves-cli || echo "teesta-parent: could not install the Nitro Enclaves CLI"
bundle=""
for device in /dev/nvme?n1 /dev/sd? /dev/xvd?; do
  [ -b "$device" ] || continue
  if tar -tf "$device" run.env > /dev/null 2>&1; then bundle="$device"; fi
done
if [ -z "$bundle" ]; then
  echo "teesta-parent: no bundle volume"
else
  mkdir -p /run/teesta && tar -xf "$bundle" -C /run/teesta
  . /run/teesta/run.env
  sed -i 's/^memory_mib:.*/memory_mib: 1024/' /etc/nitro_enclaves/allocator.yaml
  systemctl start nitro-enclaves-allocator.service
  /run/teesta/teesta version
  /run/teesta/teesta attest request --nonce "$NONCE" ${KEY_HASH:+--key-hash "$KEY_HASH"} --tee nitro \
    --serve-vsock "$PORT" --timeout 180s --out /run/teesta/evidence.json &
  request=$!
  # shellcheck disable=SC2086 # DEBUG is empty or one option
  nitro-cli run-enclave --eif-path /run/teesta/enclave.eif --cpu-count 2 --memory 1024 $DEBUG
  nitro-cli describe-enclaves
  wait "$request"
  echo "teesta-parent: the request ended with status $?"
  if [ -s /run/teesta/evidence.json ]; then
    echo "-----BEGIN TEESTA EVIDENCE-----"
    base64 -w 76 /run/teesta/evidence.json
    echo "-----END TEESTA EVIDENCE-----"
  else
    echo "teesta-parent: the enclave returned no evidence"
  fi
fi
echo "teesta-parent: done"
shutdown -h now
PARENTEOF
  arguments=(ec2 run-instances --image-id "$image" --instance-type "${INSTANCE_TYPE:-m5.xlarge}" --count 1
    --security-group-ids "$group" --instance-initiated-shutdown-behavior terminate
    --enclave-options Enabled=true
    --block-device-mappings "DeviceName=/dev/sdf,Ebs={SnapshotId=${snapshot},VolumeType=gp3,DeleteOnTermination=true}"
    --user-data "file://${CLOUD_TMP}/parent.sh"
    --tag-specifications "$(aws_tags instance)" "$(aws_tags volume)" --query 'Instances[0].InstanceId')
  [[ -z "${SUBNET_ID:-}" ]] || arguments+=(--subnet-id "$SUBNET_ID")
  AWS_INSTANCE="$(aws_cli "${arguments[@]}")"
  [[ "$AWS_INSTANCE" == i-* ]] || cloud_die "could not launch the parent instance"
  cloud_created instance "$AWS_INSTANCE"
  cloud_wait_for_evidence aws_console "$console_log" "${TEESTA_CLOUD_TIMEOUT:-900}" 'teesta-parent: done'
}

# What the teardown calls for each kind of resource.
cloud_delete_instance() {
  aws_cli ec2 terminate-instances --instance-ids "$1" > /dev/null && aws_cli ec2 wait instance-terminated --instance-ids "$1"
}
cloud_delete_image() {
  aws_cli ec2 deregister-image --image-id "$1" > /dev/null
}
cloud_delete_snapshot() {
  aws_cli ec2 delete-snapshot --snapshot-id "$1" > /dev/null
}
cloud_delete_security_group() {
  aws_cli ec2 delete-security-group --group-id "$1" > /dev/null
}

aws_load_service() {
  cloud_load_service "$1" "$2" aws
}

# aws_check_request_disk FILE: before anything is created.
aws_check_request_disk() {
  [[ -f "$1" ]] || cloud_die "no request disk: $1"
  [[ "$(head -c 16 "$1" | tr -d '\0')" == TEESTA-REQUEST-1 ]] || cloud_die "$1 is not a request disk of teesta attest request"
}

command="${1:-}"
[[ $# -eq 0 ]] || shift
case "$command" in
  run)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    aws_load_service "$1" "$2"
    aws_check_request_disk "$3"
    aws_begin
    trap aws_end EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    image="$(aws_register)"
    aws_launch "$image" "$3" "$4"
    ;;
  register)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    aws_load_service "$1" "$2"
    aws_begin
    trap aws_keep EXIT
    image="$(aws_register)"
    printf 'image=%s\nstate=%s\n' "$image" "$CLOUD_STATE"
    ;;
  launch)
    [[ $# -eq 5 ]] || { usage >&2; exit 2; }
    [[ -n "${TEESTA_CLOUD_STATE:-}" ]] || cloud_die "launch continues a run: set TEESTA_CLOUD_STATE to the state file that register printed"
    aws_load_service "$1" "$2"
    aws_check_request_disk "$4"
    aws_begin
    trap aws_keep EXIT
    aws_launch "$3" "$4" "$5"
    printf 'state=%s\n' "$CLOUD_STATE"
    ;;
  enclave)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    aws_begin
    trap aws_end EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    aws_enclave "$1" "$2" "$3" "$4"
    ;;
  teardown)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    cloud_confirm aws "${AWS_PROFILE:-}" "${AWS_REGION:-}"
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
