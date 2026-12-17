# Hardware validation runs

The scripts in this directory run TEESTA images where their evidence is rooted in hardware, and record what each run established. They are not part of `make test`: each one needs a host or an account that the automated tests do not have. The smoke test runs the flow of the two cloud scripts against stand-ins for the AWS, Google Cloud and Azure clients and for `teesta`, so that their levels, negative cases, teardown and result file are checked without an account.

A run reports up to three levels:

| Level | What it establishes |
|---|---|
| collection | The guest obtained evidence through the interface of the TEE or of the service. |
| platform | The vendor certificate chain, the report signature, the appraisal policy and the freshness of the evidence verify against the vendor's roots. |
| image | The measurements that the evidence reports equal the values that TEESTA computed for the signed build. A service whose evidence does not cover the image has no image level (`not-applicable`). |

The emulator (`teesta emulate`, `make e2e-attest`) reaches none of these levels with hardware roots. It exercises the same code with a test-only chain.

## Runs

| Script | Environment | Target | Levels it checks |
|---|---|---|---|
| `snp-host.sh` | A host with AMD SEV-SNP enabled, QEMU 9.1 or later | `sev-snp` | collection, platform, image |
| `tdx-host.sh` | A host with Intel TDX enabled, a QEMU with TDX support and the quote generation service | `tdx` | collection, platform, image (`MRTD`, `RTMR1`, `RTMR2`) |
| `aws-nitro-enclave.sh` | An AWS account; the script creates an enclave-enabled parent instance | `nitro` | collection, platform, image (`PCR0`, `PCR1`, `PCR2`) |
| `cloud-service.sh aws-ec2` | An AWS account; EC2 instance attestation (NitroTPM) | `cvm` | collection, platform, image (`PCR4`, `PCR12`) |
| `cloud-service.sh aws-snp` | An AWS account; EC2 with AMD SEV-SNP | `cvm` | collection, platform; no image level |
| `cloud-service.sh gcp-tdx` | A Google Cloud project; Confidential VM with Intel TDX | `cvm` | collection, platform; no image level |
| `cloud-service.sh gcp-snp` | A Google Cloud project; Confidential VM with AMD SEV-SNP | `cvm` | collection, platform; no image level |
| `cloud-service.sh azure-snp` | An Azure subscription; confidential VM with AMD SEV-SNP | `cvm` | collection, platform, image (`PCR11` of the virtual TPM) |
| `cloud-service.sh azure-tdx` | An Azure subscription; confidential VM with Intel TDX | `cvm` | collection, platform, image (`PCR11` of the virtual TPM) |

## What has been run

| Environment | collection | platform | image | Notes |
|---|---|---|---|---|
| AMD SEV-SNP host (`snp-host.sh`) | not run | not run | not run | No SEV-SNP host has been available. On a host without SEV-SNP the script records a failed collection, which was checked. |
| Intel TDX host (`tdx-host.sh`) | not run | not run | not run | The TDX host is not ready; see the preparation list below. On a host without TDX the script records a failed collection, which was checked. |
| AWS Nitro Enclaves (`aws-nitro-enclave.sh`) | not run | not run | not run | Needs the go-ahead of the account owner. |
| AWS EC2 instance attestation (`cloud-service.sh aws-ec2`) | not run | not run | not run | Needs the go-ahead of the account owner. |
| AWS EC2 SEV-SNP (`cloud-service.sh aws-snp`) | not run | not run | not applicable | Needs the go-ahead of the account owner. |
| Google Cloud TDX (`cloud-service.sh gcp-tdx`) | not run | not run | not applicable | Needs the go-ahead of the project owner. |
| Google Cloud SEV-SNP (`cloud-service.sh gcp-snp`) | not run | not run | not applicable | Needs the go-ahead of the project owner. |
| Azure SEV-SNP (`cloud-service.sh azure-snp`) | not run | not run | not run | Needs the go-ahead of the subscription owner. |
| Azure TDX (`cloud-service.sh azure-tdx`) | not run | not run | not run | Needs the go-ahead of the subscription owner. See the open questions under the Azure runs. |

No cloud resource has been created by these scripts so far. Everything they assume about a service comes from the provider's documentation and tools: that the service boots the `cvm` disk, that the guest finds the request volume, that the evidence leaves through the serial console, and that the service reports the registers that the build computed. The first run of each service settles these; a service that cannot reach its image level is recorded as such, not covered up.

Until the image level has passed on a host, the `LAUNCH_DIGEST` that a `sev-snp` build records and the `MRTD`, `RTMR1` and `RTMR2` that a `tdx` build records are expected values that have not been reproduced on hardware. A mismatch on the first host run would point at the firmware binary that the build ships or at the measure stage, and is fixed there; it is never covered with `--reference`.

## snp-host.sh

Prerequisites on the host:

- An AMD EPYC processor with SEV-SNP enabled in the firmware, and a host kernel whose KVM reports it: `/sys/module/kvm_amd/parameters/sev_snp` reads `Y`.
- QEMU 9.1 or later (`qemu-system-x86_64 -object help` lists `sev-snp-guest`), and access to `/dev/kvm`.
- The `teesta` binary, `jq` and `python3`.
- Network access to AMD's key distribution service (`kdsintf.amd.com`) when the host does not supply the certificate chain with the report, or a collateral directory.
- A signed `sev-snp` output directory and the identity of its signer.

```sh
teesta build sev-snp --sign
bash tests/hardware/snp-host.sh output/sev-snp \
  --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER
```

The script launches the output with `teesta launch`, which uses the firmware and the launch parameters of the output (`firmware.fd`, `launch.json`) and attaches a request disk with a fresh nonce. It then appraises the evidence from the guest console with `teesta attest inspect` and `teesta verify --evidence`, and checks that these are rejected: the evidence under another nonce, a report with one changed byte, a key hash that the guest did not bind, emulated evidence presented as hardware evidence, and hardware evidence under the emulator's test-only root. With `OTHER_BUILD=DIR` it also checks that the evidence does not verify against another signed build.

Results go to `tests/hardware/results/snp-host-<UTC time>/`, or to `RESULT_DIR`:

| File | Content |
|---|---|
| `result.json` | The environment, the TEESTA version, the three levels (`pass`, `fail` or `not-run`), the key type (VCEK or VLEK), the TCB versions, the outcome of every negative case and the paths of the other files. |
| `console.log` | The guest console. |
| `evidence.json` | The evidence document. |
| `platform-verdict.json`, `verdict.json` | The verdicts of `teesta attest inspect` and `teesta verify`. |

The exit status is 0 when every level passed and every negative case was rejected, 1 otherwise, and 2 for a usage error.

The results directory is not tracked by Git. A VCEK-signed report carries the chip identifier of the host; add evidence to the repository as a test fixture only after its owner has agreed.

## tdx-host.sh

Prerequisites on the host:

- An Intel Xeon processor with TDX enabled in the firmware, the TDX module loaded, and a host kernel whose KVM reports it: `/sys/module/kvm_intel/parameters/tdx` reads `Y`.
- A QEMU with TDX support (`qemu-system-x86_64 -object help` lists `tdx-guest`), and access to `/dev/kvm`.
- Intel's quote generation service (`qgsd`) running, listening on its Unix socket `/var/run/tdx-qgs/qgs.socket` or on the vsock port 4050 of the host, which is what its packaged configuration sets up. `teesta launch` takes the socket when it exists and `vsock:2:4050` otherwise; `LAUNCH_ARGS="--quote-generation ..."` names another address. A vsock address is not probed before the launch: a guest whose quote request finds no service prints no evidence, and the run records a failed collection. The host kernel must forward quote requests of a TD to QEMU (mainline Linux 6.16 or later, or a distribution kernel with TDX host support), and the platform registered with Intel so that the service can obtain a PCK certificate.
- The `teesta` binary, `jq` and `python3`.
- Network access to Intel's provisioning certification service for the TCB information, or a collateral directory.
- A signed `tdx` output directory and the identity of its signer.

Build and sign the image anywhere, copy the output directory to the host, and run:

```sh
teesta build tdx --sign
bash tests/hardware/tdx-host.sh output/tdx \
  --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER
```

The script launches the output with `teesta launch`, which boots the firmware of the output and its kernel, initramfs and command line with at least the memory that `launch.json` records, and never falls back to emulation. It writes the same files as `snp-host.sh`. An `MRTD` mismatch points at the firmware that the build ships; an `RTMR1` or `RTMR2` mismatch points at the measure stage of the build or at how the QEMU of the host loads the kernel. Either is fixed in the build, never covered with `--reference`.

The platform level of a TDX run needs Intel's TCB information and quoting enclave identity for the platform, and passes only when Intel rates the platform, the TDX module and the quoting enclave as up to date. A platform that Intel rates otherwise, for example as needing a microcode or firmware update, fails the `tcb-status` link and the platform level with the status that Intel gave; update the host and run again. Without the collateral, from the network or from a collateral directory, the status is reported as not evaluated and the level fails as well. No genuine quote has passed this evaluation in TEESTA's tests so far: the sample quote of the verification library passes the certificate chain and the signatures and then finds no matching TCB level in Intel's current collateral.

### Preparing a TDX host

Before TDX can be enabled, and independent of TEESTA:

1. Record the processor model, the number of sockets, the firmware version and the DIMM layout. For 4th and 5th generation Xeon processors Intel requires slot 0 of every memory channel to be populated, which is at least 8 DIMMs per socket, placed symmetrically. Without that layout TDX and SGX, which quote generation depends on, cannot be enabled.
2. Update the firmware and the microcode.
3. Install a host operating system whose kernel and QEMU support TDX hosts.
4. Install the quote generation service and a collateral caching service, and obtain an API key for Intel's provisioning certification service.
5. Build a `tdx` output and boot it on that host outside a TEE with `teesta emulate`, so that the host's QEMU and the launch parameters are exercised before TDX is on.

On the day TDX is enabled: enable TDX and SGX in the firmware settings, check `/sys/module/kvm_intel/parameters/tdx`, register the platform with Intel, start the quote generation service, and run `tdx-host.sh`.

## Cloud runs

The cloud scripts create billable resources through `scripts/cloud/aws.sh`, `scripts/cloud/gcp.sh` and `scripts/cloud/azure.sh`. Each script refuses to do anything unless the account, the region and a confirmation are given explicitly:

```sh
export AWS_PROFILE=my-profile AWS_REGION=us-east-2
export TEESTA_CLOUD_CONFIRM=aws:my-profile:us-east-2
```

```sh
export GCP_PROJECT=my-project GCP_ZONE=us-central1-a
export TEESTA_CLOUD_CONFIRM=gcp:my-project:us-central1-a
```

```sh
export AZURE_SUBSCRIPTION=my-subscription AZURE_LOCATION=westeurope
export TEESTA_CLOUD_CONFIRM=azure:my-subscription:westeurope
```

What a run creates and how it is contained:

- Every resource is tagged `teesta-run=<run>` and written to a state file under `.tools/cloud/` as soon as it exists. When the run ends, for any reason, the script removes the resources in reverse order and prints each removal. A resource that could not be removed stays in the state file and is reported as `NOT removed`; the `teardown STATE_FILE` command of the provider script removes it later.
- Instances get a security group without inbound rules, no key pair and no instance profile. The instances that boot a TEESTA image have the instance metadata service disabled. Nothing is logged into: the request reaches the guest on a second volume and the evidence leaves through the serial console.
- Only files of the output directory are uploaded, after the directory was checked against its `SHA256SUMS`; for an enclave run also the static `teesta` binary for the parent instance.
- The client of the provider (`aws`, `gcloud`, `az`) is the one on `PATH`, or its official container image when it is not installed.
- On Google Cloud a run creates one storage bucket for the disk archives, two images (the disk and the request disk) and one instance without an external address, a service account or access scopes.
- On Azure a run creates one resource group that holds everything else: a storage account without public blob access for the two VHDs, a Compute Gallery with one image version, the request disk, and one confidential VM with its network interface and virtual network. The VM has no public address, no inbound rule, no managed identity and no login. The teardown deletes the resource group as a whole.

The AWS client needs permission for the EBS direct APIs (`ebs:StartSnapshot`, `ebs:PutSnapshotBlock`, `ebs:CompleteSnapshot`), for `ec2:RegisterImage`, `ec2:RunInstances`, `ec2:CreateSecurityGroup`, `ec2:CreateTags`, `ec2:GetConsoleOutput`, the matching describe, wait and delete calls, and, for an enclave run, `ssm:GetParameter` on the public Amazon Linux parameter.

### cloud-service.sh

```sh
teesta build cvm --service aws-ec2 --service aws-snp --sign
bash tests/hardware/cloud-service.sh aws-ec2 output/cvm \
  --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER
bash tests/hardware/cloud-service.sh aws-snp output/cvm
```

The script writes a request disk for a fresh nonce and for the evidence type of the service, and runs `scripts/cloud/aws.sh run`: the disk is imported as an EBS snapshot and registered as an AMI with the parameters of `services.json`, one instance is launched with the request disk as its second volume (default type `m6a.large`; `INSTANCE_TYPE` and `SUBNET_ID` override), and the serial console is polled until the evidence appears or `TEESTA_CLOUD_TIMEOUT` (default 900 seconds) has passed. It then appraises the evidence with `teesta attest inspect` and, for a service with an image link, `teesta verify --service`. It checks that these are rejected: the evidence under another nonce, a report with one changed bit, the evidence presented for a service of another evidence type, and, for a service without an image link, an image verdict. With `OTHER_BUILD=DIR` it also checks that the evidence does not verify against another signed build.

`aws-snp` on shared tenancy is offered in few regions, and its reports are signed with a VLEK; the result file records the key type.

For the Google Cloud services the same command takes `gcp-tdx` or `gcp-snp`, after a build that selected them (`teesta build cvm --service gcp-tdx --service gcp-snp --sign`). The disk archive `disk.raw.tar.gz` is uploaded to a bucket of the run and becomes an image with the guest OS features of `services.json`; the instance is a `c3-standard-4` (TDX) or an `n2d-standard-2` on AMD Milan (SEV-SNP) unless `INSTANCE_TYPE` says otherwise, and the evidence is read from its serial port. Both services stop at the platform level: their evidence covers Google's firmware, not the disk. The `gcloud` client needs permission to create and delete buckets and objects, images and instances in the project, and to read the serial port output.

For the Azure services the same command takes `azure-snp` or `azure-tdx`, after a build that selected them (`teesta build cvm --service azure-snp --service azure-tdx --sign`). `disk.vhd` is uploaded as a page blob and becomes an image version of a gallery of the run, registered as a specialized generation 2 image with the security type of `services.json`, so that Azure boots it as it is and provisions nothing into it. The VM is a `Standard_DC2as_v5` (SEV-SNP) or a `Standard_DC2es_v5` (TDX) unless `INSTANCE_TYPE` says otherwise, with Secure Boot off and the virtual TPM on, and the request disk as its data disk. The serial log is kept only once boot diagnostics are on, so the script enables them and restarts the VM; the guest answers the request at every boot. Both services have an image level: the virtual TPM, whose key the hardware report binds, reports `PCR11`, which the build computed from the unified kernel image. The signed-in `az` account needs permission to create and delete resource groups in the subscription and, in them, storage accounts with key access, galleries, disks and virtual machines.

Open questions that the first Azure run settles, none of which has been tested:

- whether the kernel of the image boots as a guest behind Microsoft's paravisor on SEV-SNP and on TDX, and finds the request disk and the virtual TPM there;
- whether Azure accepts the unsigned unified kernel image with Secure Boot off, and whether `PCR11` then holds the value that the build computed;
- whether the evidence fits the serial log that boot diagnostics keep;
- for `azure-tdx`: the TD quote is issued by the instance metadata service, which the guest reaches over the network, and the image brings up no network.

### aws-nitro-enclave.sh

```sh
teesta build nitro --sign
bash tests/hardware/aws-nitro-enclave.sh output/nitro \
  --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER
```

The output must be built without a payload, so that the enclave only runs the guest tool. The script runs `scripts/cloud/aws.sh enclave`: an enclave-enabled Amazon Linux 2023 instance (default type `m5.xlarge`) receives the enclave image, the static `teesta` binary (`TEESTA_LINUX`, or `TEESTA` on a linux/amd64 machine) and the request on a second volume. At its first boot it installs the Nitro Enclaves CLI, starts `teesta attest request --serve-vsock`, runs the enclave, prints the evidence that the enclave returned on its serial console and shuts down. The script appraises the evidence with `teesta attest inspect` and `teesta verify`, and checks that these are rejected: the evidence under another nonce, a document with one changed bit, a key hash that the enclave did not bind, and the document of the same image run in debug mode, for which it runs a second parent instance (`SKIP_DEBUG=1` leaves it out).
