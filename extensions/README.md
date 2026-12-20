# Extensions and target contract

A target is its pipeline. Each target has one directory, `extensions/<target>/`, named like the target:

- `target.pkrvars.hcl`: the target file, a Packer variable file with the [target variables](#-target-variables).
- `builder.pkrvars.hcl`: the variables of the builder image, `target`, `base_image` and `builder_version`.
- `builder.sh`: the shell provisioner that sets up the builder image of the target.
- `pipeline.sh` and the stage scripts: the pipeline.

The built-in directories are `extensions/sev-snp`, `extensions/tdx`, `extensions/cvm`, `extensions/nitro`, `extensions/cca`, `extensions/trusty` and `extensions/optee`. Built-in targets use the same structure as external target extensions, so a repository can add a target or replace an entire build pipeline without changing TEESTA itself.

## 🧩 Add-on extensions

An add-on is a directory passed with repeatable `--extension DIR`. Include one or more of these hooks:

- `builder.sh`: a shell script that runs on top of the builder image of the build, in the order of the `--extension` options. The result is a derived image on the machine, tagged by the ID of the base image and the scripts, and reused while both stay the same; the record names the base as `builder-base` and the derived image as `builder-image`.
- `rootfs/`: files copied over the guest root filesystem for the targets `tdx`, `sev-snp`, `cvm`, `cca` and `optee`.
- `init.sh`: shell commands inserted into the generated guest `/init` after the standard mounts and the kernel modules, and before the payload starts; available for `tdx`, `sev-snp`, `cvm`, `cca` and `optee`.
- `stages/NN-name.sh`: numbered stage hook, run before the next higher-numbered stage of the pipeline. Stage names use a two-digit prefix such as `25-customize.sh`; a stage that does not run before the final stage of the pipeline fails the build with `extension stage <name> did not run before the target pipeline's final stage; choose a lower stage number`.

The pipelines of `nitro` and `trusty` build no guest root filesystem and do not use `rootfs/` or `init.sh`; when those hooks are present, the build log has the line `target pipeline <name> does not use rootfs/ or init.sh hooks from extension <ext>`. A target extension must call the shared `install_guest_base` helper to apply them; the helper also installs the kernel modules of the guest. A target extension that builds no guest root filesystem sets `GUEST_HOOKS=unused` before it calls `run_stages`, so that the build log has the same line. Add-ons are mounted read-only in the build container and their tree digest is recorded in the output manifest. The extension code runs as part of your build, so only use extension directories you trust. Extensions cannot enable Docker privileges or devices; grant those separately with `--privileged` and `--device` on `teesta build`.

```sh
teesta build tdx ./payload --extension ./my-image-customization
```

An add-on can combine the four hooks. Files written by its stages are covered by `SHA256SUMS` and listed as non-artifact outputs unless the target declares them as artifacts.

## 🎯 Target extensions and pipeline export

A target extension is a directory named like its target that holds `pipeline.sh`, `builder.sh`, `builder.pkrvars.hcl` with `target = "<name>"`, `target.pkrvars.hcl` with the same `target`, and its numbered stages. The file `pipeline.sh` tells a target extension from an add-on. A target extension supplies exactly one target. A name that a built-in target has is an error: `target extension "<name>" conflicts with an existing target`.

```sh
teesta list --extension ./custom-target
teesta build custom-target ./payload --extension ./custom-target
```

`teesta build` builds the builder image of a target extension from its `builder.sh`, under a tag that follows the base image, the builder version, the script and the features of the build; `teesta build custom-target --extension ./custom-target`, without a payload, only prepares it.

The Packer build template mounts the pipeline read-only at `/opt/images/targets/<pipeline>` and the shared scripts at `/opt/images/scripts`, and sets `TEESTA_SCRIPTS_DIR` to that directory. A stage finds the shared scripts through the variable, as in `source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"`. The pipeline receives the environment variables `TARGET`, the name of the target, and `PIPELINE`, the name of the pipeline that it runs; the two are equal unless a [target file of the caller](#-a-target-file-of-your-own) selected the pipeline. Preserve the existing pipeline contract: numbered stages run in order, environment variables carry target settings, and the final stage calls `lib/package.sh` of the shared scripts to validate and checksum outputs. A target extension can replace the pipeline completely; it does not need to use the scripts of the built-in targets.

The shared scripts under `images/scripts/` are there for a target extension as they are for the built-in targets:

| Script | Content |
|---|---|
| `lib/common.sh` | Logging, digests, the records of inputs, tools and measurements, and `run_stages`. |
| `lib/guest.sh` | The guest image: `install_guest_base`, the kernel modules, the initramfs, and `install_qemu_runner`. |
| `lib/component.sh` | The pinned source components of a stack that is built from source, as `cca` and `optee` are: `fetch_component DIR URL COMMIT` checks out exactly one commit, and `component_cached NAME STAMP FILE...` and `component_done NAME STAMP` keep each component built once per pin in the cache directory. |
| `lib/package.sh` | The final stage: it validates the artifacts and measurements and writes the records and `SHA256SUMS`. |
| `qemu/run-qemu.sh` | The template of the runner of `sev-snp`, `tdx` and `cvm`; see [Run scripts of the qemu profile](#-run-scripts-of-the-qemu-profile). |

The Armored Witness target is not part of TEESTA: it lives in the separate repository [teesta-witness](https://github.com/shore-technologies/teesta-witness) as the target extension `extensions/armored-witness`, which is used with `--extension`.

To edit a built-in pipeline, use `teesta eject [DIR]` (default `teesta-pipeline`) and pass the resulting tree with `--pipeline-dir DIR`. Ejection refuses non-empty destinations. This is a full copy rather than a patch layer, so a project that ejects the pipeline owns updating it from upstream.

## 🔧 Target variables

Each target file defines:

- `target`: stable name of the target and of its output directory; in a target directory it must match the name of the directory.
- Optional `pipeline`: the target whose pipeline builds the image; see [A target file of your own](#-a-target-file-of-your-own). A target file in its own target directory needs none, and a built-in target must not set one.
- `payload_kind` and `payload_source`: application source. `dir` and `binary` inputs are mounted read-only into the builder; `image` refers to an image in the host Docker daemon. An empty `payload_source` names no payload.
- `artifacts`: exact names the pipeline must produce in `output/<target>/`; a missing one fails the build.
- `measurements`: names that must appear in `measurements.json`, each computed or explicitly not-computed with a reason.
- `settings`: values for the pipeline, exported as uppercase environment variables.
- Optional `cache_volume`, `docker_socket`, and `builder_image` overrides.
- Optional `profiles`: comma-separated names of the profiles that the target offers; see [Profiles](#-profiles).
- Optional `profile_selection`: `all` (the default), `any` or `one`; see [Profiles](#-profiles).

`trusty` expects an applet source checkout and the name of its app (see [Trusty](#-trusty)), `optee` expects a project directory with its description (see [OP-TEE](#-op-tee)), `nitro` expects a Docker build context, an image or a binary, and `tdx`, `sev-snp`, `cvm` and `cca` package a guest filesystem into an initramfs. For guest images, the payload entrypoint must be executable and any ELF binary must match the guest architecture. The built-in targets name no payload, and each of them needs one: `teesta build <target>` without a payload only prepares the builder image, and with Make, `PAYLOAD` is required. See the target files and pipeline scripts for the current settings and output contracts of each target.

### 📝 A target file of your own

`teesta build ./my-target.pkrvars.hcl ./app` builds from a target file outside a target directory. Such a file names the pipeline that it builds with:

```hcl
target         = "my-sev"
pipeline       = "sev-snp"
payload_kind   = "dir"
payload_source = ""
artifacts      = ["vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json"]
measurements   = ["LAUNCH_DIGEST"]
settings = {
  kernel_cmdline = "console=ttyS0 rdinit=/init quiet"
}
```

- `pipeline` is the name of a built-in target or of a target supplied with `--extension`. The build uses the `pipeline.sh`, the stages and the builder image of that target, and writes to `output/<target>/`, here `output/my-sev/`.
- The `target` name must differ from every built-in target and from every target of an extension.
- These are usage errors (exit 2): `target file <path> names no pipeline: add pipeline = "TARGET" with the target whose pipeline it builds with (cca, cvm, nitro, optee, sev-snp, tdx, trusty)`; `unknown pipeline "<name>"`; `target file <path> is named like the built-in target <name>; give it another target name`.
- `manifest.json` and `measurements.json` of such a build hold `"target": "my-sev"` and `"pipeline": "sev-snp"`, and the `externalParameters` of the provenance statement hold `pipeline` as well. The records of a build whose pipeline has the name of the target have no `pipeline` field. The pipeline-specific section of `manifest.json`, such as `trusty` or `optee`, is keyed by the name of the pipeline.

### 📥 Payload arguments

`settings.payload_args` holds the arguments of the payload command; `--setting payload_args="..."` sets it for one build.

- `tdx`, `sev-snp`, `cvm` and `cca`: the generated guest `/init` runs `payload_entrypoint` followed by the arguments.
- `nitro` with a `binary` payload: the binary is packaged in a scratch image whose `CMD` is `/payload` followed by the arguments, split on whitespace. A `dir` or `image` payload keeps the `CMD` of its own image, and `payload_args` is not used.

### 🚀 What a guest image does at boot

The generated `/init` of `tdx`, `sev-snp`, `cvm` and `cca` mounts the pseudo filesystems, loads the kernel modules of the guest, runs the `init.sh` snippets of add-on extensions, starts the payload, and powers off when the payload exits. The modules are in the image so that software in the payload can use the kernel's TEE interface, for example the TSM report interface in configfs, `/dev/sev-guest` or `/dev/tdx_guest`. The pipeline puts nothing else of TEESTA into an image.

The guest has a BusyBox shell and no service manager. The payload command is the only process that `/init` starts, so a payload that runs services starts and supervises them itself.

The initramfs of `optee` is the normal world of the stack and uses the same `/init`: it starts `tee-supplicant` before the `init.sh` snippets, and its payload command is the `start` command of the project.

The enclave image of `nitro` is built from the payload alone.

### 🔩 Settings of the guest images

The pipelines of `tdx`, `sev-snp`, `cvm` and `cca` read these settings for the kernel modules of the guest:

- `guest_modules`: comma-separated kernel module names in load order. `sev-snp` sets `tsm,sev-guest`, `tdx` sets `tsm,tdx-guest`, and `cvm` sets `tsm,sev-guest,tdx-guest,nvme,hv_storvsc`; an empty value installs none.
- `guest_modules_dir`: the module tree to take them from; the default is `/lib/modules/<version>` of the builder's kernel.

The modules that a named module depends on are added automatically, in load order, for every target; the dependencies come from the `modules.dep` file of the module tree. Each installed module is recorded in `manifest.json` as an input named `module-<name>`. For `cvm`, these are `tsm`, `sev-guest`, `tdx-guest`, `nvme-auth`, `nvme-core`, `nvme`, `hv_vmbus`, `scsi_transport_fc` and `hv_storvsc`.

A module whose device a machine does not have is not loaded. The console then has one line for the module, for example `tee-guest: tdx-guest.ko not loaded: No such device`, and the boot continues. This is normal for an image that carries drivers for several platforms, and for a `sev-snp` or `tdx` image under plain QEMU.

The builder images of `sev-snp` and `tdx` (builder version `24.04-2`) contain the kernel's extra modules and `zstd`. A build against a builder image without them stops with `kernel module tsm is not installed under /lib/modules/<version>; rebuild the builder image for this target`; build the image again: `make builder TARGET=sev-snp` or `make builder TARGET=tdx` in the Makefile workflow, or remove the image that `teesta build` built with `docker image rm`.

### 📦 Artifacts of sev-snp

`sev-snp` declares the artifacts `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json` and, for the `qemu` profile, `run-qemu.sh`. `firmware.fd` is the firmware binary that `LAUNCH_DIGEST` was computed with, and `launch.json` holds the launch parameters that define the measurement:

```json
{
  "cmdline": "cmdline.txt",
  "cpuModel": "EPYC-v4",
  "firmware": "firmware.fd",
  "initrd": "initrd.cpio.gz",
  "kernel": "vmlinuz",
  "kernelHashes": true,
  "tee": "sev-snp",
  "vcpus": 1,
  "version": 1
}
```

Both files are listed in `SHA256SUMS`. A build also writes `manifest.json`, `measurements.json`, `SHA256SUMS` and `provenance.json`, and the signature bundles when it is signed.

`firmware.fd` and `launch.json` are for whoever launches the image on an AMD SEV-SNP host: a guest that is launched with another firmware or other parameters reports another launch digest. TEESTA does not launch the image. `LAUNCH_DIGEST` has not been confirmed on SEV-SNP hardware.

### 📦 Artifacts of tdx

`tdx` declares the artifacts `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json` and, for the `qemu` profile, `run-qemu.sh`. `firmware.fd` is the TDVF firmware binary that `MRTD` was computed from, and `launch.json` holds the launch parameters:

```json
{
  "cmdline": "cmdline.txt",
  "firmware": "firmware.fd",
  "initrd": "initrd.cpio.gz",
  "kernel": "vmlinuz",
  "minMemoryMiB": 2817,
  "tee": "tdx",
  "vcpus": 1,
  "version": 1
}
```

`minMemoryMiB` is the least guest memory for which `RTMR1` and `RTMR2` hold; the two registers are computed for a direct kernel boot with more than 2.75 GiB of memory.

Settings of the target, with their defaults:

| Setting | Default | Meaning |
|---|---|---|
| `firmware` | `/usr/share/ovmf/OVMF.fd` | The TDVF firmware binary in the builder image that becomes `firmware.fd`. |
| `tdx_vcpus` | `1` | The vCPU count in `launch.json`. |
| `tdx_min_memory_mib` | `2817` | `minMemoryMiB` in `launch.json`; at least 256. |
| `guest_modules` | `tsm,tdx-guest` | The kernel modules of the TDX guest interface. |

The manifest inputs are `payload`, `busybox`, `module-tsm`, `module-tdx-guest`, `kernel` and `firmware`.

`firmware.fd` and `launch.json` are for whoever launches the image as a TD on an Intel TDX host, with the vCPU count of `launch.json` and at least `minMemoryMiB` of memory. TEESTA does not launch the image. Nothing has run in a TDX guest or on a TDX host: the recorded `MRTD`, `RTMR1` and `RTMR2` have not been compared with a quote from hardware.

### 🔘 Profiles

A target can offer profiles: variants of the target that a build selects with `--profile NAME`. Every built-in target has profiles, and each has the profile `qemu`, which writes the runner `run-qemu.sh`:

| Target | Profiles | `profile_selection` | A build without `--profile` |
|---|---|---|---|
| `sev-snp`, `tdx`, `nitro` | `qemu` | `any` | Writes no runner. `--profile qemu` adds `run-qemu.sh`, and for `nitro` also `emulator.Dockerfile`. |
| `cca`, `optee` | `qemu` | `all` | Builds `qemu`, the only profile. `--profile qemu` is accepted. |
| `trusty` | `imx95`, `qemu` | `one` | Stops and asks for a profile. |
| `cvm` | `aws-ec2`, `aws-snp`, `gcp-tdx`, `gcp-snp`, `azure-snp`, `azure-tdx`, `qemu` | `all` | Builds every service and the runner. A build that names services only writes no runner. `--profile qemu` alone gives the disk, the unified kernel image and the runner, with no cloud disk format, no measurement and an empty `services.json` (`"services": {}`). |

Where the `qemu` profile is optional, it adds files and does not change the image: the measurements and every other artifact are the same with and without it. The runner is an artifact, so it is in `SHA256SUMS`, in the manifest and in the signed record.

- `profiles`: top-level variable of the target file with the names of the profiles, separated by commas.
- `profile_selection`: top-level variable of the target file. With `all`, the default, every profile is built unless `--profile` selects some. With `any`, none is built unless `--profile` selects some. With `one`, exactly one must be selected.
- `teesta list` prints the profiles after the name of the target, as `profiles: NAME NAME ...`.
- `teesta build <target> --profile NAME` (repeatable) selects profiles. The pipeline of the target receives the selected profiles as the comma-separated environment variable `PROFILES`, in the order of the target file. The setting `profiles` sets the same value: `--setting profiles=...`, or `SETTINGS='{ profiles = "aws-ec2" }'` with Make.
- These are usage errors (exit 2): `target <name> has no profiles` for `--profile` on a target without profiles, which only the target of an extension can be; `target <name> has no profile "<x>"; its profiles are: a, b`; `profile <x> is given more than once`; `target trusty needs a profile: pass --profile imx95 or --profile qemu` and `target trusty builds one profile at a time` for the selection `one`; `--profile cannot be combined with the setting profiles`.
- The target declares the artifacts and measurements of every profile; the pipeline reduces both lists to those of the selected profiles.

### 💿 The cvm target

`cvm` builds one confidential-VM disk image for the VM-type services of AWS, Google Cloud and Azure. Each service is a profile of the target. The guest runs from the initramfs inside a unified kernel image, so the disk has one partition: an EFI system partition with the unified kernel image as `EFI/BOOT/BOOTX64.EFI`.

The target declares the artifacts `disk.raw`, `disk.vhd`, `disk.raw.tar.gz`, `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json`, `services.json` and `run-qemu.sh`. `disk.vhd`, a fixed-size VHD, is written only when an Azure service is selected, `disk.raw.tar.gz`, the disk in a gzip-compressed tar archive in the old GNU format, only when a Google Cloud service is selected, and `run-qemu.sh` only when the `qemu` profile is selected. The same inputs give byte-identical disk files. `firmware.fd` and `launch.json` serve a local boot of the disk under QEMU, outside a TEE, only; the firmware is part of no measurement, and `launch.json` states `"boot": "disk"`.

Settings of the target, with their defaults:

| Setting | Default | Meaning |
|---|---|---|
| `kernel_cmdline` | `console=ttyS0 rdinit=/init` | The kernel command line in the unified kernel image. |
| `payload_entrypoint` | `/payload/run` | The absolute path of the payload command in the guest. |
| `firmware` | `/usr/share/ovmf/OVMF.fd` | The UEFI firmware in the builder image that becomes `firmware.fd`. |
| `disk_size_mib` | `1024` | The size of the disk in MiB; a multiple of 1024. |
| `guest_modules` | `tsm,sev-guest,tdx-guest,nvme,hv_storvsc` | The kernel modules that the guest loads. |

The measurements are named `<service>.<register>`: `aws-ec2.PCR4` and `aws-ec2.PCR12` are computed by AWS's `nitro-tpm-pcr-compute`, `azure-snp.PCR11` and `azure-tdx.PCR11` from the sections of `guest.efi`, and the measurements of `aws-snp`, `gcp-snp` and `gcp-tdx` are recorded as not computed, with the reason. `azure-snp.PARAVISOR` and `azure-tdx.PARAVISOR` are recorded as not computed as well: on Azure the hardware report measures Microsoft's paravisor, which runs the virtual TPM, and the build has no reference value for it.

The pipeline writes the artifact `services.json` with `"version": 1` and one entry per selected service under `services`. An entry has these fields: `evidence` (the type of evidence that the service itself issues, such as `nitrotpm` or `azure-vtpm`), `hardware` (for the evidence type `azure-vtpm`: the TEE whose hardware report the evidence contains, `sev-snp` or `tdx`), `imageLink` (`measured`, `via-vtpm` or `none`: whether the evidence of the service covers the image; with `none` it covers the provider's firmware only), `measurements` (names in `measurements.json`) and `dependsOn` (the parties that the evidence of the service rests on). An entry can hold other fields. The fields are descriptive: TEESTA reads no evidence and checks none of them against a machine. The entries of the two Azure services state the TEE of their hardware report as `"hardware": "sev-snp"` and `"hardware": "tdx"`.

The builder image of `cvm` contains the disk tools, the kernel's extra modules, `systemd-measure` and `nitro-tpm-pcr-compute`, which is built from a pinned commit of `github.com/aws/NitroTPM-Tools`. The builder feature `feature_nitro_tpm_pcr_compute=false` (`teesta build cvm ./service --feature feature_nitro_tpm_pcr_compute=false`, which builds a builder image without it on the machine) leaves it out; the two `aws-ec2` values are then recorded as not computed.

TEESTA writes the files of the target. Registering the disk, launching an instance and attesting it are done with the provider's tools. No `cvm` image has been registered or run on AWS, Google Cloud or Azure. Of the six services, the evidence of three covers the image: `aws-ec2`, whose evidence is the attestation document of the NitroTPM, and `azure-snp` and `azure-tdx`, whose evidence is a quote of the virtual TPM over its PCRs together with the hardware report that binds the key of the virtual TPM. The record has `PCR11` for an Azure service and no reference value for Microsoft's paravisor. On an `azure-tdx` instance, a TD quote needs the instance metadata service, and the image brings up no network. The SEV-SNP reports of `aws-snp` and `gcp-snp` and the TD quote of `gcp-tdx` describe the provider's firmware, not the image. See [Cloud Confidential VMs](https://teesta.io/targets/cvm/) for the services, the measurements and the limits.

### 💻 Run scripts of the qemu profile

The `qemu` profile of a target writes the runner `run-qemu.sh` to the output. Every runner has the same form:

```text
output/<target>/run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]
```

| Target | Source of the runner | What it boots | What it needs |
|---|---|---|---|
| `sev-snp`, `tdx` | `images/scripts/qemu/run-qemu.sh`, mode `kernel` | `vmlinuz` and `initrd.cpio.gz` with the command line of `cmdline.txt` on QEMU's `q35` machine, with KVM or TCG. `firmware.fd` is not booted. | `bash`, `qemu-system-x86_64` 2.9 or later |
| `cvm` | `images/scripts/qemu/run-qemu.sh`, mode `disk` | `disk.raw` through `firmware.fd`, both read-only, with a software TPM 2.0 when `swtpm` is installed. | `bash`, `qemu-system-x86_64` 2.9 or later; `swtpm` and QEMU 2.11 or later for the TPM |
| `nitro` | `extensions/nitro/qemu/run-qemu.sh`, with `emulator.Dockerfile` | `enclave.eif` under QEMU's `nitro-enclave` machine, with the parent-side plumbing: the heartbeat and the vsock forwarding. The outbound routes of `vsock-table.json` are written into the runner at build time. | The image of `emulator.Dockerfile`, which holds QEMU 11.1.2 (the machine needs 9.2 or later), `vhost-device-vsock` and `socat`; KVM and `/dev/vsock` of the host |
| `cca` | `extensions/cca/qemu/run-qemu.sh` | TF-A, TF-RMM and the CCA host, which launches the realm with the payload. All of it is software emulation. | `bash`, `qemu-system-aarch64` 9.0 or later |
| `trusty`, profile `qemu` | `extensions/trusty/qemu/run-qemu.sh` | The launch script that Trusty's build generates, with the QEMU of the Trusty source tree, in a container of the builder image. It starts nothing when `lk.bin` of the tree is not the one of the output. | `bash`, Docker, the builder image of the build and the `tee-trusty-source` volume |
| `optee` | `extensions/optee/qemu/run-qemu.sh` | TF-A and OP-TEE OS in the secure world and Linux in the normal world. The secure-world console goes to `secure.log`, or to the file that `SECURE_LOG` names. | `bash`, `qemu-system-aarch64` 6.0 or later |

- The package stage of the target writes the values of the build into the script, in place of its `@NAME@` markers. The script reads no other file for them. `install_qemu_runner MODE MEMORY_MIB VCPUS` of `lib/guest.sh` installs the shared template with the mode `kernel` or `disk`; a target extension can use both.
- A runner checks the files that it boots against the `SHA256SUMS` beside it, where `sha256sum` is installed, and boots nothing that does not match.
- Its first line is `Booting <target> under QEMU, outside a TEE: nothing is measured` for `sev-snp`, `tdx` and `cvm`, and `Booting <target> under QEMU's emulation of <TEE>: not rooted in hardware` for the others.
- Exit status: 0 the guest powered off; 1 a file does not match `SHA256SUMS`, QEMU is missing or too old, or the timeout passed; 2 usage error. Status 0 does not say that the payload succeeded.
- A runner is a boot test and produces no TEESTA verdict. It never asks QEMU for a real SEV-SNP, TDX or Nitro Enclave guest: no `sev-snp-guest` or `tdx-guest` object and no `nitro` accelerator. On the emulated CCA stack the platform token and the realm attestation key are public test values of TF-A.
- `make run-qemu TARGET=<target>` runs the runner of `output/<target>/`, with `QEMU_ARGS` as its options.

Without the `qemu` profile, a `nitro` build writes the enclave image only (`enclave.eif`, `build.json`, `pcrs.json`). With it, the output also holds `run-qemu.sh` and `emulator.Dockerfile`. The enclave image and its PCRs are the same with and without the profile.

[Emulators](https://teesta.io/targets/emulators/) describes the runners for users and states which of them have booted an image and which have been checked with stand-ins only.

## ➕ Add a target

1. Add the directory `extensions/<target>/` with `target.pkrvars.hcl` (the fields above), `builder.pkrvars.hcl`, `builder.sh`, `pipeline.sh` and its stages. When an existing pipeline fits, a [target file](#-a-target-file-of-your-own) with `pipeline = "<target>"` is enough. For Trusty, use the actual project and registration file from the board's manifest; do not assume the generic manifest has the vendor tree or key layout.
2. Declare only the exact artifacts and measurements needed and document how to deploy or boot them.
3. Validate Packer syntax and run the smoke test:

   ```sh
   packer validate -var-file=extensions/<target>/target.pkrvars.hcl images/build
   make smoke
   ```

The smoke test checks the target contract of every `extensions/*/target.pkrvars.hcl` file. `make validate` validates `extensions/<target>/builder.pkrvars.hcl` and `extensions/<target>/target.pkrvars.hcl` of every target, and `make list` prints the target names.

## 📱 Trusty

The `trusty` payload is your applet checkout. The built-in target names no app, crate or build variable: the applet describes its app in `teesta-trusty.toml`, see [The description of a Trusty app](#-the-description-of-a-trusty-app). A build takes exactly one profile:

```sh
teesta build trusty /path/to/applet-checkout --profile qemu
```

| Profile | Builds | Artifacts |
|---|---|---|
| `qemu` | Trusty firmware with the app built in, for QEMU, and the runner. | `lk.bin`, `lk.elf`, `run-qemu.sh` |
| `imx95` | The app as a loadable app for i.MX 95, signed as its description says. | `{app}.app`, `{app}.elf` |

Both profiles write to `output/trusty/`, and `manifest.json` records the profile under `trusty.profile`. The settings `trusty_project`, `app_mode`, `registration_file` and `registration_anchor` have defaults per profile and can be overridden with `--setting`.

| Setting | Meaning |
|---|---|
| `trusty_config` | The file of the applet that describes the app. The default is `teesta-trusty.toml`. |
| `trusty_variant` | The variant of the description that the build takes; see [Variants of a description](#-variants-of-a-description). |
| `trusty_crates_registry` | The address that crate releases are downloaded from, for a mirror of crates.io. The default is `https://static.crates.io/crates`. |

In `artifacts` and `measurements` of a trusty target file, `{app}` stands for the name of the app; the `imx95` profile uses it for `{app}.app` and `{app}.elf`. A project that always builds with the same settings can copy the built-in target file, give it a `target` name of its own, add `pipeline = "trusty"` and its settings, and pass the file to `teesta build`; see [A target file of your own](#-a-target-file-of-your-own).

### 📝 The description of a Trusty app

`extensions/trusty/app.py` reads `teesta-trusty.toml` from the root of the applet:

```toml
app = "my_ta"                   # the app is trusty/app/my_ta in the applet

[env]                           # variables for Trusty's build.py
MY_FEATURE = "true"

[[crates]]                      # a crate in the applet
name = "my_lib"
path = "crates/my_lib"

[[crates]]                      # a release on crates.io
name = "smallvec"
version = "1.13.2"
sha256 = "<SHA-256 of the .crate file, as in Cargo.lock>"
rules = "trusty/vendor/smallvec"

[[crates]]                      # a commit of a Git repository
name = "other"
git = "https://example.com/repo.git"
rev = "<full commit hash>"
subdir = "crates/other"

[signing]                       # how a loadable app is signed
private_key = "keys/privateKey0.der"
public_key = "keys/publicKey0.der"
```

| Key | Meaning |
|---|---|
| `app` | Required. Name of the app, a plain directory name. |
| `app_path` | Directory of the app in the applet. The default is `trusty/app/<app>`. It holds the `rules.mk` of the app. |
| `[env]` | Variables for `build.py`. A value is one line of text, a number or `true`/`false`. |
| `[[crates]]` | A crate. `name` is its directory under `trusty/user/base/lib` of the Trusty tree. Exactly one of `path`, `version` and `git` names its source. |
| `path` | A directory of the applet. |
| `version`, `sha256`, `package` | A release of the registry, downloaded as `<registry>/<package>/<package>-<version>.crate` and checked against `sha256` before it is unpacked. `package` defaults to `name`. |
| `git`, `rev`, `subdir` | A commit of a Git repository, named with its full hash, and a directory in it. |
| `rules` | A directory of the applet whose files are laid over the crate. Required for a registry release. |
| `[signing]` | The signing of a loadable app; see [Signing of a loadable app](#-signing-of-a-loadable-app). |
| `[variant.NAME]`, `default_variant` | What one kind of build adds; see [Variants of a description](#-variants-of-a-description). |

Stage `20-inject-applet.sh` puts each crate into the Trusty tree and stops when one ends up without a `rules.mk`. No script of the applet runs. Every path of the file must stay inside the applet, and an unknown key is an error.

Stage `60-package.sh` records each crate as the input `crate-<name>` (kind `dir`, `crate` or `git`; digest of the directory, checksum of the release, or the commit) and with its source under `trusty.crates` of `manifest.json`, next to `trusty.app`, `trusty.app_path`, `trusty.config` and, for a build of a variant, `trusty.variant`.

### 🔏 Signing of a loadable app

The `[signing]` table of the description says how the `imx95` profile, or any build with `app_mode = loadable`, signs the app. No setting and no mount carries a key.

| `[signing]` holds | Key | Record |
|---|---|---|
| `private_key`, `public_key` | The key pair of the caller: two files of the applet. Stage `30-signing-keys.sh` copies them to a temporary directory as `privateKey<id>.der` and `publicKey<id>.der`. | `caller` |
| `key = "nxp-development"` | NXP's published development key pair, downloaded from `nxp_key_url` and checked against `nxp_private_key_sha256` and `nxp_public_key_sha256`. The key is public: the build prints a warning, and the output is not for shipped firmware. | `nxp-development` |
| `key = "none"` | None. The registration sets an empty `APPLOADER_SIGN_KEY_ID`, with which Trusty's `make/loadable_app.mk` leaves the package unsigned. The build prints a warning; an apploader refuses such an app. | `none` |

`key_id`, from 0 to 255 and `0` by default, is the key slot: the registration sets `APPLOADER_SIGN_PRIVATE_KEY_<id>_FILE`, `APPLOADER_SIGN_PUBLIC_KEY_<id>_FILE` and `APPLOADER_SIGN_KEY_ID`. NXP's development key is key 0.

`app.py` refuses a table that names both `key` and key files, one key file without the other, a path outside the applet, and a key file in the directory of the app, of a crate or of the rules of a crate, because stage `20-inject-applet.sh` copies those into the Trusty source cache. `pipeline.sh` stops a loadable build whose description names no signing, and one whose key files do not exist, before any stage runs. A build with `app_mode = builtin` does not read the table.

The keys are copied to a temporary directory in the build container and never to the output or the source cache. `manifest.json` records the value of the last column under `trusty.signing_key`, the slot of a signed app under `trusty.signing_key_id` and the digest of its public key as the input `signing-public-key`. `BUILD_INFO.txt` has a `signed with:` or a `not signed:` line.

### 🔀 Variants of a description

A table `[variant.NAME]` holds `env`, `crates` and `signing` for one kind of build; the top level of the file applies to every build.

```toml
default_variant = "dev"

[variant.dev.signing]
key = "nxp-development"

[variant.release.signing]
private_key = "keys/release.der"
public_key = "keys/release.pub.der"
```

`--setting trusty_variant=NAME` selects a variant, `default_variant` names the one of a build that selects none, and without either the top level alone is built. `app.py load` lays the variant over the top level and writes the result: variables of the variant replace those of the same name, a crate of the variant takes the place of the crate with its name or is appended, and the keys of its `signing` table are set over those of the top level, where a variant that names a key (`key`, `private_key` or `public_key`) replaces the key of the top level. Every variant of the file is checked in every build. An unknown variant stops the build with the names of the file.

## 🔐 OP-TEE

The `optee` target builds OP-TEE for QEMU's `virt` machine with TrustZone (AArch64, OP-TEE platform `vexpress-qemu_armv8a`), with the trusted applications of a project. The payload is the project directory, and the project describes itself in `teesta-optee.toml`, see [The description of an OP-TEE project](#-the-description-of-an-op-tee-project). The `qemu` profile is the only one, and every build makes it:

```sh
teesta build optee /path/to/project
```

`pipeline.sh` pins every component to the commit of a release, and each is recorded as an input:

| Component | Version | Input |
|---|---|---|
| OP-TEE OS | 4.11.0 | `optee-os` |
| OP-TEE client, with `tee-supplicant` | 4.11.0 | `optee-client` |
| Trusted Firmware-A, with OP-TEE as its secure payload | v2.14.0 | `tf-a` |
| EDK2, the normal-world firmware | `edk2-stable202608` | `edk2` |
| Linux, with the OP-TEE driver built in | v6.18 | `linux` |

The stages build the components with the helpers of `lib/component.sh`, in the cache directory of the target, the `tee-optee-cache` Docker volume: a component is built once per pin. The first build compiles the firmware and a kernel, about 25 minutes on the development machine; later builds take seconds to a few minutes.

| Stage | Work |
|---|---|
| `10-config.sh` | Checks the description with `config.py` and derives the public half of the signing key. |
| `20-optee-os.sh` | Builds OP-TEE OS with that public key and records the input `ta-signing-public-key`. |
| `30-apps.sh` | Builds the OP-TEE client, each trusted application and each normal-world program. |
| `40-firmware.sh`, `50-kernel.sh` | Build EDK2, TF-A and the kernel. |
| `60-initramfs.sh` | Builds the initramfs of the normal world with `install_guest_base`: BusyBox, `tee-supplicant`, the trusted applications under `/lib/optee_armtz/` and the programs under `/usr/bin/`. The `rootfs/` and `init.sh` hooks of add-ons apply. |
| `70-package.sh` | Records the measurements and the `optee` section of the manifest, and writes the runner. |

| Setting | Default | Meaning |
|---|---|---|
| `optee_config` | `teesta-optee.toml` | The file of the payload that describes the project. |
| `kernel_cmdline` | `console=ttyAMA0 loglevel=4 rdinit=/init` | The kernel command line of the normal world. |

The target declares the artifacts `flash.bin` (TF-A with OP-TEE OS and EDK2), `Image`, `initrd.cpio.gz`, `cmdline.txt` and `run-qemu.sh`. One `<uuid>.ta` for each trusted application is written next to them as an extra file: it is listed in `SHA256SUMS` and in the `optee` section of the manifest, and not in the `artifacts` list.

The measurements are SHA-256 digests of files: `flash_sha256`, `kernel_sha256`, `initrd_sha256`, `cmdline_sha256` and `ta_<uuid>_sha256` for each trusted application. None is a launch measurement, and nothing is rooted in hardware. The digest of a `.ta`, and with it `initrd_sha256`, differs from build to build; `flash.bin`, `Image` and `cmdline.txt` were byte-identical across rebuilds.

The section `optee` of `manifest.json` holds `signing_key`, `platform`, `config`, `start`, `host` when the project has normal-world programs, and `trusted_applications` with the `uuid`, the `path` and the `file` of each. For the development key it also holds `signing_key_note`.

The target has been built and booted under QEMU's emulation only (QEMU 8.2.2, the `hello_world` example of `optee_examples` 4.11.0, both signing choices). It has not been run on hardware, and the attestation features of OP-TEE are not used or recorded.

### 📝 The description of an OP-TEE project

`extensions/optee/config.py` reads `teesta-optee.toml` from the root of the payload:

```toml
tas   = ["hello_world/ta"]          # directories with the Makefile of a trusted application
host  = ["hello_world/host"]        # directories with the Makefile of a normal-world program; optional
start = "optee_example_hello_world" # the command that the guest runs after tee-supplicant

[env]                               # variables for the make of every directory; optional
CFG_TEE_TA_LOG_LEVEL = 2

[signing]
key = "optee-development"           # or: private_key = "keys/ta.pem"
```

| Key | Meaning |
|---|---|
| `tas` | Required, not empty. Each directory holds a `Makefile` that builds one trusted application, `<uuid>.ta`. |
| `host` | Optional. Each directory holds a `Makefile`; every executable that it leaves in the directory is a program of the image. |
| `start` | Required, one line. Its first word is a program that a `host` directory builds, or a BusyBox command. |
| `[env]` | Build variables. A value is one line of text, a number or `true`/`false`. The names that the build sets itself are refused: `CROSS_COMPILE`, `CROSS_COMPILE64`, `CC`, `O`, `MAKEFLAGS`, `MAKELEVEL`, `PLATFORM`, `TA_DEV_KIT_DIR`, `TA_SIGN_KEY`, `TA_PUBLIC_KEY` and `TEEC_EXPORT`. |
| `[signing]` | Required: exactly one of `key = "optee-development"` and `private_key = "PATH"`. |

Every path is relative and stays inside the payload. Only the `tas` and `host` directories are copied into the build tree, with their paths in the payload. An unknown key, an unknown `key` value, a missing `Makefile`, a refused variable and a key file inside a `tas` or `host` directory stop the build in stage `10-config.sh`, before any other work.

OP-TEE OS is built with the public half of the chosen key and loads only trusted applications that the key signed.

| `[signing]` holds | Key | Record |
|---|---|---|
| `private_key = "PATH"` | The key of the caller: a PEM RSA key without a passphrase, a file of the payload outside every `tas` and `host` directory. The build reads it where it lies: it is copied to no build tree, no cache, no image and no output. | `caller` |
| `key = "optee-development"` | OP-TEE's development key, `keys/default_ta.pem` of the OP-TEE OS tree. The key is public: the build prints a warning, and the output is not for shipping. | `optee-development` |

`manifest.json` records the value of the last column under `optee.signing_key` and the digest of the public key as the input `ta-signing-public-key`.
