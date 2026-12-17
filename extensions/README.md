# Extensions and target contract

Each target is a Packer variable file at `extensions/<family>/targets/<target>.pkrvars.hcl`. Built-in families use the same structure as external family extensions, so a repository can add a new family or replace an entire build pipeline without changing TEESTA itself.

## Add-on extensions

An add-on is a directory passed with repeatable `--extension DIR`. Include one or more of these hooks:

- `builder.sh`: an extra shell provisioner when the family builder image is built. The image is cached; rerun `teesta builder <target> --extension DIR` after changing builder setup.
- `rootfs/`: files copied over the guest root filesystem for `tdx`, `sev`, `cvm` and `cca` families.
- `init.sh`: shell commands inserted into the generated guest `/init` after the standard mounts and the kernel modules, and before the guest tool and the payload start; available for `tdx`, `sev`, `cvm` and `cca`.
- `stages/NN-name.sh`: numbered stage hook, run before the next higher-numbered family stage. Stage names use a two-digit prefix such as `25-customize.sh`; a stage that would fall after the family's final stage fails packaging.

The built-in `trusty` and `nitro` pipelines do not use `rootfs/` or `init.sh`; the build log warns when those hooks are present. A custom family must call the shared `install_guest_base` helper to apply them; the helper also installs the guest tool and the kernel modules of the guest. A custom family that builds no guest root filesystem sets `GUEST_HOOKS=unused` before it calls `run_stages`, so that the build log warns in the same way. Add-ons are mounted read-only in the build container and their tree digest is recorded in the output manifest. The extension code runs as part of your build, so only use extension directories you trust. Extensions cannot enable Docker privileges or devices; grant those separately with `--privileged` and `--device` on `teesta build`.

```sh
teesta build tdx --payload ./payload --extension ./my-image-customization
teesta builder tdx --extension ./my-image-customization
```

[`examples/extensions/guest-banner/`](../examples/extensions/guest-banner/) demonstrates all four hooks. The example's stage writes an extra output file, which is covered by `SHA256SUMS` and listed as a non-artifact output.

## Family extensions and pipeline export

A family extension is a directory containing `builder.pkrvars.hcl`, `builder.sh`, `pipeline.sh`, numbered stages, and optionally `targets/*.pkrvars.hcl`. Its `family` value identifies the family and must not shadow a built-in or another supplied family; target names must also be unique.

```sh
teesta list --extension ./custom-family
teesta builder --family custom-family --extension ./custom-family
teesta build custom-target --extension ./custom-family --payload ./payload
```

The Packer build template mounts the family directory read-only at `/opt/images/families/<family>` and the shared scripts at `/opt/images/scripts`. Preserve the existing pipeline contract: numbered stages run in order, environment variables carry target settings, and the final stage calls `scripts/lib/package.sh` to validate and checksum outputs. A family extension can replace the pipeline completely; it does not need to use the built-in family scripts.

The Armored Witness family is not part of TEESTA: it lives in the separate repository [teesta-witness](https://github.com/shore-technologies/teesta-witness) as a family extension that is used with `--extension`.

To edit a built-in pipeline, use `teesta eject [DIR]` (default `teesta-pipeline`) and pass the resulting tree with `--pipeline-dir DIR`. Ejection refuses non-empty destinations. This is a full copy rather than a patch layer, so a project that ejects the pipeline owns updating it from upstream.

## Target variables

Each target file defines:

- `target`: stable output directory name; it must match the file name.
- `family`: the built-in or supplied family whose pipeline builds the image.
- `payload_kind` and `payload_source`: application source. `dir` and `binary` inputs are mounted read-only into the builder; `image` refers to an image in the host Docker daemon. An empty `payload_source` names no payload.
- `artifacts`: exact names the pipeline must produce in `output/<target>/`; a missing one fails the build.
- `measurements`: names that must appear in `measurements.json`, each computed or explicitly not-computed with a reason.
- `settings`: family-specific values, exported as uppercase environment variables. The setting `services` declares the services of a target; see [Services](#services).
- Optional `cache_volume`, `docker_socket`, and `builder_image` overrides.
- Optional `guest_tool`: the `teesta` guest tool that the target packages into its images, described below.

`trusty` expects an applet source checkout and the name of its app (see [Trusty](#trusty)), `nitro` expects a Docker build context, an image or a binary, and `tdx`, `sev`, `cvm` and `cca` package a guest filesystem into an initramfs. For guest families, the payload entrypoint must be executable and any ELF binary must match the guest architecture. The payload is optional for a target with `guest_tool`. See the target files and family scripts for current family-specific settings and output contracts.

### Payload arguments

`settings.payload_args` holds the arguments of the payload command; `--setting payload_args="..."` sets it for one build.

- `tdx`, `sev`, `cvm` and `cca`: the generated guest `/init` runs `payload_entrypoint` followed by the arguments.
- `nitro` with a `binary` payload: the binary is packaged in a scratch image whose `CMD` is `/payload` followed by the arguments, split on whitespace. A `dir` or `image` payload keeps the `CMD` of its own image, and `payload_args` is not used.

### Guest tool

A target whose family runs Linux in the guest can package the `teesta` binary into its images as the guest tool. The guest uses it to collect attestation evidence with `teesta attest evidence`:

- `guest_tool`: `teesta-linux-amd64` or `teesta-linux-arm64`. The value is the name of the TEESTA release asset and states the guest architecture. A target without `guest_tool` gets no tool.
- `guest_tool_path`: the path of the binary on the host. The driver of the build passes it; do not set it in a target file.

The built-in targets `tdx`, `sev-snp`, `cvm`, `nitro` and `nitro-emu` use `teesta-linux-amd64`, and `cca-emu` uses `teesta-linux-arm64`. The `trusty` targets build firmware with their own toolchain and package no guest tool; `--guest-tool` is rejected for them.

For a target with `guest_tool`:

- `teesta build <target>` packages the running `teesta` executable if it is a statically linked Linux binary for the guest architecture, or the binary from `--guest-tool PATH`, which must be a statically linked Linux ELF binary for the guest architecture. Without a usable tool the build exits with status 2 before Packer runs and names the release asset and `--guest-tool`. This applies whether or not a payload is given. On macOS, download the Linux release binary and pass it with `--guest-tool`.
- `make build TARGET=<target>` cross-builds `./cmd/teesta` for the guest architecture into `.tools/guest-tool/teesta-linux-<arch>` and uses that, unless `GUEST_TOOL=/path/to/binary` is given.
- The pipeline receives the tool as the environment variable `GUEST_TOOL`, a path inside the build container.
- `tdx`, `sev`, `cvm` and `cca` install the tool as `/teesta/teesta` in the initramfs of every image. `nitro` installs it as `/teesta/teesta` in every enclave image; see [Guest tool in nitro images](#guest-tool-in-nitro-images).
- The tool is recorded in `manifest.json` as the input `guest-tool` with the kind `binary` and its SHA-256 digest.
- A build without a payload is valid and yields an image that only runs the guest tool. `manifest.json` then has `"payload": {"kind": "none", "reference": "none"}` and no `payload` input.

The generated `/init` of `tdx`, `sev`, `cvm` and `cca` mounts the pseudo filesystems, loads the kernel modules of the guest, runs `/teesta/teesta attest evidence --request auto`, then starts the payload if there is one, and powers off. A payload can call `/teesta/teesta attest evidence` itself. Evidence collection exists for six evidence types: `sev-snp` (the target `sev-snp`), `tdx` (the target `tdx`), `cca` (`cca-emu`), `nitro` (`nitro` and `nitro-emu`), `nitrotpm` (Amazon EC2 instance attestation, the `aws-ec2` service of `cvm`) and `azure-vtpm` (the virtual TPM of an Azure confidential VM, the `azure-snp` and `azure-tdx` services of `cvm`). The tool of a `cvm` image collects the evidence type of each of the six services of that target. None of this has been run on TEE hardware, on AWS, on Google Cloud or on Azure.

### Guest tool in nitro images

An enclave has no disk, and a console only in debug mode, so the guest tool of an enclave gets its request from the parent of the enclave and returns its evidence over vsock. Every image of `nitro` and `nitro-emu` carries the tool at `/teesta/teesta`, and the manifest lists it as the input `guest-tool` in both of these cases:

- Built without a payload, the image is the tool alone, and its command is `/teesta/teesta attest evidence --vsock 3:9100 --wait 60s`. CID 3 is the parent.
- Built with a payload, the tool is added to the image of the payload, and the command of the image stays the payload's. The payload calls the tool when it wants evidence, for example `/teesta/teesta attest evidence --vsock 3:9100`.

Adding the tool changes PCR0 to PCR2 of an image with a payload, like every content change.

Settings of the `nitro` family for the command of an image without a payload:

| Setting | Default | Meaning |
|---|---|---|
| `attest_vsock_port` | `9100` | The vsock port of the parent that the guest tool connects to. `9000` is refused: it is the port of the enclave's boot heartbeat. |
| `request_wait` | `60s` | How long the guest tool waits for a listener on the parent, in whole seconds. |

On the parent, `teesta attest request --nonce HEX --tee nitro --serve-vsock 9100 --out evidence.json` hands the request to the enclave and writes the evidence it returns. For `nitro-emu`, `run-emu.sh` forwards the enclave's connections to its parent to the host, so the listener runs on the host and is started before the enclave boots; the host needs the kernel's vsock loopback transport (`vsock_loopback`). QEMU's emulated security module does not sign its documents, so they verify with `teesta verify --allow-unsigned` only, and such a verdict is `NOT rooted in hardware: no trusted signature`.

### Settings of the guest families

`tdx`, `sev`, `cvm` and `cca` read these settings for the kernel modules of the guest and for the request disk:

- `guest_modules`: comma-separated kernel module names in load order. `sev-snp` sets `tsm,sev-guest`, `tdx` sets `tsm,tdx-guest`, and `cvm` sets `tsm,sev-guest,tdx-guest,nvme,hv_storvsc`; an empty value installs none.
- `guest_modules_dir`: the module tree to take them from; the default is `/lib/modules/<version>` of the builder's kernel.
- `request_wait`: how long the guest tool waits for a request disk, as a number of seconds such as `10s`. `/init` then runs `teesta attest evidence --request auto --wait 10s`. `cvm` sets `10s`; with an empty value, which is the default, the tool looks once. Storage drivers that are loaded as modules find their disks a moment after they are loaded, so a target with such drivers sets it.

The modules that a named module depends on are added automatically, in load order, for every family; the dependencies come from the `modules.dep` file of the module tree. Each installed module is recorded in `manifest.json` as an input named `module-<name>`. For `cvm`, these are `tsm`, `sev-guest`, `tdx-guest`, `nvme-auth`, `nvme-core`, `nvme`, `hv_vmbus`, `scsi_transport_fc` and `hv_storvsc`.

A module whose device a machine does not have is not loaded. The console then has one line for the module, for example `tee-guest: tdx-guest.ko not loaded: No such device`, and the boot continues. This is normal for an image that carries drivers for several platforms, and for a `sev-snp` or `tdx` image under plain QEMU.

The `tee-builder-sev` and `tee-builder-tdx` builder images (tag `24.04-2`) contain the kernel's extra modules and `zstd`. A build against a builder image without them stops with `kernel module tsm is not installed under /lib/modules/<version>; rebuild the builder image of this family`; rebuild the image once with `teesta builder sev-snp` or `teesta builder tdx` (`make builder TARGET=sev-snp` or `make builder TARGET=tdx`).

### Artifacts of sev-snp

`sev-snp` declares the artifacts `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd` and `launch.json`. `firmware.fd` is the firmware binary that `LAUNCH_DIGEST` was computed with, and `launch.json` holds the launch parameters that define the measurement:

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

`teesta launch` and `teesta emulate` read `launch.json` after they have verified the output against `SHA256SUMS`, and refuse an output without it. `teesta launch` starts the guest on an AMD SEV-SNP host with `firmware.fd` and these parameters; `teesta emulate` boots the kernel, initramfs and command line under QEMU outside a TEE and does not boot the firmware. `teesta launch` exists for `sev-snp` and `tdx` only; `teesta emulate` also boots the disk of a `cvm` output.

### Artifacts of tdx

`tdx` declares the artifacts `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd` and `launch.json`. `firmware.fd` is the TDVF firmware binary that `MRTD` was computed from, and `launch.json` holds the launch parameters:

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

The manifest inputs of a build without a payload are `busybox`, `guest-tool`, `module-tsm`, `module-tdx-guest`, `kernel` and `firmware`.

`teesta emulate` boots the kernel, initramfs and command line under QEMU outside a TEE with at least `minMemoryMiB` of memory and answers the guest tool with TD quotes signed by a test-only chain; the quotes state the recorded `MRTD`, `RTMR1` and `RTMR2` and zeros for `RTMR0` and `RTMR3`. `teesta launch` starts the guest as a TD on an Intel TDX host with `firmware.fd`, the vCPU count of `launch.json` and at least `minMemoryMiB` of memory; a smaller `--memory` is refused. Nothing has run in a TDX guest or on a TDX host: `teesta launch` has not been run on such a host, and the recorded `MRTD`, `RTMR1` and `RTMR2` have not been compared with a quote from hardware.

### Services

A target can offer services: ways to run one image that issue different evidence. The `cvm` target is the built-in example.

- `settings.services`: the names of the services, separated by commas. `teesta list` prints them after the family, as `services: NAME NAME ...`.
- `teesta build <target> --service NAME` (repeatable) sets `services` to the named services, in the order of the target file. Without it the value of the target file applies. An unknown service, a service given twice, `--service` on a target without services, and `--service` together with `--setting services=...` are usage errors (exit 2). With Make, `SETTINGS='{ services = "aws-ec2" }'` selects services.
- The pipeline receives the selection as the environment variable `SERVICES`. The target declares the artifacts and measurements of every service; the family reduces both lists to those of the selected services. A measurement of a service is named `<service>.<register>`.
- The family writes the artifact `services.json` with `"version": 1` and one profile per selected service under `services`. `teesta verify --service NAME` reads these fields of a profile: `evidence` (the evidence type; only evidence of this type is accepted, and the types `sev-snp`, `tdx`, `cca`, `nitro`, `nitrotpm` and `azure-vtpm` can be appraised), `hardware` (for the evidence type `azure-vtpm`: the TEE whose hardware report the evidence must contain, `sev-snp` or `tdx`), `imageLink` (`measured`, `via-vtpm` or `none`; a service with `none` cannot pass an image verdict), `measurements` (names in `measurements.json`) and `dependsOn` (the parties that a verdict for the service rests on). A profile can hold other fields.

### The cvm family

`cvm` builds one confidential-VM disk image for the VM-type services of AWS, Google Cloud and Azure. The guest runs from the initramfs inside a unified kernel image, so the disk has one partition: an EFI system partition with the unified kernel image as `EFI/BOOT/BOOTX64.EFI`.

The target declares the artifacts `disk.raw`, `disk.vhd`, `disk.raw.tar.gz`, `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json` and `services.json`. `disk.vhd`, a fixed-size VHD, is written only when an Azure service is selected, and `disk.raw.tar.gz`, the disk in a gzip-compressed tar archive in the old GNU format, only when a Google Cloud service is selected. The same inputs give byte-identical disk files. `firmware.fd` and `launch.json` serve the local boot test with `teesta emulate` only; the firmware is part of no measurement, and `launch.json` states `"boot": "disk"`.

Settings of the target, with their defaults:

| Setting | Default | Meaning |
|---|---|---|
| `services` | `aws-ec2,aws-snp,gcp-tdx,gcp-snp,azure-snp,azure-tdx` | The services to build for. |
| `kernel_cmdline` | `console=ttyS0 rdinit=/init` | The kernel command line in the unified kernel image. |
| `payload_entrypoint` | `/payload/run` | The absolute path of the payload command in the guest. |
| `firmware` | `/usr/share/ovmf/OVMF.fd` | The UEFI firmware in the builder image that becomes `firmware.fd`. |
| `disk_size_mib` | `1024` | The size of the disk in MiB; a multiple of 1024. |
| `guest_modules` | `tsm,sev-guest,tdx-guest,nvme,hv_storvsc` | The kernel modules that the guest loads. |
| `request_wait` | `10s` | How long the guest tool waits for a request disk. |

The measurements are named `<service>.<register>`: `aws-ec2.PCR4` and `aws-ec2.PCR12` are computed by AWS's `nitro-tpm-pcr-compute`, `azure-snp.PCR11` and `azure-tdx.PCR11` from the sections of `guest.efi`, and the measurements of `aws-snp`, `gcp-snp` and `gcp-tdx` are recorded as not computed, with the reason. `azure-snp.PARAVISOR` and `azure-tdx.PARAVISOR` are recorded as not computed as well: on Azure the hardware report measures Microsoft's paravisor, which runs the virtual TPM, and the build has no reference value for it.

The profiles of the two Azure services in `services.json` state the TEE of their hardware report as `"hardware": "sev-snp"` and `"hardware": "tdx"`. Evidence of an SEV-SNP instance does not pass for `azure-tdx`, and the reverse.

The builder image `tee-builder-cvm` contains the disk tools, the kernel's extra modules, `systemd-measure` and `nitro-tpm-pcr-compute`, which is built from a pinned commit of `github.com/aws/NitroTPM-Tools`. The builder feature `feature_nitro_tpm_pcr_compute=false` (`teesta builder cvm --feature feature_nitro_tpm_pcr_compute=false`) leaves it out; the two `aws-ec2` values are then recorded as not computed.

No `cvm` image has been registered or run on AWS, Google Cloud or Azure. Of the six services, `teesta verify --service` can pass for `aws-ec2`, whose evidence is the attestation document of the NitroTPM, and for `azure-snp` and `azure-tdx`, whose evidence is a quote of the virtual TPM over its PCRs together with the hardware report that binds the key of the virtual TPM; no instance of a service has been run. A verdict for an Azure service compares `PCR11` with the build and compares the measurement of Microsoft's paravisor with nothing, unless the verifier supplies it with `--reference azure-snp.PARAVISOR=HEX` or `--reference azure-tdx.PARAVISOR=HEX`; without a reference the verdict has the link `paravisor: not-checked` and proves only that a genuine AMD or Intel TEE holds the key that signed the PCR values. On an `azure-tdx` instance, evidence collection fails with the image as it is built, because the TD quote needs the instance metadata service and the image brings up no network. The SEV-SNP reports of `aws-snp` and `gcp-snp` and the TD quote of `gcp-tdx` describe the provider's firmware, not the image; `teesta attest inspect` can appraise them at platform level. See the [cvm reference](https://teesta.io/reference/cvm/) for the services, the measurements and the limits.

### Request disk of cca-emu

The `run-emu.sh` artifact of `cca-emu` takes `REQUEST_DISK=FILE`, a request disk image written by `teesta attest request`. It attaches the image to the CCA host read-only; the host passes it on to the realm read-only, and the guest tool of the realm prints attestation evidence for it on the console. On this emulated stack the platform token and the realm attestation key are public test values of TF-A, so the evidence is a format and wiring check only.

## Add a target

1. Add `<family>/targets/<target>.pkrvars.hcl` with the fields above. For Trusty, use the actual project and registration file from the board's manifest; do not assume the generic manifest has the vendor tree or key layout.
2. Declare only the exact artifacts and measurements needed and document how to deploy or boot them.
3. Validate Packer syntax and run the smoke test:

   ```sh
   packer validate -var-file=extensions/<family>/targets/<target>.pkrvars.hcl -var family_dir=extensions/<family> packer/build
   make smoke
   ```

The smoke test checks the target contract for every `extensions/*/targets/*.pkrvars.hcl` file.

## Trusty

The `trusty` payload is your applet checkout; the app is the directory `trusty/app/<name>/` with its `rules.mk`. The built-in targets name no app, crate or build flag, so every build sets `trusty_app_name`:

```sh
teesta build trusty-qemu --payload /path/to/applet-checkout --setting trusty_app_name=my_ta
```

| Setting | Meaning |
|---|---|
| `trusty_app_name` | Required. Directory of the app under `trusty/app/` in the payload. |
| `trusty_first_party_crates` | Comma-separated crates under `crates/` in the payload, each with a `rules.mk`. |
| `trusty_vendor_crates` | Comma-separated crates under `trusty/vendor/` in the payload; the payload's `trusty/fetch_vendor_crates.sh` fetches their sources into a temporary copy. |
| `trusty_build_env` | Comma-separated `NAME=VALUE` assignments for `build.py`. |
| `trusty_extra_crate` | Name of one more crate, taken from the `extra_crates_dir` mount, from `crates/` in the payload, or from Git. |
| `trusty_extra_crate_repo`, `trusty_extra_crate_ref`, `trusty_extra_crate_subdir` | Git repository, commit and subdirectory of the extra crate. A full commit SHA is checked; any other ref is resolved and the commit is recorded. |

In `artifacts` and `measurements` of a trusty target file, `{app}` stands for `trusty_app_name`; `trusty-imx95` uses it for `{app}.app` and `{app}.elf`. A project that always builds the same app can copy a built-in target file, add its settings and pass the file to `teesta build`.
