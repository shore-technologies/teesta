<p align="center">
  <img src="docs/assets/banner.svg" alt="TEESTA — trusted execution images, built with care" width="100%">
</p>

# TEESTA

TEESTA joins TEE, for trusted execution environment, with *testa*, the protective outer coat of a seed.

Documentation: [teesta.io](https://teesta.io). The site's source is in [`docs/`](docs/).

A Packer-based build pipeline for trusted execution environment images. A *target* is a data file (`extensions/<family>/targets/<name>.pkrvars.hcl`) and a *family* is a staged pipeline under `extensions/<family>/`. The payload, the application that goes into the enclave, TD, realm or firmware, is an input of the build: a local directory, a container image or a prebuilt binary. New hardware or a new application is usually added as a target; projects that need different build logic can provide an extension family instead of forking TEESTA.

## 🎯 Targets

| Target | Family | Output |
|---|---|---|
| `trusty-qemu` | `trusty` | Trusty firmware with a built-in app for `qemu-generic-arm64-test-debug`: `lk.bin`, `lk.elf` |
| `trusty-imx95` | `trusty` | Loadable Trusty app for `generic-arm64`, signed with NXP's published development key 0: `<app>.app`, `<app>.elf` |
| `nitro` | `nitro` | AWS Nitro Enclaves image built with `nitro-cli`: `enclave.eif`, PCR0/1/2 |
| `nitro-emu` | `nitro` | The same EIF plus helpers to boot it under QEMU's `nitro-enclave` machine |
| `tdx` | `tdx` | Intel TDX guest: unified kernel image `guest.efi` plus `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, the firmware `firmware.fd` and the launch parameters `launch.json` that define its measurements |
| `sev-snp` | `sev` | AMD SEV-SNP guest for direct kernel boot: `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, plus the firmware `firmware.fd` and the launch parameters `launch.json` that define its measurement |
| `cca-emu` | `cca` | Arm CCA stack for QEMU (TF-A, TF-RMM, host kernel, kvmtool) with the payload in a realm |
| `cvm` | `cvm` | Confidential-VM disk image for the VM-type services of AWS, Google Cloud and Azure: `disk.raw`, `disk.vhd`, `disk.raw.tar.gz`, the unified kernel image `guest.efi`, the service profiles `services.json` and reference measurements for each service |

See [`extensions/README.md`](extensions/README.md) for the target contract, extension hooks and adding a family. The NXP key is a public development key; it is not suitable for production signing. The `-emu` targets are development tooling: their attestation evidence is not rooted in real hardware.

The images of `tdx`, `sev-snp`, `cvm`, `cca-emu`, `nitro` and `nitro-emu` carry the `teesta` binary as a guest tool that collects attestation evidence in the guest. Evidence collection and its verification exist for six evidence types: AMD SEV-SNP, Intel TDX, Arm CCA, AWS Nitro Enclaves, Amazon EC2 instance attestation through NitroTPM, and Azure confidential VMs through their virtual TPM. Nothing has been run on TEE hardware, on AWS, on Google Cloud or on Azure; see [Runtime attestation](#-runtime-attestation).

No `cvm` image has been registered or run on AWS, Google Cloud or Azure. Of its six services, `teesta verify --evidence` can pass for `aws-ec2`, `azure-snp` and `azure-tdx`, and that has not been confirmed on an instance; a verdict for an Azure service compares the measurement of Microsoft's paravisor with nothing unless the verifier supplies a reference. The evidence of `aws-snp`, `gcp-snp` and `gcp-tdx` can be inspected at platform level. See [Cloud confidential VMs](#-cloud-confidential-vms).

A family can also live outside TEESTA and be passed with `--extension`. The [teesta-witness](https://github.com/shore-technologies/teesta-witness) repository holds such a family: it builds the Armored Witness firmware from pinned upstream sources.

## 🧰 Prerequisites

- Docker and a working Docker daemon for image builds.
- The `teesta` release binary for your platform, or Go 1.26 or later to build the CLI from source. Each command checks the prerequisites it needs; image commands download pinned Packer and signing commands download pinned cosign when needed, verifying their SHA-256. Neither tool nor Docker is bundled or installed globally.
- Make, `curl`, `unzip`, and a SHA-256 utility for the repository-local Makefile workflow.
- Network access while building a builder image (distribution packages, and the pinned sources each family fetches).

Packer 1.16.3 and cosign 3.1.6 are pinned with official SHA-256 checksums for Linux/macOS on `amd64` and `arm64`. The CLI stores both tools and its materialized pipeline under `.tools/`, with Packer configuration and plugins under `.tools/packer.d/`; cosign's Sigstore trust data is kept under `.tools/sigstore/`. The Makefile stores local Packer configuration and plugins under `.packer.d/`. Use `teesta build <target> --packer packer` or `PACKER=packer` with Make to use a system-installed Packer; signing commands accept `--cosign` to use an installed cosign. Other versions require an explicit `PACKER_SHA256` or `COSIGN_SHA256`.

Every family has its own builder image, `tee-builder-<family>`, provisioned by `extensions/<family>/builder.sh` on the base image named in `extensions/<family>/builder.pkrvars.hcl`. Full Trusty and CCA builds are large; allow tens of gigabytes of free disk and substantial build time. Their source checkouts are stored in named Docker volumes (`tee-trusty-source`, `tee-cca-cache`), so repeat builds reuse them.

## 🚀 TEESTA CLI

The `teesta` binary embeds the Packer templates, built-in family extensions, shared scripts, and an example extension, so CI and consuming projects do not need a TEESTA checkout or Makefile. It builds the image artifacts; Packer and Docker remain runtime dependencies.

Each release publishes `teesta-<os>-<arch>` for Linux and macOS on `amd64` and `arm64`, each with a cosign bundle `<binary>.sigstore.json`. Download the binary for your platform and verify it with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) before use:

```sh
curl -fsSLO https://github.com/shore-technologies/teesta/releases/latest/download/teesta-linux-amd64
curl -fsSLO https://github.com/shore-technologies/teesta/releases/latest/download/teesta-linux-amd64.sigstore.json
cosign verify-blob --bundle teesta-linux-amd64.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/shore-technologies/teesta/\.github/workflows/release\.yml@refs/tags/v[^/]+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  teesta-linux-amd64
sudo install -m 0755 teesta-linux-amd64 /usr/local/bin/teesta

teesta list
teesta build sev-snp
teesta build tdx --payload ./payload
```

`teesta build sev-snp` without `--payload` is a complete build: the image only runs the guest tool. The targets `tdx`, `sev-snp`, `cvm` and `cca-emu` package the `teesta` binary into every image as the guest tool, at `/teesta/teesta`; the guest runs `/teesta/teesta attest evidence --request auto` at boot, then starts the payload if there is one, and powers off. The targets `nitro` and `nitro-emu` package the tool into every enclave image as well. Built without a payload, the enclave image is the tool alone and its command is `/teesta/teesta attest evidence --vsock 3:9100 --wait 60s`; built with a payload, the command of the image stays the payload's, and the payload calls the tool when it wants evidence.

The guest tool is the running `teesta` executable when it is a statically linked Linux binary for the guest architecture (`amd64`, or `arm64` for `cca-emu`), which the Linux release binaries are. Otherwise pass such a binary with `--guest-tool PATH`; on macOS, download the Linux release binary for this. Without a usable tool the build exits with status 2 and names the release asset (`teesta-linux-amd64` or `teesta-linux-arm64`) and `--guest-tool`, whether or not a payload is given. The build prints `Guest tool: <path>` and, without a payload, `No payload: the image only runs the guest tool`.

The Trusty targets package no guest tool and reject `--guest-tool`. The Trusty targets take an applet checkout as `--payload` and the name of its app as `--setting trusty_app_name=NAME`. To build the CLI from a checkout instead, see [CONTRIBUTING.md](CONTRIBUTING.md).

Run the CLI from the consuming project's root; payload, mount, cache, and output paths are resolved relative to that directory. `teesta build <target>` checks Docker, installs the pinned Packer if needed, initializes the templates, builds the target family's builder image if it is missing, then writes artifacts to `output/<target>/`.

In an interactive terminal, `teesta` and `teesta help` play a short startup animation above the usage text; any key skips it, and `TEESTA_NO_ANIMATION=1` turns it off. Output that is piped or redirected is plain text.

Useful options include `--payload PATH`, `--payload-kind dir|image|binary`, `--guest-tool PATH`, repeatable `--setting KEY=VALUE`, `--mount KEY=PATH`, and `--extension DIR`, plus `--cache-volume NAME`, `--cache-path PATH`, `--builder-image IMAGE`, and `--output DIR`. For a target with services, which is `cvm`, the repeatable `--service NAME` selects the services to build for. Explicit host access is available through `--privileged` and repeatable `--device PATH`; extensions cannot grant themselves these permissions. Use `teesta builder <target>` to build its family image explicitly, or `teesta builder --family <family>` when there is no corresponding target. `teesta version` prints the version and platform. Each command validates its own prerequisites when it runs; `--packer-version`, `--packer`, `--cosign-version`, `--cosign`, and `--tools-dir` control the external tools; `--pipeline-dir DIR` or `TEESTA_PIPELINE_DIR` uses a pipeline checkout instead of the embedded copy.

The full command list is `teesta <list|eject|builder|build|sign|verify|attest|emulate|launch|version>`. `teesta list` prints the targets with their families, and the services of a target that has them. `teesta attest <evidence|request|inspect>` collects, requests and appraises attestation evidence, `teesta emulate <target|dir>` boots a `sev-snp` or `tdx` image, or the disk of a `cvm` output, outside a TEE with a test-only signer, and `teesta launch <target|dir>` boots a `sev-snp` image in the TEE of an AMD SEV-SNP host or a `tdx` image in the TEE of an Intel TDX host; see [Runtime attestation](#-runtime-attestation). The CLI calls no cloud API and reads no cloud credentials.

## 🧩 Customize with extensions

Use a small add-on extension when the shipped family pipeline is still suitable but the guest needs extra files, initialization, build tools or a stage. The optional `builder.sh` hook runs when the family builder image is built; `rootfs/` overlays guest files and `init.sh` is inserted into `/init` before the guest tool and the payload start for the `tdx`, `sev`, `cvm` and `cca` families; `stages/NN-name.sh` hooks run before the next higher-numbered family stage. Stage hooks after a family's final stage are rejected. Extensions are mounted read-only and recorded as hashed manifest inputs.

```sh
teesta build tdx --payload ./payload --extension ./my-image-customization
teesta builder tdx --extension ./my-image-customization
```

See [`examples/extensions/guest-banner/`](examples/extensions/guest-banner/) for a small example using all four hooks. The builder hook only affects a builder image when that image is built; explicitly run `teesta builder` after changing builder setup. Extensions run as build code, so only use extension directories you trust.

For a new or replacement build pipeline, provide a **family extension** with `builder.pkrvars.hcl`, `builder.sh`, `pipeline.sh`, numbered stages and `targets/*.pkrvars.hcl`, then pass its directory with `--extension`. Family names and target names may not shadow built-ins. To change a built-in pipeline itself, export the embedded tree with `teesta eject [DIR]`, edit that copy, and use `--pipeline-dir DIR`; ejection refuses a non-empty destination. The exported pipeline is a full fork, so you own keeping it current with upstream.

Extensions cannot request host privileges. If a build genuinely needs host device access, grant it explicitly with `--privileged` and one or more `--device PATH` options; this is passed to the Docker build container.

## 🤖 Continuous integration

In a CI job, download and verify the release binary, then build from the consuming repository:

```yaml
steps:
  - uses: actions/checkout@v7
  - uses: sigstore/cosign-installer@v4.1.4
  - name: Install teesta
    run: |
      base=https://github.com/shore-technologies/teesta/releases/latest/download
      curl -fsSLO "$base/teesta-linux-amd64"
      curl -fsSLO "$base/teesta-linux-amd64.sigstore.json"
      cosign verify-blob --bundle teesta-linux-amd64.sigstore.json \
        --certificate-identity-regexp '^https://github\.com/shore-technologies/teesta/\.github/workflows/release\.yml@refs/tags/v[^/]+$' \
        --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
        teesta-linux-amd64
      install -D -m 0755 teesta-linux-amd64 "$RUNNER_TEMP/bin/teesta"
      echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
  - run: teesta build tdx --payload ./payload --output output
```

To pin a release, replace `latest/download` with `download/<tag>` and the identity expression with the exact `--certificate-identity` ending in `@refs/tags/<tag>`. The runner must have a usable Docker daemon and sufficient disk/network capacity for the selected family; `output/<target>/` is the artifact directory to upload or pass to later jobs. A job that signs needs `permissions: id-token: write`; pipelines that only test should sign with `--sigstore-instance staging` so they do not write to the production transparency log.

## 🔏 Signing & verification with cosign

TEESTA delegates signing and verification to the official `cosign` CLI; it does not implement a signer or bundle its own signing library. Signing commands download the pinned cosign release and check its SHA-256 when needed; `--cosign PATH` uses an already-installed executable. `cosign` handles OIDC token discovery and Fulcio/Rekor interaction.

```sh
teesta build tdx --payload ./payload --sign
teesta sign output/tdx
teesta verify output/tdx \
  --certificate-identity 'https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

Every `teesta build` writes `provenance.json`, an in-toto statement using the SLSA provenance v1 predicate. `--sign` runs `cosign sign-blob` on `SHA256SUMS` and `cosign attest-blob` on the statement after Packer succeeds; it writes `SHA256SUMS.sigstore.json` and `provenance.sigstore.json`. `teesta sign <target|dir>` refreshes provenance with the cosign version used for signing, then signs both. Cosign uses its supported OIDC sources; pass `--identity-token` when your CI supplies a token explicitly. In GitHub Actions the signing job needs `permissions: id-token: write` so that cosign can request the workflow's OIDC token. `teesta verify <target|dir>` verifies both bundles, checks that the signed statement matches the manifest, inputs, artifacts and expected measurements, then independently checks every file listed in `SHA256SUMS` and rejects path escapes.

Signatures use Sigstore's production instance by default. `--sigstore-instance staging`, or `TEESTA_SIGSTORE_INSTANCE=staging`, selects Sigstore's public staging instance on `sign`, `verify`, `build --sign` and `build --verify-payload`; it is meant for testing, its log is publicly readable as well, and a production verification rejects a staging signature. The signed statement itself is recorded in Rekor, so it publishes target and family names, input digests, tool versions, expected measurements, signer identities, setting names and a digest of settings. TEESTA does not put raw setting values or local payload paths in the statement; do not put secrets in other signed inputs. For a private Sigstore deployment, pass `--trusted-root FILE`, plus `--signing-config FILE` when signing. Each instance keeps its trust data in its own directory (`.tools/sigstore/`, `.tools/sigstore-staging/`, `.tools/sigstore-private/`), not in the user's home directory. See the [private Sigstore testing guide](deploy/sigstore/README.md) for the local end-to-end stack and private-instance setup.

To validate a prebuilt binary payload before starting Packer, provide its cosign bundle and the expected signer identity:

```sh
teesta build tdx --payload ./app.bin --payload-kind binary --verify-payload \
  --certificate-identity 'https://github.com/owner/app/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

The bundle defaults to `./app.bin.sigstore.json`; use `--payload-bundle FILE` to choose another path. This option verifies a single binary file that is passed with `--payload` only, not directory or image payloads; without a payload it is a usage error. It does not cover the guest tool, whose SHA-256 digest the build records as the input `guest-tool` in `manifest.json`. Cosign uses Rekor, a public transparency log: signing records are permanent and expose the signing identity and signed digest, so verify against the exact identity and issuer expected by your supply-chain policy.

When a build verifies a binary payload, it copies the bundle to `payload.sigstore.json`, adds it to `SHA256SUMS`, and records the verified payload digest and signer in the provenance statement. To verify the original payload signature and bytes again, pass that binary to `teesta verify --payload FILE`; without it, verification checks the signed statement and its payload record but cannot re-hash the original binary.

Besides the binaries and their bundles, every release publishes `teesta_checksums.txt` with its bundle `teesta_checksums.txt.sigstore.json`, and `teesta-demo-sev-snp.tar.gz`: a `sev-snp` image without a payload, built by the release workflow with `--sign`. It only carries the guest tool, which is the released `teesta-linux-amd64`. All release signatures carry the identity of that workflow at the release tag. To check the published demo image:

```sh
curl -fsSLO https://github.com/shore-technologies/teesta/releases/latest/download/teesta-demo-sev-snp.tar.gz
tar -xzf teesta-demo-sev-snp.tar.gz
teesta verify ./sev-snp \
  --certificate-identity-regexp '^https://github\.com/shore-technologies/teesta/\.github/workflows/release\.yml@refs/tags/v[^/]+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

The directory `sev-snp/` holds `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd`, `launch.json`, `manifest.json`, `measurements.json`, `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `provenance.json` and `provenance.sigstore.json`. The per-binary bundles `<binary>.sigstore.json` verify a downloaded binary with `cosign verify-blob`, as shown above.

## 🔎 Runtime attestation

A signed build states the measurements a verifier should expect. TEESTA can also check a running guest against that statement, for six evidence types:

| Evidence type | Issued by | Targets and services | Trust anchor |
|---|---|---|---|
| `sev-snp` | The security processor of an AMD SEV-SNP host | `sev-snp`; the services `aws-snp` and `gcp-snp` of `cvm` | AMD's root certificates, pinned in the binary |
| `tdx` | The TDX module and the quoting enclave of an Intel TDX host (a TD quote) | `tdx`; the service `gcp-tdx` of `cvm` | The Intel SGX root certificate, pinned in the binary |
| `cca` | The platform and the realm of an Arm CCA system | `cca-emu` | A platform public key that the verifier supplies |
| `nitro` | The Nitro Secure Module of an AWS Nitro Enclave | `nitro`, `nitro-emu` | The AWS Nitro Enclaves root certificate, pinned in the binary |
| `nitrotpm` | The NitroTPM of an Amazon EC2 instance (EC2 instance attestation) | The service `aws-ec2` of `cvm` | The same AWS root certificate |
| `azure-vtpm` | The virtual TPM of an Azure confidential VM, which Microsoft's paravisor runs inside the TEE of the VM, with the hardware report of that TEE | The services `azure-snp` and `azure-tdx` of `cvm` | AMD's root certificates or the Intel SGX root certificate, for the hardware report; nothing vouches for the paravisor unless the verifier supplies its measurement |

The guest only produces evidence; the comparison happens outside the guest, in `teesta verify`. None of these paths has been run on TEE hardware, and nothing has been run on AWS, on Google Cloud or on Azure; see [Limits](#limits). The page [What is attested where](https://teesta.io/reference/attestation-overview/) has one table for every target and service: the evidence, who signs it, what ties it to the image, the command that checks it, and what has been validated.

```sh
nonce=$(openssl rand -hex 32)
teesta attest request --nonce "$nonce" --out request.img
# Launch the guest with request.img attached as a read-only disk and capture its console in console.log.
teesta verify output/sev-snp \
  --certificate-identity 'https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --evidence console.log --nonce "$nonce"
```

- `teesta attest request --nonce HEX [--key-hash HEX] [--user-data FILE] [--tee NAME] --out FILE` writes a 64 KiB request disk image. The nonce is 16 to 64 bytes in hexadecimal; the key hash is exactly 32 bytes. `--tee NAME` records which evidence the guest is to collect (`sev-snp`, `tdx`, `cca`, `nitro`, `nitrotpm` or `azure-vtpm`); without it the guest takes the first TEE interface it finds, which matters on a machine with two interfaces: an EC2 instance with AMD SEV-SNP also has a NitroTPM. `teesta emulate` and `teesta launch` write and attach the disk themselves, and their request names the TEE of the output; with another launcher, attaching the disk and capturing the console is up to the launcher.
- `teesta attest request --nonce HEX [...] --serve-vsock PORT [--timeout DURATION] --out FILE` serves a guest without a disk or a console, such as a Nitro Enclave: it listens on the vsock port, hands the request to the guest that connects and writes the evidence it returns to FILE. The default timeout is `5m`.
- `teesta attest evidence --nonce HEX | --request DEVICE|FILE|auto | --vsock CID:PORT [--wait DURATION] [--tee NAME] [--key-hash HEX] [--user-data FILE] [--out FILE]` runs inside the guest and collects evidence from its TEE. The generated `/init` runs it with `--request auto`, which looks for a request disk among the block devices; with none attached it prints `No request disk is attached; no evidence was produced` and exits 0. With `--vsock CID:PORT` it connects to a listener, reads the request from it and sends the evidence back; CID 3 is the parent of an enclave. `--wait DURATION` waits that long for a request disk to appear (`--request auto`) or for the listener (`--vsock`). `--tee NAME` selects the TEE directly; a request that names another TEE is refused. Without `--out` the evidence is printed between the lines `-----BEGIN TEESTA EVIDENCE-----` and `-----END TEESTA EVIDENCE-----` as base64, so that it can be taken from a console log.
- `teesta verify <target|dir> ... --evidence FILE --nonce HEX` first verifies the build chain, then prints one line per runtime link (`vendor-chain`, `report-signature`, `tcb-status` for TDX evidence, `freshness`, `appraisal-policy`, `key-binding` with `--key-hash`, `measurements`), a line `depends on: ...` that names who the verdict rests on, one line per measurement and `runtime: pass (...)` or `runtime: fail (...)`. Every value in `measurements.json` that the evidence reports and the build computed must match; for SEV-SNP this is `LAUNCH_DIGEST`, for TDX `MRTD`, `RTMR1` and `RTMR2`, for a Nitro Enclave `PCR0`, `PCR1`, `PCR2` and `PCR8`. Other entries, such as `kernel_sha256`, are listed as `not-compared`. A value that the build recorded as not computed, such as `RIM` of `cca-emu`, `RTMR0` of `tdx` or `PARAVISOR` of the Azure services of `cvm`, is compared only with `--reference NAME=HEX`, and a verdict without a compared measurement fails. Further options: `--service NAME` for an output with service profiles, `--key-hash HEX`, `--emulation-root FILE`, `--allow-unsigned`, `--reference NAME=HEX`, `--collateral DIR`, `--min-tcb HEX` and `--result FILE` for the verdict as JSON. It exits 0 on pass, 1 when a link fails and 2 for usage errors.
- `teesta attest inspect <evidence>` appraises evidence at platform level, without an image. It never prints an image verdict; its last line is `platform: pass (...); image: not checked`. It takes `--emulation-root FILE` and `--allow-unsigned` as well.

The report data binds `keyHash (32 bytes) || SHA-256(nonce || userData)`, so a payload can bind the hash of its own key with `--key-hash`, and `teesta verify --key-hash` then requires it. With real hardware the certificate chain of an SEV-SNP report is checked against AMD's root certificates for Milan, Genoa and Turin, which are pinned in the binary. `--emulation-root FILE` accepts a test-only chain instead, and every verdict then says `NOT rooted in hardware: emulation`. `--allow-unsigned` accepts the unsigned document of the `nitro-emu` emulator, and the verdict then says `NOT rooted in hardware: no trusted signature`; the two options cannot be combined.

### Emulate SEV-SNP and TDX without hardware

`teesta emulate <target|dir>` boots a `sev-snp` or a `tdx` output under QEMU outside a TEE, so that the whole evidence path runs on a machine without TEE hardware. A signer on the host answers the report requests of the guest tool with evidence that is signed by a test-only certificate chain: SEV-SNP reports that state the recorded `LAUNCH_DIGEST`, or TD quotes in Intel's format that state the recorded `MRTD`, `RTMR1` and `RTMR2` and zeros for `RTMR0` and `RTMR3`. The command copies the guest console to standard output, writes the evidence to `.tools/emulation/<name of the output directory>-evidence.json` and prints the matching `teesta verify` command.

```sh
teesta build sev-snp --sign
teesta emulate sev-snp
teesta verify output/sev-snp \
  --evidence .tools/emulation/sev-snp-evidence.json --nonce NONCE \
  --emulation-root .tools/emulation/sev-snp/root.pem \
  --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER
```

`NONCE` is the nonce in the command that `teesta emulate` prints; `--nonce HEX` chooses it instead of a random one. Without a signed build, `teesta attest inspect .tools/emulation/sev-snp-evidence.json --emulation-root .tools/emulation/sev-snp/root.pem` appraises the evidence at platform level. For a `tdx` output, write `tdx` in place of `sev-snp` in these commands and paths. Further options: `--key-hash HEX`, `--user-data FILE`, `--evidence-out FILE`, `--memory MIB` (default 2048, or the minimum that the output records when that is more), `--timeout DURATION` (default `10m`; evidence that the guest printed before it was stopped is still used), `--qemu PATH`, `--output DIR` and `--tools-dir DIR`. The command needs QEMU for x86-64 guests and uses KVM when `/dev/kvm` is usable, otherwise QEMU's software emulation.

A `tdx` image boots with the memory that its `launch.json` records as `minMemoryMiB`, 2817 MiB by default, unless `--memory` gives more; less is refused. For a TD quote under the test chain, the `tcb-status` link is `not-checked`, and a reference for `RTMR0` does not match, because the emulator states zeros for that register.

The test chains are created on first use, one for each TEE: under `.tools/emulation/sev-snp/` the files `chain.pem`, `root.pem` (the file for `--emulation-root`) and `vcek.key`, and under `.tools/emulation/tdx/` the files `chain.pem`, `root.pem` and `pck.key`. The private keys are readable by their owner only. Every certificate subject carries `SERIALNUMBER=TEESTA-EMULATION-TEST-ONLY`; the certificates of the TDX chain also carry `O=TEESTA emulation, not Intel`, with Intel's common names because verifiers of TD quotes require them. The two chains are separate: the root of one does not verify evidence of the other. Each tools directory has its own chains.

What this proves: the image boots, the guest tool finds the request and collects, the evidence verifies with the same code that handles hardware evidence, freshness, key binding and measurement comparison work, and tampering is detected. What it does not prove: anything about a security processor or a TDX module. The measurements in emulated evidence are the values that the build recorded, placed there by the emulator after it checked the files against `SHA256SUMS`; nothing measured the guest's memory, and the firmware of the output is not booted. A verifier rejects the test chain unless `--emulation-root` is given, and every such verdict says `NOT rooted in hardware: emulation`. See the [emulation guide](https://teesta.io/guides/emulation/).

### Launch on an SEV-SNP or TDX host

`teesta launch <target|dir>` boots a `sev-snp` or a `tdx` output in the TEE of the host it runs on, with the launch parameters that the build recorded, plus the request disk. It writes the evidence from the guest console to a file and prints the `teesta verify` command, without `--emulation-root`. It takes the options of `teesta emulate`. Missing prerequisites are reported in one pass, and the command never falls back to emulation.

- A `sev-snp` output boots as an SEV-SNP guest with the firmware `firmware.fd`, the vCPU count and CPU model of `launch.json`, kernel hashes and direct kernel boot. `--cbitpos N` (default 51) and `--reduced-phys-bits N` (default 1) describe memory encryption on the host and do not change the measurement. The host needs SEV-SNP support in KVM, access to `/dev/kvm` and QEMU 9.1 or later.
- A `tdx` output boots as a TD with the firmware `firmware.fd`, direct boot of its kernel, initramfs and command line, the CPU model of the host, the vCPU count of `launch.json` and at least its `minMemoryMiB`; a smaller `--memory` is a usage error, because the hardware would report other values than the build recorded. `--quote-generation unix:PATH|vsock:CID:PORT` names where Intel's quote generation service listens; the default is `unix:/var/run/tdx-qgs/qgs.socket` when that socket exists, otherwise `vsock:2:4050`, which is what the packaged service configuration sets up. The host needs TDX support in KVM, access to `/dev/kvm`, a QEMU with the `tdx-guest` object (QEMU 10.1 or later, or the QEMU of a distribution with TDX host support) and, for a `unix:` address, the socket of the service. A vsock address is not probed.

`teesta launch` has not been run on an SEV-SNP host or on a TDX host. Whether the firmware that the build ships supports the launch and whether the hardware then reports the recorded `LAUNCH_DIGEST`, or the recorded `MRTD`, `RTMR1` and `RTMR2`, is decided by the first run on such a host; [`tests/hardware/README.md`](tests/hardware/README.md) describes the scripts for those runs, `snp-host.sh` and `tdx-host.sh`, and lists the preparation of a TDX host.

### Intel TDX evidence

Inside a TDX guest, `teesta attest evidence` collects a TD quote (version 4) through the kernel's report interface. The guest needs the kernel modules `tsm` and `tdx-guest`, which the `tdx` and `cvm` images carry and load, and the host must run Intel's quote generation service. The evidence document has `"tee": "tdx"`. `teesta attest inspect` and `teesta verify --evidence` appraise the quote with these links, in this order:

- `vendor-chain`: the PCK certificate inside the quote chains to the Intel SGX root certificate, which is pinned in the binary.
- `report-signature`: the PCK key signs the report of the quoting enclave, that report binds the attestation key, and that key signs the quote.
- `tcb-status`: Intel rates the platform, the TDX module and the quoting enclave as up to date. TEESTA fetches Intel's TCB information and quoting enclave identity for the platform from Intel's provisioning certification service (`api.trustedservices.intel.com`) and caches them under `.tools/attestation/intel/`, or reads them from `--collateral DIR` with no network access. Any other rating fails the link with Intel's status; when the collateral cannot be had, the link fails and says that the status was not evaluated. A TCB status is never reported unless it was evaluated, and no option accepts another rating.
- `freshness`: the 64 bytes of report data of the quote equal `keyHash || SHA-256(nonce || userData)`.
- `appraisal-policy`: the debug attribute of the TD is clear. `--min-tcb` takes a TEE TCB SVN as 32 hexadecimal digits, optionally with `0x`, and compares it component by component.
- Measurements: a quote reports `MRTD`, `RTMR0`, `RTMR1`, `RTMR2` and `RTMR3`. The `tdx` target records `MRTD`, `RTMR1` and `RTMR2` as computed and `RTMR0` as not computed, so `teesta verify` compares the first three, lists `RTMR0` as not compared unless `--reference RTMR0=HEX` is given, and does not list `RTMR3`.

A verdict that is rooted in Intel's root says `depends on: Intel`. `--emulation-root FILE` replaces Intel's root with the given root certificate; the verdict is then `NOT rooted in hardware: emulation`, and `tcb-status` is `not-checked`, because an emulated platform has no Intel collateral. The CLI has no option that checks Intel's certificate revocation lists.

### Arm CCA evidence

Inside a realm, `teesta attest evidence` collects a CCA attestation token through the kernel's TSM report interface, and `teesta attest inspect` and `teesta verify --evidence` appraise it. The token reports `RIM`, the realm initial measurement. `cca-emu` records `RIM` as not computed, so it is compared only with `--reference RIM=HEX`. TEESTA pins no Arm vendor root: the platform token is verified against a platform public key that the caller supplies with `--emulation-root FILE` (a PEM file with one `PUBLIC KEY` or one `CERTIFICATE` block), and every CCA verdict is therefore `NOT rooted in hardware: emulation`. `--min-tcb` is not available for CCA.

For `cca-emu`, `run-emu.sh` takes `REQUEST_DISK=FILE`, an image written by `teesta attest request`; the CCA host passes the disk on to the realm, and the realm's guest tool prints the evidence on the console. On this emulated stack the platform token and the realm attestation key are public test values of TF-A, so the evidence is a format and wiring check only.

### AWS Nitro Enclaves and EC2 instance attestation

Two evidence types come from AWS: `nitro`, the attestation document that the Nitro Secure Module of an enclave returns, and `nitrotpm`, the attestation document that the NitroTPM of an EC2 instance returns (EC2 instance attestation). Both are COSE_Sign1 messages and are appraised the same way:

- `vendor-chain`: the certificate of the document chains through the certificates it carries to the AWS Nitro Enclaves root certificate, which is pinned in the binary (SHA-256 fingerprint `64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B`). Certificate validity is checked at the time stamp of the document, because the certificate of a document is valid for a few hours only.
- `report-signature`: the ES384 signature of the document by its certificate.
- `freshness`: the 64-byte binding is carried in two fields of the document: `public_key` holds the key hash, `nonce` holds `SHA-256(nonce || userData)`.
- `appraisal-policy`: an enclave in debug mode reports `PCR0`, `PCR1` and `PCR2` as zeros; such a document fails. `--min-tcb` has no meaning for either type and fails the link when given.
- Measurements: a `nitro` document reports the PCRs of the enclave, and `teesta verify` compares `PCR0`, `PCR1`, `PCR2` and `PCR8` of the `nitro` targets. A `nitrotpm` document reports `PCR0` to `PCR23` of the SHA-384 bank, and `teesta verify --service aws-ec2` compares `aws-ec2.PCR4` and `aws-ec2.PCR12` of a `cvm` output.

A verdict that is rooted in the AWS root says `depends on: AWS Nitro`. `--emulation-root FILE` replaces the AWS root with the root certificate of a private test chain; the verdict is then `NOT rooted in hardware: emulation`.

An enclave has no disk, and a console only in debug mode, so the request and the evidence travel over vsock. On the parent instance, `teesta attest request --nonce HEX --tee nitro --serve-vsock 9100 --out evidence.json` listens; in the enclave, the guest tool runs `teesta attest evidence --vsock 3:9100 --wait 60s`. An image of `nitro` or `nitro-emu` that is built without a payload runs exactly that command. The settings `attest_vsock_port` (default `9100`; `9000` is refused, it is the port of the enclave's boot heartbeat) and `request_wait` (default `60s`) change it. The guest tool is part of every enclave image, so it changes PCR0 to PCR2 of an image with a payload, like every content change.

For `nitro-emu`, `run-emu.sh` forwards the enclave's connections to its parent to the host, so the listener runs on the host and must be started before the enclave boots; the host needs the kernel's vsock loopback transport (`vsock_loopback`). QEMU's emulated security module issues documents without a certificate chain and without a signature. With `--allow-unsigned`, `vendor-chain` and `report-signature` are listed as `not-checked`, freshness, policy and PCRs are still checked, and the verdict ends `NOT rooted in hardware: no trusted signature` (`"rooted": "unsigned"`). Without the option such a document fails at `vendor-chain`. The option does not excuse a signed document whose chain is not trusted. Such a verdict shows that the request path of the enclave works and that the emulator computed the expected PCRs for the image; anyone can forge it.

### Azure confidential VMs

An Azure confidential VM does not hand its hardware report to the guest directly: Microsoft's paravisor runs inside the TEE of the VM and provides a virtual TPM. The evidence type `azure-vtpm` holds the report of the paravisor from the virtual TPM, which contains the hardware report (an AMD SEV-SNP report or an Intel TDX report) and the runtime claims of the paravisor with the public attestation key of the virtual TPM, a TPM quote over all 24 PCRs of the SHA-256 bank that this key signs, and the PCR values. For a TDX instance the evidence also carries the TD quote that the platform issued for the report; for an SEV-SNP instance it may carry the VCEK certificate.

Collection only reads the virtual TPM. On an SEV-SNP instance it needs no network. On a TDX instance the TD quote comes from the instance metadata service of Azure, which needs network. `teesta attest inspect` and `teesta verify --service azure-snp|azure-tdx` appraise the evidence with these links, in this order:

- `vendor-chain`, `report-signature` and, for a TDX instance, `tcb-status`: the checks of SEV-SNP or TDX evidence, for the hardware report.
- `vtpm-binding`: the report data of the hardware report is the hash of the runtime claims of the paravisor, which carry the attestation key.
- `vtpm-quote`: the attestation key signs a TPM quote whose PCR digest is that of the PCR values in the evidence.
- `freshness`: the qualifying data of the quote is the SHA-256 digest of the 64-byte binding `keyHash || SHA-256(nonce || userData)`.
- `appraisal-policy`: the debug policy of the hardware report; `--min-tcb` has the format of the hardware TEE.
- `paravisor`: see below.
- Measurements: the evidence reports `PCR0` to `PCR23` (SHA-256) and `PARAVISOR`. `teesta verify --service azure-snp` compares `azure-snp.PCR11`, the value that the stub of the unified kernel image extends into PCR 11, and lists `azure-snp.PARAVISOR` as not compared unless a reference is given.

The hardware report measures the code that runs the virtual TPM, and TEESTA has no reference value for Microsoft's paravisor. By default that measurement is reported and compared with nothing, and the verdict says so in the link `paravisor: not-checked (... was compared with no reference, so the PCR values are those of whatever code has that measurement ...)`. Such a verdict proves that a genuine AMD or Intel TEE holds the key that signed the PCR values; it does not prove that the TEE runs Microsoft's paravisor. A verifier who knows the measurement of the paravisor supplies it with `--reference azure-snp.PARAVISOR=HEX` or `--reference azure-tdx.PARAVISOR=HEX`; it is then compared like any other measurement, and the `paravisor` link is gone.

`services.json` states `"hardware": "sev-snp"` or `"hardware": "tdx"` for the two Azure services; evidence of an SEV-SNP instance does not pass for `azure-tdx` and the reverse, and the verdict then fails at `report-format`. The `tcb` values of a verdict list the hardware TCB, the measurement of the paravisor and the runtime claims of the VM as the paravisor states them, such as `vm-secure-boot` and `vm-tpm-enabled`; they are reported, and no policy is applied to them. A verdict of `teesta verify --service` that is rooted in AMD's or Intel's root says `depends on: AMD, Microsoft paravisor` or `depends on: Intel, Microsoft paravisor`. `--emulation-root FILE` is passed to the checks of the hardware report; the verdict is then `NOT rooted in hardware: emulation`. An SEV-SNP evidence document without the VCEK certificate is appraised with the certificate from AMD's key distribution service or from `--collateral DIR`.

### Scripts that run images on AWS, Google Cloud and Azure

The CLI calls no cloud API. The repository has shell scripts over the AWS command-line client, the `gcloud` command-line client and the `az` command-line client, which `teesta eject` exports with the rest of `scripts/`:

```sh
export AWS_PROFILE=my-profile AWS_REGION=us-east-2
export TEESTA_CLOUD_CONFIRM=aws:my-profile:us-east-2
teesta attest request --nonce "$nonce" --tee nitrotpm --out request.img
bash scripts/cloud/aws.sh run output/cvm aws-ec2 request.img console.log
```

`scripts/cloud/aws.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG` imports `disk.raw` of a `cvm` output as an EBS snapshot, registers an AMI with the parameters of `services.json`, launches one instance of `aws-ec2` or `aws-snp` with the request disk as its second volume, waits for the evidence on the serial console, writes the console to `CONSOLE_LOG`, which `teesta verify --evidence` takes as it is, and removes what it created. The script also has the commands `register`, `launch` and `teardown`, and `enclave OUTPUT_DIR TEESTA_BINARY NONCE CONSOLE_LOG` for the `nitro` target.

The script refuses to run without `AWS_PROFILE`, `AWS_REGION` and `TEESTA_CLOUD_CONFIRM=aws:<profile>:<region>`. Every resource is tagged and recorded in a state file under `.tools/cloud/` and removed in reverse order when the run ends; a resource that could not be removed stays on record, and `aws.sh teardown STATE_FILE` removes it later. Instances get no inbound access, no key pair and no instance profile, and only files of an output directory that matches its `SHA256SUMS` are uploaded. These runs create billable resources. `tests/hardware/cloud-service.sh` and `tests/hardware/aws-nitro-enclave.sh` are the validation runs built on the script; see [`tests/hardware/README.md`](tests/hardware/README.md). None of these scripts has been run on AWS.

`scripts/cloud/gcp.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG` does the same on Google Cloud for the services `gcp-tdx` and `gcp-snp`: it uploads `disk.raw.tar.gz` to a storage bucket of the run, creates an image with the guest OS features of `services.json`, launches one Confidential VM instance (`c3-standard-4` for `gcp-tdx`, `n2d-standard-2` on AMD Milan for `gcp-snp`) with the request disk as its second disk, reads the evidence from the serial port, and removes what it created. It also has the commands `register`, `launch` and `teardown`. It refuses to run without `GCP_PROJECT`, `GCP_ZONE` and `TEESTA_CLOUD_CONFIRM=gcp:<project>:<zone>`; resources are labelled and recorded in a state file under `.tools/cloud/`; the instance has no external address, no service account and no access scopes. `tests/hardware/cloud-service.sh gcp-tdx|gcp-snp OUTPUT_DIR` is the validation run. The evidence of both services can be inspected at platform level only, with `teesta attest inspect`. The script has been exercised against a stand-in for the `gcloud` client only; nothing has been run on Google Cloud.

`scripts/cloud/azure.sh run OUTPUT_DIR SERVICE REQUEST_DISK CONSOLE_LOG` does the same on Azure for the services `azure-snp` and `azure-tdx`: it uploads `disk.vhd`, creates a Compute Gallery image version for confidential VMs from it, launches one confidential VM (`Standard_DC2as_v5` for `azure-snp`, `Standard_DC2es_v5` for `azure-tdx`) with the request disk as a data disk, reads the evidence from the serial log of the boot diagnostics, and removes what it created. It also has the commands `register`, `launch` and `teardown`. It refuses to run without `AZURE_SUBSCRIPTION`, `AZURE_LOCATION` and `TEESTA_CLOUD_CONFIRM=azure:<subscription>:<location>`; everything of a run lives in one resource group of its own, which the teardown deletes as a whole; the VM has no public address, no inbound rule, no managed identity and no login. `tests/hardware/cloud-service.sh azure-snp|azure-tdx OUTPUT_DIR` is the validation run; its result file lists the measurements that were not compared, which names the paravisor. The script has been exercised against a stand-in for the `az` client only; nothing has been run on Azure.

### Limits

- Evidence collection and appraisal exist for the evidence types `sev-snp`, `tdx`, `cca`, `nitro`, `nitrotpm` and `azure-vtpm`. No evidence of any type has been collected on TEE hardware or on a cloud service. `teesta launch` exists for `sev-snp` and `tdx` only; `teesta emulate` exists for `sev-snp` and `tdx` and, as a boot test of the disk, for `cvm`.
- Nothing has run on Azure: no VM, no script. The Azure collector was tested against in-memory stand-ins for the virtual TPM and the metadata service; the appraiser with evidence built from private test chains and keys, and its parsers also with recorded samples of real paravisor reports and TPM quotes from a public repository. No genuine Azure evidence has passed end to end.
- A verdict for Azure evidence compares the measurement of Microsoft's paravisor with nothing unless the verifier supplies a reference for `PARAVISOR`. Without one, it proves that a genuine AMD or Intel TEE holds the key that signed the PCR values, not that the TEE runs Microsoft's paravisor.
- `azure-tdx`: the TD quote needs the instance metadata service, and the `cvm` image brings up no network. With the image as it is built, evidence collection on an Azure TDX instance fails with a message that says so. `azure-snp` needs no network in the guest.
- Whether an Azure confidential VM boots the `cvm` disk at all is unconfirmed: the image uses the distribution's generic kernel behind the paravisor, an unsigned unified kernel image with Secure Boot off, and the Hyper-V storage driver loaded as a module. Whether `PCR11` then holds the computed value is decided by a first run.
- Nothing has run in a TDX guest, on a TDX host or on Google Cloud. The TDX collector was tested against an in-memory stand-in for the kernel interface; the appraiser with quotes signed by private test chains, with constructed collateral, and, for the chain and signature checks only, with a genuine sample quote against Intel's pinned root.
- No genuine quote has passed the TCB status evaluation in TEESTA's tests: the sample quote passes chain and signatures and then finds no matching TCB level in Intel's current collateral. Whether a current platform is rated up to date through TEESTA is decided by the first hardware run. Only an up-to-date rating passes; there is no option to accept another rating.
- The recorded `MRTD`, `RTMR1` and `RTMR2` of a `tdx` build have not been compared with a quote from hardware.
- The Google Cloud script has been exercised only against a stand-in for the `gcloud` client.
- Nothing has been run on AWS: no enclave, no EC2 instance, no script. The enclave and NitroTPM collectors were tested against in-memory stand-ins for the security module and the TPM. The appraiser was tested with documents signed by a private test chain, and its chain and signature check also with two genuine enclave documents from a public repository against the pinned AWS root. The way the document is requested from the NitroTPM follows the source of AWS's own tool and has not been exercised against a real NitroTPM.
- `nitro-emu` was built with the guest tool, and PCR0 to PCR2 were computed for it; the emulator run needs the vsock loopback module on the host and was not done. A `nitro-emu` verdict needs `--allow-unsigned` and proves nothing about origin.
- No `cvm` image has been run on a cloud service. That an EC2 instance boots the `cvm` disk, finds the request volume and reports `PCR4` and `PCR12` as the build computed them is unconfirmed until a first run; see [Cloud confidential VMs](#-cloud-confidential-vms).
- A guest outside a TEE, for example under plain QEMU, reports that no TEE interface is usable and still runs its payload.
- The SEV-SNP path has been tested with test certificate chains, a fake guest device and `teesta emulate`, not on SEV-SNP hardware.
- CCA collection and the `REQUEST_DISK` path have not been run in a realm; the appraiser was tested with generated tokens, with the platform token of the pinned TF-A and with realm tokens of both profiles that the pinned firmware can state. No hardware-rooted CCA verdict is possible with TEESTA.

See the [runtime attestation guide](https://teesta.io/guides/runtime-attestation/) and [What is attested where](https://teesta.io/reference/attestation-overview/).

## 💽 Cloud confidential VMs

The `cvm` target builds one portable confidential-VM disk image for the VM-type services of AWS, Google Cloud and Azure. The guest runs entirely from the initramfs inside a unified kernel image, so the disk has one partition: an EFI system partition with the unified kernel image as `EFI/BOOT/BOOTX64.EFI`.

```sh
teesta build cvm
teesta build cvm --service aws-ec2 --service azure-snp
```

Without `--service`, the build covers every service; `teesta list` prints them as `services: aws-ec2 aws-snp gcp-tdx gcp-snp azure-snp azure-tdx`. An unknown service, a service given twice, `--service` on a target without services, and `--service` together with `--setting services=...` are usage errors (exit 2). The guest tool rules are those of `sev-snp`; without a payload the image only runs the guest tool.

The output holds `disk.raw` (1 GiB, sparse; AWS takes it as it is), `disk.vhd` (a fixed-size VHD for Azure, written when an Azure service is selected), `disk.raw.tar.gz` (for Google Cloud, written when a Google Cloud service is selected), `guest.efi`, `vmlinuz`, `initrd.cpio.gz`, `cmdline.txt`, `firmware.fd` and `launch.json` (for the local boot test only; the firmware is part of no measurement) and `services.json`, plus `manifest.json`, `measurements.json`, `SHA256SUMS` and `provenance.json`. The same inputs give byte-identical disk files, and one signed provenance statement covers the disk, every format and the measurements of every service.

`services.json` states for each selected service the evidence type, for an Azure service the TEE of its hardware report (`hardware`), the image link, the names of its measurements, who a verdict depends on, the disk file to register and the registration parameters. The image link says what ties the image to the evidence of the service:

| Service | Runs on | Evidence | Image link | Measurements | Depends on |
|---|---|---|---|---|---|
| `aws-ec2` | Amazon EC2 instance attestation (NitroTPM) | `nitrotpm` | `measured` | `aws-ec2.PCR4`, `aws-ec2.PCR12` | AWS Nitro |
| `aws-snp` | Amazon EC2 with AMD SEV-SNP | `sev-snp` | `none` | `aws-snp.MEASUREMENT` (not computed) | AMD, AWS firmware |
| `gcp-tdx` | Google Cloud with Intel TDX | `tdx` | `none` | `gcp-tdx.MRTD`, `gcp-tdx.RTMR1`, `gcp-tdx.RTMR2` (not computed) | Intel, Google firmware |
| `gcp-snp` | Google Cloud with AMD SEV-SNP | `sev-snp` | `none` | `gcp-snp.MEASUREMENT` (not computed) | AMD, Google firmware |
| `azure-snp`, `azure-tdx` | Azure confidential VMs | `azure-vtpm` | `via-vtpm` | `azure-snp.PCR11`, `azure-tdx.PCR11`; `azure-snp.PARAVISOR`, `azure-tdx.PARAVISOR` (not computed) | AMD or Intel, Microsoft paravisor |

A cloud VM is started by the provider's hypervisor with the provider's firmware and boots from a disk, so the hardware report (the SEV-SNP launch measurement, the TDX `MRTD`) describes that firmware, not the disk. What boots after the firmware is recorded in a TPM on AWS (NitroTPM, whose document AWS signs) and on Azure (a virtual TPM inside the guest's own TEE, in Microsoft's paravisor, whose key the hardware report binds), and in the RTMRs of the TD quote on Google Cloud. For SEV-SNP on AWS and Google Cloud nothing in the report covers the image.

`teesta verify <dir> --service NAME --evidence FILE --nonce HEX ...` accepts only the evidence type of that service and compares only its measurements; the verdict states the service, its image link and what it depends on. For `aws-ec2` it checks the attestation document of the NitroTPM against the pinned AWS root and compares `aws-ec2.PCR4` and `aws-ec2.PCR12`. For `azure-snp` and `azure-tdx` it checks the hardware report against AMD's or Intel's pinned root, the binding of the key of the virtual TPM and the quote, and compares `PCR11`; the measurement of the paravisor is compared only with `--reference azure-snp.PARAVISOR=HEX` or `--reference azure-tdx.PARAVISOR=HEX`, see [Azure confidential VMs](#azure-confidential-vms). For a service whose image link is `none`, which is `aws-snp`, `gcp-snp` and `gcp-tdx`, it fails with the link `image-link` and points to `teesta attest inspect`, which appraises the SEV-SNP report or the TD quote at platform level. For an output with service profiles, `--evidence` without `--service` is a usage error that lists the services. `--reference NAME=HEX` takes the full name, such as `azure-snp.PARAVISOR`.

So of the six services, `aws-ec2`, `azure-snp` and `azure-tdx` can be verified at image level with `teesta verify --service`, the Azure ones without a check of the paravisor unless a reference is supplied; `aws-snp`, `gcp-snp` and `gcp-tdx` can be inspected at platform level with `teesta attest inspect`. Every evidence type that a service names has a collector and an appraiser.

Name the evidence type of the service in the request, because an EC2 instance with AMD SEV-SNP also has a NitroTPM: `teesta attest request --tee nitrotpm` for `aws-ec2`, `--tee sev-snp` for `aws-snp` and `gcp-snp`, `--tee tdx` for `gcp-tdx`, `--tee azure-vtpm` for `azure-snp` and `azure-tdx`.

`teesta emulate cvm` is a local boot test: it boots `disk.raw` under QEMU through the UEFI firmware of the output, outside a TEE. The evidence is an SEV-SNP report signed by the test-only chain that states a launch digest of zeros, because no service measures this boot; the command prints a `teesta attest inspect` command for it instead of a `teesta verify` command. `teesta launch cvm` refuses the output.

Limits:

- No `cvm` image has been registered or run on AWS, Google Cloud or Azure. That the services boot this disk, that the guest finds a request disk there, that the firmware extends the registers as computed, and the registration parameters in `services.json` come from the providers' documentation and tools, not from a run.
- Of the six services, `teesta verify --service` can pass for `aws-ec2`, `azure-snp` and `azure-tdx`, and no instance of a service has been run: that an EC2 instance boots the disk, finds the request volume and reports `PCR4` and `PCR12` as the build computed them is unconfirmed until a first run, and so is every step on Azure.
- Nothing has run on Azure. Whether an Azure confidential VM boots the disk at all is unconfirmed: the image uses the distribution's generic kernel behind the paravisor, an unsigned unified kernel image with Secure Boot off, and the Hyper-V storage driver loaded as a module. Whether `PCR11` then holds the computed value is decided by a first run. On `azure-tdx`, evidence collection fails with the image as it is built, because the TD quote needs the instance metadata service and the image brings up no network.
- A verdict for `azure-snp` or `azure-tdx` compares the measurement of Microsoft's paravisor with nothing unless the verifier supplies a reference; see [Azure confidential VMs](#azure-confidential-vms). TEESTA has no reference value for the paravisor.
- The values of `aws-ec2` can also be used with AWS's own tools, for example in an AWS KMS key policy condition on `PCR4` and `PCR12` for EC2 instance attestation.
- On `aws-snp` and `gcp-snp` the guest tool collects an SEV-SNP report through the kernel's interface. `teesta attest inspect` can appraise it at platform level; nothing appraises it at image level.
- On `gcp-tdx` the guest tool collects a TD quote. `teesta attest inspect` can appraise it at platform level (Intel chain, signatures, TCB status, freshness). Its image link is `none`: `gcp-tdx.MRTD` describes Google's firmware, and `gcp-tdx.RTMR1` and `gcp-tdx.RTMR2` are not computed, because the event log of Google's firmware for a boot from disk has not been reproduced. `teesta verify --service gcp-tdx` therefore fails at `image-link`.
- The CLI registers no image and launches no instance; the output is files. Register `disk.raw`, `disk.vhd` or `disk.raw.tar.gz` and launch an instance with the provider's own tools and the parameters of `services.json`; attach a request disk from `teesta attest request` as a second volume and read the evidence from the serial console of the instance. For `aws-ec2` and `aws-snp`, the repository script `scripts/cloud/aws.sh` does this, for `gcp-tdx` and `gcp-snp` the script `scripts/cloud/gcp.sh`, and for `azure-snp` and `azure-tdx` the script `scripts/cloud/azure.sh`; see [Scripts that run images on AWS, Google Cloud and Azure](#scripts-that-run-images-on-aws-google-cloud-and-azure). None of them has been run on a cloud service.
- The unified kernel image is not signed for UEFI Secure Boot.

See the [cvm reference](https://teesta.io/reference/cvm/) and [What is attested where](https://teesta.io/reference/attestation-overview/).

## 🏗️ Build

```sh
make tools
make list
make builder TARGET=tdx
make build TARGET=tdx
make build TARGET=tdx PAYLOAD=/path/to/payload-dir
make build TARGET=nitro PAYLOAD_KIND=image PAYLOAD=registry.example/app:1.0
make build TARGET=trusty-qemu PAYLOAD=/path/to/applet-checkout SETTINGS='{trusty_app_name="my_ta"}'
make build TARGET=cvm
make build TARGET=cvm SETTINGS='{ services = "aws-ec2" }'
```

`make build TARGET=cvm` builds for every service of the target; the setting `services` selects some of them.

`make tools` fetches the local Packer binary and prints its version. `make builder` builds the builder image of the target's family (or of `FAMILY=<family>`); `FEATURES='{feature_tdx_measure="false"}'` passes feature switches to its `builder.sh`. `make build` runs the family's pipeline for the target; for the targets that package the guest tool it first cross-builds the CLI for the guest architecture as `.tools/guest-tool/teesta-linux-<arch>`, unless `GUEST_TOOL=/path/to/binary` is given. `PAYLOAD` is optional for these targets. `make guest-tool` builds the guest tool only. `make distclean` removes generated output, the local Packer binary, and local Packer configuration/plugin data.

The Makefile remains the concise local-development and repository-maintainer workflow; it is not needed by consuming projects that use the `teesta` binary.

Variables of `make build`:

- `PAYLOAD`, `PAYLOAD_KIND`: override the target's `payload_source` and `payload_kind` (`dir`, `image` or `binary`).
- `GUEST_TOOL`: a statically linked Linux `teesta` binary to package as the guest tool instead of a build from the checkout. `GUEST_TOOL_DIR` (default `.tools/guest-tool`), `GO` and `VERSION` control that build.
- `SETTINGS='{name="value"}'`: override entries of the target's `settings` map; each entry reaches the pipeline as the environment variable `NAME`.
- `MOUNTS='{name="/host/path"}'`: mount extra host paths read-only; each is exported to the pipeline as `NAME=/workspace/mounts/name` (for example `extra_crates_dir`, `signing_keys_dir`, `firmware`, `parent_config_dir`).
- `CACHE_VOLUME`, `CACHE_PATH`: the named volume or host directory used as the source cache.
- `PRIVILEGED=true`, `DEVICES='["/dev/kvm"]'`: explicit Docker build-container privileges and device mappings when required by a local pipeline.

The Makefile writes output to `output/<target>/` with the target artifacts, `SHA256SUMS`, `manifest.json` and `measurements.json`; it does not create provenance or cosign bundles. Run `teesta sign output/<target>` to create and attest provenance for an existing Makefile build. A `teesta build` also writes `provenance.json`; `--verify-payload` adds `payload.sigstore.json`, while `--sign` adds `SHA256SUMS.sigstore.json` and `provenance.sigstore.json` using upstream cosign. `SHA256SUMS` covers the artifacts, manifest, measurements and copied payload bundle when present; it does not include the provenance statement or signature bundles. Family-specific signing keys remain in the temporary build workspace and are never copied to output. Files are chowned back to the invoking UID/GID.

## 📏 Measurements

`measurements.json` records what a verifier is expected to see. Every entry is either `"status": "computed"` with a value, algorithm and method, or `"status": "not-computed"` with a reason; the pipeline never substitutes a placeholder for a value it cannot compute.

- `nitro`: PCR0, PCR1, PCR2 as printed by `nitro-cli build-enclave`; PCR8 is zero for an unsigned EIF. Every image carries the guest tool, so the values depend on the `teesta` binary that was packaged. `teesta verify --evidence` compares them with the attestation document of an enclave.
- `tdx`: MRTD is computed from the TDVF metadata of the firmware binary (`settings.firmware`, the builder's OVMF by default) and is only valid for a host that launches the TD with that firmware. RTMR1 and RTMR2 are computed by `tdx-measure` for QEMU direct kernel boot of `vmlinuz`, `initrd.cpio.gz` and `cmdline.txt` with more than 2.75 GiB of guest memory, when the tool is in the builder; they do not describe booting `guest.efi` from a disk. RTMR0 depends on the TD configuration of the host and is not computed. The SHA-384 digests of the kernel, initramfs, command line and unified kernel image are recorded as well. The output carries the firmware as `firmware.fd` and the launch parameters as `launch.json`, whose `minMemoryMiB` is the least guest memory for which RTMR1 and RTMR2 hold. The initramfs contains the guest tool and the kernel modules `tsm` and `tdx-guest`, so RTMR1 and RTMR2 depend on the `teesta` binary that was packaged. `teesta verify --evidence` compares MRTD, RTMR1 and RTMR2 with a TD quote, and RTMR0 only with `--reference RTMR0=HEX`.
- `sev`: the SNP launch digest `LAUNCH_DIGEST` from `sev-snp-measure` for the given firmware, vCPU count and vCPU type with kernel hashes, when the tool is in the builder, and the SHA-256 digests of the kernel, initramfs and command line. The output carries the firmware as `firmware.fd` and the launch parameters as `launch.json`. The initramfs contains the guest tool, so the digest depends on the `teesta` binary that was packaged.
- `cvm`: one set of measurements per selected service, named `<service>.<register>`. `aws-ec2.PCR4` and `aws-ec2.PCR12` (SHA-384) are computed by AWS's `nitro-tpm-pcr-compute` from `guest.efi`; `PCR12` is all zeros for this image. `azure-snp.PCR11` and `azure-tdx.PCR11` (SHA-256) are the value that the stub of the unified kernel image extends into PCR 11 for its sections, before any boot phase; they are computed from the sections of `guest.efi`, checked against `systemd-measure` during the build, and equal. `azure-snp.PARAVISOR` and `azure-tdx.PARAVISOR` are not computed: the measurement of the hardware report on Azure is that of Microsoft's paravisor, and the build has no reference value for it. `aws-snp.MEASUREMENT`, `gcp-snp.MEASUREMENT` and `gcp-tdx.MRTD` describe the provider's firmware and are not computed; `gcp-tdx.RTMR1` and `gcp-tdx.RTMR2` are not computed, because the event log of Google's firmware for a boot from disk has not been reproduced offline.
- `cca`: the realm initial measurement `RIM` depends on the layout kvmtool generates at launch and is not computed; the digests of the realm kernel, initramfs and command line are recorded. `teesta verify --evidence` compares the `RIM` of a CCA token only with a value from `--reference RIM=HEX`.
- `trusty`: the SHA-256 digests of the packaged images.

The offline values are expected values; they have not been compared with evidence from TDX, SEV-SNP or CCA hardware, with the evidence of a Nitro Enclave, or with the evidence of a cloud service. `teesta verify --evidence` compares them with the report of a running AMD SEV-SNP guest, the quote of an Intel TDX guest, the token of an Arm CCA realm, the attestation document of a Nitro Enclave, for the `aws-ec2` service of `cvm` the attestation document of a NitroTPM, or for the Azure services of `cvm` the quote of the virtual TPM of an Azure confidential VM; see [Runtime attestation](#-runtime-attestation).

## 🧬 Families

- `trusty`: syncs the Trusty manifest with `repo`, copies the vendored and first-party crates that the applet names in its settings into the tree, optionally fetches one extra crate from a pinned Git commit, registers the app (built-in or loadable), builds with Trusty's `build.py`, and packages the requested artifacts. Registration changes are reverted on success and failure so a shared cache can be used for multiple targets. A cache initialized for a different manifest URL or branch is rejected rather than silently reused. The built-in targets name no app: every build sets `trusty_app_name`, and the other applet settings are listed in [`extensions/README.md`](extensions/README.md#trusty). `make run-qemu` runs the generated QEMU runner of the `trusty-qemu` target inside the builder.
- `nitro`: resolves the payload to a container image (an image reference, a directory with a `Dockerfile`, or a binary wrapped in a scratch image) and builds the EIF with `nitro-cli` against the host's Docker daemon. Every image carries the guest tool at `/teesta/teesta`, recorded as the input `guest-tool`. Without a payload the image is the guest tool alone, and its command is `/teesta/teesta attest evidence --vsock 3:9100 --wait 60s` (settings `attest_vsock_port` and `request_wait`); with a payload the tool is added to the payload's image and the command stays the payload's. With `nitro_emu = "true"` the output also carries `run-emu.sh` and `emulator.Dockerfile`; `run-emu.sh` forwards the enclave's vsock connections to its parent to the host, where `teesta attest request --serve-vsock 9100` listens.
- `tdx`, `sev`: stage the payload, if there is one, into an initramfs next to a static busybox, the guest tool and a generated `/init`, take the kernel of the builder image (or `GUEST_KERNEL`), and write the direct-boot files and, for `image_format = "uki"`, a unified kernel image built with `ukify`. The `/init` mounts the pseudo filesystems, loads the kernel modules named in `guest_modules` (`tsm,sev-guest` for `sev-snp`, `tsm,tdx-guest` for `tdx`), runs the guest tool, starts the payload and powers off. Both targets write the firmware that their measurement was computed with as `firmware.fd` and their launch parameters as `launch.json`; for `tdx`, the settings `tdx_vcpus` (default `1`) and `tdx_min_memory_mib` (default `2817`) set the vCPU count and `minMemoryMiB`. The `tee-builder-sev` and `tee-builder-tdx` images (tag `24.04-2`) contain the kernel's extra modules and `zstd`; a build that stops with `kernel module tsm is not installed under /lib/modules/<version>; rebuild the builder image of this family` needs the image rebuilt once with `teesta builder sev-snp` or `teesta builder tdx` (`make builder TARGET=sev-snp` or `make builder TARGET=tdx`).
- `cvm`: stages the payload, if there is one, into the same kind of initramfs, builds the unified kernel image `guest.efi`, writes `disk.raw` with one EFI system partition that holds it as `EFI/BOOT/BOOTX64.EFI`, and writes the disk formats and the measurements of the selected services and `services.json`. The guest loads `tsm`, `sev-guest`, `tdx-guest`, `nvme` and `hv_storvsc` and the modules that these depend on; a module whose device the machine does not have is not loaded, and the console then has a line such as `tee-guest: tdx-guest.ko not loaded: No such device`. The guest tool waits up to `request_wait` (`10s`) for a request disk. The `tee-builder-cvm` image contains the disk tools, the kernel's extra modules, `systemd-measure` and AWS's `nitro-tpm-pcr-compute`; the builder feature `feature_nitro_tpm_pcr_compute=false` leaves the last one out, and the two `aws-ec2` values are then recorded as not computed.
- `cca`: builds TF-RMM, EDK2, TF-A, Linux and kvmtool at pinned commits following Linaro's CCA-on-QEMU reference, and nests the realm initramfs with the guest tool and the payload in the host initramfs. The realm has a tap link to the CCA host only; the console is its interface. `run-emu.sh` boots the stack under QEMU and passes a request disk from `REQUEST_DISK=FILE` on to the realm.

## ✅ Local checks

```sh
make validate
make lint
make smoke
	go test ./...
```

`make e2e` starts a local, ephemeral private Sigstore test stack and runs two real signed `sev-snp` builds, one without a payload and one with a signed binary payload, plus positive and negative chain verification. It requires Docker Compose and network access to fetch the pinned Sigstore scaffolding sources and build their service images; it does not write to public staging or production logs. See [`deploy/sigstore/README.md`](deploy/sigstore/README.md).

`make e2e-attest` uses the same private stack for runtime attestation. It builds and signs two `sev-snp` images, one without a payload and one with a binary payload, boots them with `teesta emulate`, and verifies the evidence from the console log and from the evidence file. It checks these rejections: no emulation root, replayed evidence, another key hash, a modified report, the root of another emulator, a modified image, `teesta launch` on a host without SEV-SNP, and the evidence of one build against the other. It also checks that a guest without a request disk prints no evidence. It builds and signs a `tdx` image, boots it with `teesta emulate`, and verifies the quote from the console against the signed build (`MRTD`, `RTMR1` and `RTMR2` match, `RTMR0` is not compared); for that image it checks these rejections: no emulation root, a replayed quote, the root of the SEV-SNP emulator, a reference for `RTMR0`, a modified quote, SEV-SNP evidence for the `tdx` image and TDX evidence for the `sev-snp` image, and `teesta launch` on a host without TDX. It then builds `cvm` twice in the real builder, compares the two builds, checks the disk layout, the VHD against the raw disk with `qemu-img`, the tar archive and the computed measurements, boots the disk with `teesta emulate`, inspects the evidence, and builds for one service. It needs Docker with Compose, QEMU for x86-64, `qemu-img`, Go, `jq`, `python3` and network access. Its evidence is signed by test-only chains; nothing in it is rooted in hardware, and it runs no image on a cloud service.

[`tests/hardware/`](tests/hardware/README.md) holds the validation runs where evidence is rooted in hardware: `snp-host.sh` for an AMD SEV-SNP host, `tdx-host.sh` for an Intel TDX host, `cloud-service.sh` for the six services of `cvm`, and `aws-nitro-enclave.sh` for the `nitro` target. None has been run, and their results are not tracked in Git.

`make lint` needs `shellcheck`; `SHELLCHECK='docker run --rm -v $(CURDIR):/mnt:ro -w /mnt koalaman/shellcheck:stable'` uses a container instead. The smoke test uses the fixtures under `tests/fixtures/` (a small Trusty tree, fake `docker`, `nitro-cli`, `tdx-measure` and `sev-snp-measure` commands, a synthetic TDVF) and needs `make`, `git`, `python3`, `cpio` and `gzip` but no network, Docker or Packer; it uses `zstd` when it is installed. It verifies the contract of every `extensions/*/targets/*.pkrvars.hcl`, the guest tool and kernel module wiring, builds without a payload, stage hook ordering, guest overlays and init snippets, ejection, each family's staging and packaging, the consistency of `manifest.json`, `measurements.json` and `SHA256SUMS`, the not-computed paths, and that bad payloads are refused. It also covers the `cvm` pipeline with stand-in disk tools: the disk formats, `services.json`, the measurement names, rebuild identity, one-service builds and refusals. Where `sgdisk`, `mkfs.vfat` and `mtools` are installed it checks the real disk layout as well. `tests/check-disk.py DISK UKI` checks the layout of a disk without mounting it.

The smoke test also runs `scripts/cloud/aws.sh` and the two cloud validation runs against stand-ins for the AWS client and for `teesta`: the confirmation guard, the registration parameters, the run with a request volume, console polling, the teardown order, a resource that cannot be removed, the separate `register`, `launch` and `teardown` steps, and the enclave run including debug mode. It covers the TDX modules, the firmware and `launch.json` of the `tdx` pipeline, and runs `scripts/cloud/gcp.sh` and the cloud validation run for `gcp-tdx` and `gcp-snp` against a stand-in for the `gcloud` client. It also runs `scripts/cloud/azure.sh` and the cloud validation run for `azure-snp` and `azure-tdx` against a stand-in for the `az` client. No test makes a call to AWS, to Google Cloud or to Azure.

## 📄 License

MIT License, see [`LICENSE`](LICENSE). Copyright (c) 2026 Michael J Feher.
