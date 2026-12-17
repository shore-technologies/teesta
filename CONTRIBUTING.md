# Contributing

Thanks for helping improve TEESTA. Contributions should keep the shared image-build pipeline reproducible and make target-specific behavior explicit.

## Development setup

Install the prerequisites listed in the [README](README.md#-prerequisites), including Docker, Make, and the tools needed by the checks. Then use:

```sh
make tools
make list
CGO_ENABLED=0 go build -o .tools/teesta ./cmd/teesta
.tools/teesta list
```

Go 1.26 or later is required to build the CLI and run its Go tests. Build with `CGO_ENABLED=0`: only a statically linked Linux binary can package itself as the guest tool of the images it builds with `teesta build <target>`; any other build needs a static Linux binary from `--guest-tool PATH`. `make build TARGET=<target>` cross-builds the guest tool into `.tools/guest-tool/` unless `GUEST_TOOL=/path/to/binary` is given. The terminal startup animation uses Charm's Bubble Tea v2, Lip Gloss v2, and Harmonica packages.

`make tools` fetches the pinned local Packer binary. A full build also needs network access and can require substantial disk space; see the README before building Trusty or CCA images.

## Checks

Before opening a pull request, run the checks relevant to your change:

```sh
make validate
make lint
make smoke
go test ./...
```

The smoke test does not require Docker, Packer, or network access; it uses `zstd` when it is installed. It also covers the `cvm` pipeline with stand-in disk tools (formats, `services.json`, measurement names, rebuild identity, one-service builds, refusals); where `sgdisk`, `mkfs.vfat` and `mtools` are installed it also checks the real disk layout. `tests/check-disk.py DISK UKI` checks the layout of a `cvm` disk without mounting it. `make lint` requires ShellCheck (or the Docker-based `SHELLCHECK` alternative documented in the README). For a new target, also validate its variable file and exercise a representative build when practical. `make e2e` starts the pinned upstream Sigstore private test stack and builds, signs and verifies two `sev-snp` images, one without a payload and one with a signed binary payload, followed by negative verification cases; it requires Docker Compose and network access, and does not write to public logs. See [`deploy/sigstore/README.md`](deploy/sigstore/README.md).

The smoke test also runs the AWS script `scripts/cloud/aws.sh` and the two cloud validation runs against stand-ins for the AWS client and for `teesta`: the confirmation guard, the registration parameters, the run with a request volume, console polling, the teardown order, a resource that cannot be removed, the separate `register`, `launch` and `teardown` steps, and the enclave run including debug mode. It covers the TDX modules, the firmware and `launch.json` of the `tdx` pipeline, and runs the Google Cloud script `scripts/cloud/gcp.sh` and the cloud validation run for `gcp-tdx` and `gcp-snp` against a stand-in for the `gcloud` client. It also runs the Azure script `scripts/cloud/azure.sh` and the cloud validation run for `azure-snp` and `azure-tdx` against a stand-in for the `az` client. No test makes a call to AWS, to Google Cloud or to Azure.

`make e2e-attest` tests runtime attestation against the same private stack: it builds and signs two `sev-snp` images, one without a payload and one with a binary payload, boots them with `teesta emulate`, verifies the evidence from the console log and from the evidence file, and checks that evidence without an emulation root, replayed evidence, another key hash, a modified report, the root of another emulator, a modified image, `teesta launch` on a host without SEV-SNP and the evidence of one build against the other are rejected, and that a guest without a request disk prints no evidence. It also builds and signs a `tdx` image, boots it with `teesta emulate`, verifies the quote from the console against the signed build (`MRTD`, `RTMR1` and `RTMR2` match, `RTMR0` is not compared), and checks that a quote without an emulation root, a replayed quote, the root of the SEV-SNP emulator, a reference for `RTMR0`, a modified quote, SEV-SNP evidence for the `tdx` image, TDX evidence for the `sev-snp` image and `teesta launch` on a host without TDX are rejected. It also builds `cvm` twice in the real builder, compares the two builds, checks the disk layout, the VHD against the raw disk with `qemu-img`, the tar archive and the computed measurements, boots the disk with `teesta emulate`, inspects the evidence, and builds for one service. It needs Docker with Compose, QEMU for x86-64, `qemu-img`, Go, `jq`, `python3` and network access. The reports and quotes are signed by the emulator's test-only chains; nothing in this check is rooted in hardware, and no `cvm` image is run on a cloud service.

The validation runs where evidence is rooted in hardware are in [`tests/hardware/`](tests/hardware/README.md): `snp-host.sh` for an AMD SEV-SNP host, `tdx-host.sh` for an Intel TDX host, `cloud-service.sh` for the six services of `cvm`, and `aws-nitro-enclave.sh` for the `nitro` target. The AWS runs use `scripts/cloud/aws.sh`, which creates billable resources and refuses to run without `AWS_PROFILE`, `AWS_REGION` and `TEESTA_CLOUD_CONFIRM=aws:<profile>:<region>`. The Google Cloud runs use `scripts/cloud/gcp.sh`, which creates billable resources and refuses to run without `GCP_PROJECT`, `GCP_ZONE` and `TEESTA_CLOUD_CONFIRM=gcp:<project>:<zone>`. The Azure runs use `scripts/cloud/azure.sh`, which creates billable resources and refuses to run without `AZURE_SUBSCRIPTION`, `AZURE_LOCATION` and `TEESTA_CLOUD_CONFIRM=azure:<subscription>:<location>`. These runs are not part of the automated tests, none has been run, on an SEV-SNP host, on a TDX host, on AWS, on Google Cloud or on Azure, and their results are not tracked in Git.

A `sev-snp` build takes the kernel modules of the guest from the `tee-builder-sev` image. If a build stops with `kernel module tsm is not installed under /lib/modules/<version>; rebuild the builder image of this family`, rebuild the image once with `make builder TARGET=sev-snp` or `teesta builder sev-snp`.

The CLI embeds `packer/`, `extensions/`, `scripts/`, and `examples/` from the repository root in `embed.go`. Changes under those directories are included in newly built CLI binaries; Packer and cosign remain upstream tools downloaded at runtime with checksum verification rather than bundled. Add or update tests for CLI behavior, and use `--pipeline-dir` to exercise an exported or customized pipeline when needed.

To update the pinned Packer, change `PACKER_VERSION`, `ciutil.DefaultPackerVersion`, and the checksum pins in `scripts/tools/fetch-packer.sh` and `internal/ciutil/packer.go`. For cosign, update `ciutil.DefaultCosignVersion` and its verified pins in `internal/ciutil/cosign.go`.

## Continuous integration and releases

`.github/workflows/ci.yml` runs `go vet ./...` and `make test` on pushes to `main`, then runs `make e2e`, the full image and provenance chain against a private ephemeral Sigstore stack. Its job `emulated-attestation` runs `make e2e-attest` after the tests. Its separate staging job is manual-only: it builds the demo image, a `sev-snp` image without a payload, and signs it on the Sigstore staging instance; the staging log is public and the workflow never uses it for production releases. `.github/workflows/release.yml` runs on `v*` tags: it builds and signs the release binaries and checksums, then builds, signs and attaches the demo image, which only carries the released `teesta-linux-amd64` as its guest tool. A signed build makes two public production log entries, one for `SHA256SUMS` and one for the SLSA provenance statement. Do not include secrets in signed inputs. For local private testing, use `make e2e` and `make e2e-attest`; use `--sigstore-instance staging` only for non-sensitive experiments.

## Documentation

The documentation site for `teesta.io` is an Astro Starlight project in `docs/`; [`docs/README.md`](docs/README.md) describes how to run it and how to regenerate the terminal renders from their tape files. When behavior changes, update the matching page under `docs/src/content/docs/` and build the site:

```sh
cd docs
npm install
npm run build
```

## Adding a target or family

- For a target, add `extensions/<family>/targets/<name>.pkrvars.hcl` and follow the target contract in [`extensions/README.md`](extensions/README.md#target-variables).
- For a new family or replacement pipeline, provide a family extension and test it with `--extension DIR`; for a full change to the embedded pipeline, use `teesta eject` and `--pipeline-dir`.
- For image customizations that do not need a new pipeline, use an add-on extension (`builder.sh`, `rootfs/`, `init.sh`, or ordered `stages/`); see [`extensions/README.md`](extensions/README.md#add-on-extensions).
- Keep target-specific choices in target data rather than copying the shared pipeline. Declare the exact artifacts and measurements, and document how to use the result.
- Keep credentials and private signing material out of the repository, build output, and test fixtures. Use public or synthetic test data where possible.

## Pull requests

Keep changes focused and explain the user-visible or operational reason for them. Include the affected targets/families, validation performed and any checks not run; update relevant documentation and tests with behavior changes. For security-sensitive changes, describe the threat or trust assumptions without publishing secrets or exploitable details in a public pull request; see [SECURITY.md](SECURITY.md).