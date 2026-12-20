# Contributing

Thanks for helping improve TEESTA. Contributions should keep the shared image-build pipeline reproducible and make target-specific behavior explicit.

## 🧰 Development setup

You need Docker, Make, Go 1.26 or later, [Packer](https://developer.hashicorp.com/packer/install) 1.x, [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.x and network access. Neither the Makefile nor `teesta` downloads Packer or cosign: both run the ones on your `PATH` and stop with a message when one is missing. Then use:

```sh
make tools
make list
CGO_ENABLED=0 go build -o .tools/teesta ./cmd/teesta
.tools/teesta list
```

Go 1.26 or later is required to build the CLI and run its Go tests. The terminal startup animation uses Charm's Bubble Tea v2, Lip Gloss v2, and Harmonica packages.

A CLI that you build keeps its working files where a released one does: in `teesta` of your cache directory (`~/.cache/teesta` on Linux, `~/Library/Caches/teesta` on macOS), which every checkout and project shares. `TEESTA_CACHE_DIR=DIR` names another directory, for an experiment that must not touch it. The directory `.tools/` of the repository is not that directory: it holds the lint tools of `make check-tools` and the state of the private Sigstore stack.

`make tools` prints the version of the Packer that the Makefile runs; `PACKER=/path/to/packer` names another one. A full build also needs network access and can require substantial disk space: Trusty, CCA and OP-TEE builds are long and keep their sources and build results in the Docker volumes `tee-trusty-source`, `tee-cca-cache` and `tee-optee-cache`.

## 🔨 Building with Make

The Makefile is the workflow of this repository. Projects that use the release binary need neither a checkout nor Make.

```sh
make builder TARGET=sev-snp
make build TARGET=sev-snp PAYLOAD=/path/to/payload
```

`make builder` builds the builder image of a target and tags it `tee-builder-<target>:latest`, which `make build` runs in. The CLI does not use that tag: `teesta build` pulls the published builder image of its version, or builds one under a tag that follows its inputs, and `teesta build <target>` without a payload only prepares it. A development build of the CLI has no published image; `--builder-image tee-builder-<target>:latest` makes it reuse the image of `make builder`. `make list` prints the target names. `make validate` validates `extensions/<target>/builder.pkrvars.hcl` and `extensions/<target>/target.pkrvars.hcl` of every target.

`PAYLOAD` is required for every built-in target: `sev-snp`, `tdx`, `cvm`, `nitro`, `cca`, `trusty` and `optee`.

The `qemu` profile of a target writes the runner `run-qemu.sh` to the output, and `make run-qemu` runs it:

```sh
make build TARGET=sev-snp PAYLOAD=/path/to/payload SETTINGS='{ profiles = "qemu" }'
make run-qemu TARGET=sev-snp QEMU_ARGS='--timeout 600'
```

The runner is a boot test under QEMU: outside a TEE for `sev-snp`, `tdx` and `cvm`, and under QEMU's emulation of the TEE for `nitro`, `cca`, `trusty` and `optee`. See [Run scripts of the qemu profile](extensions/README.md#-run-scripts-of-the-qemu-profile) for what each runner boots and needs.

Builds write to `output/<target>/`. A Makefile build writes no provenance and no cosign bundles; add them with `teesta sign output/<target>`, or build with `teesta build <target> --sign`.

| Variable | Purpose |
|---|---|
| `TARGET` | Target to build. |
| `PAYLOAD`, `PAYLOAD_KIND` | Payload source and kind. |
| `SETTINGS` | Target settings, including the `profiles` selection of a target with profiles, for example `SETTINGS='{ profiles = "aws-ec2" }'` for `cvm`. |
| `MOUNTS`, `CACHE_VOLUME`, `CACHE_PATH` | Read-only mounts and the source cache. |
| `QEMU_ARGS` | Options of `run-qemu.sh` for `make run-qemu`. |
| `PRIVILEGED`, `DEVICES` | Explicit privileges and devices of the build container. |

## 🧪 Checks

Before opening a pull request, run the checks relevant to your change:

```sh
make validate
make check-tools   # once: pinned golangci-lint, govulncheck, actionlint and ShellCheck in .tools/bin
make lint          # ShellCheck, golangci-lint and actionlint
make vuln          # govulncheck on the code that is reachable
make test          # smoke checks, release-plan and installer tests, Go tests
make fuzz          # every fuzz target for FUZZTIME (default 3s)
make cli-reference # regenerate the command reference from the CLI command tree
```

`make test` checks that the generated CLI reference matches the command tree. Run `make cli-reference` after changing commands, descriptions, examples or options. `make lint` and `make vuln` use the pinned tools of `make check-tools` when they are installed, otherwise the tools of the same name on your `PATH`. The fuzz targets cover the parsers of untrusted input: checksum lists, provenance statements, cosign bundles, target files and settings. When a fuzz run finds a failing input, Go writes it under `testdata/fuzz/` of the package; commit it with the fix, so that it runs as a regression test.

No test writes into your cache directory: the Go tests of `cmd/teesta` run with `TEESTA_CACHE_DIR` set to a temporary directory, which `TestMain` sets for the whole package and the command fixture for each test, and `make e2e` keeps the working files of each CLI that it builds under the state directory of the test stack. A new test or script that runs `teesta` does the same.

The smoke test does not require Docker, Packer, or network access; it uses `zstd` when it is installed. It also covers the `cvm` pipeline with stand-in disk tools (formats, `services.json`, measurement names, rebuild identity, one-service builds, refusals); where `sgdisk`, `mkfs.vfat` and `mtools` are installed it also checks the real disk layout. `tests/check-disk.py DISK UKI` checks the layout of a `cvm` disk without mounting it. The smoke test also covers the kernel modules, the firmware and `launch.json` of the `tdx` pipeline. For a new target, also validate its variable file and exercise a representative build when practical.

`make e2e` starts the pinned upstream Sigstore private test stack. It builds a `sev-snp` image with the `qemu` profile from a directory payload and a second image from a signed binary payload, signs both outputs on the private stack and verifies them, and runs negative verification cases. When `qemu-system-x86_64` is installed, it boots the first image through its `run-qemu.sh` and checks that the runner refuses a modified copy of the output. When `swtpm` is installed as well, it builds `cvm` with the profiles `azure-snp` and `qemu`, boots the disk through its runner and asserts that PCR 11 of the software TPM equals the recorded `azure-snp.PCR11`. It then runs the chain of the published builder images against a registry container on this machine: a CLI with a release version prepares a builder image, pushes it, signs it by digest with `teesta sign`, pulls and verifies it in a build, layers the builder script of an add-on on it, and refuses the image when it expects another signer. It requires Docker Compose, Packer and cosign on the `PATH`, and network access, and does not write to public logs. See [`images/sigstore/README.md`](images/sigstore/README.md). The QEMU boots are outside a TEE; no check runs on TEE hardware or on a cloud service.

A `sev-snp` build takes the kernel modules of the guest from its builder image. If a build stops with `kernel module tsm is not installed under /lib/modules/<version>; rebuild the builder image for this target`, rebuild the image once with `make builder TARGET=sev-snp`; for an image that `teesta build` built, remove it with `docker image rm` and build again.

The CLI embeds `images/build`, `images/builder`, `images/scripts` and `extensions/` from the repository root in `embed.go`; `images/sigstore/` is the test stack of `make e2e` and is not embedded. Changes under those directories are included in newly built CLI binaries; Packer and cosign are upstream tools that the CLI runs from the `PATH`; it neither bundles nor downloads them. The guest-banner add-on is a test fixture under `tests/fixtures/extensions/`, not part of the embedded pipeline. Add or update tests for CLI behavior, and use `--pipeline-dir` to exercise an exported or customized pipeline when needed.

`internal/hosttools` finds Docker, Packer and cosign and checks their versions. The workflows and `action.yml` install Packer and cosign with `hashicorp/setup-packer` and `sigstore/cosign-installer`, and the container image copies both from the images of their projects. To move to another Packer or cosign release, change `hosttools.DefaultPackerVersion` or `hosttools.DefaultCosignVersion`, the versions in the workflows, in `action.yml` and on the GitHub Actions page of the site, and the image tags and digests in the `Dockerfile`; a test in `internal/hosttools` fails while they differ. The supported major version follows from the default.

## 🚦 Branches, continuous integration and releases

| Branch | What a push publishes, after the checks pass |
| --- | --- |
| `main` | The rolling prerelease `canary` (version `canary-<commit>`), the container tag `canary`. Signed on the Sigstore staging instance. |
| `release/0.X.0` | The next release candidate of the `0.X` line, `v0.X.Z-rc.N`, as a prerelease. |
| `release/N.0.0` (from 1.0) | The next release candidate of the `N` line, `vN.Y.Z-rc.N`, as a prerelease. |

Work lands on `main` through pull requests. A release line starts by creating its branch from `main`, for example `release/0.1.0`; fixes for a line are merged or cherry-picked to its branch. The next version of a line is the version of the branch while the line has no release, and the patch after its newest release afterwards. `.github/release/plan.sh` holds these rules and `tests/release-plan.sh` tests them.

To publish a release, run the **Release** workflow by hand on the release branch (`gh workflow run release.yml --ref release/0.1.0`). It runs the checks on the head of the branch, creates the tag and publishes the release. Its optional `version` input releases another version of the line than the next one, for example the first release of a new minor version on a `release/N.0.0` branch. Only the newest release of the repository is marked as latest, so a release of an older line does not take that over.

The workflows:

- `ci.yml` runs on every push to `main` and `release/**` and on pull requests. It calls `checks.yml` and, for a push, `publish.yml`. A routine Dependabot update merged to `main` is not published on its own; a security update, from a Dependabot group whose name ends in `-security`, is.
- `nightly.yml` runs each night and by hand on `main`. When `main` has moved past the commit of the `canary` tag, it runs `checks.yml` and publishes the canary with `publish.yml`, so the dependency updates of a day go out as one canary. Run it by hand to publish an update at once.
- `checks.yml` runs `make lint`, `make vuln` and a tidy check of the module files; `go vet`, `make test` and the Go tests with the race detector; a short run of every fuzz target; the build of the documentation site for both of its addresses and the tests of its scripts; and `make e2e`, the full image and provenance chain against a private ephemeral Sigstore stack. Nothing in it runs on TEE hardware.
- `publish.yml` puts the release through `teesta` itself. It builds the release files with `.github/release/build.sh` (binaries, Debian and RPM packages, one SBOM per binary, the checksum list) and signs and verifies them with the `teesta sign` and `teesta verify` of the binary it just built. It builds one builder image per target with `teesta build <target>`, pushes and signs each, and builds, signs and verifies an image in the published builder image as a check. It then publishes the GitHub release, the container image and the documentation image of the version, updates the Homebrew tap for a latest release, and installs what it published with the setup action, the install script and the Debian package. Releases and release candidates also get GitHub build provenance.
- `site.yml` runs on `main` after a canary or a release was published, and by hand. `publish.yml` builds and signs the documentation of what it publishes as an image of its own, `docs:canary` on `main` and `docs:<version>` for a release; `site.yml` verifies the image of every version with `teesta verify`, lays their pages out as one site with the default version of `docs/site.json` at its root, and pushes and signs it as the image `site`, on the staging instance like everything that `main` signs. [`docs/README.md`](docs/README.md#-versions) describes the layout.
- `release.yml` is the manual release described above. `fuzz.yml` fuzzes every target for longer each night. `codeql.yml` runs CodeQL on the Go code and the workflows.

A job installs the Packer that `teesta build` and `make validate` run with [`hashicorp/setup-packer`](https://github.com/hashicorp/setup-packer), and the cosign that `teesta sign`, `teesta verify` and a build in a published builder image run with [`sigstore/cosign-installer`](https://github.com/sigstore/cosign-installer), both pinned by commit. `action.yml`, the setup action that other repositories use, installs a missing one with the same two actions, so a workflow that uses it needs no step for either tool. The name of every job and every step starts with one emoji, and the same kind of step has the same one in every workflow; [`AGENTS.md`](AGENTS.md#-repository-documents-and-workflows) lists them and `make test` checks it.

Every signature of a release is made by `publish.yml` on the branch it runs for, so the identity to require is `https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/release/X.Y.0`; a canary is signed by the same workflow at `refs/heads/main` on the staging instance. No push to `main` writes to the production transparency log.

`make dist VERSION=0.1.0 DIST_DIR=/tmp/dist` builds the release files locally, without signing them. The same inputs give the same files.

## 📚 Documentation

The documentation site for `teesta.io` is an Astro Starlight project in `docs/`. It is written for people who use the released binary: keep the development workflow of this repository out of it and in this file and [`images/sigstore/README.md`](images/sigstore/README.md). [`docs/README.md`](docs/README.md) describes how to run the site, how its versions are published and how to regenerate the terminal renders from their tape files. The version that a page shows in its header comes from the release pipeline, not from a file. When behavior changes, update the matching page under `docs/src/content/docs/` and build the site:

```sh
cd docs
npm install
npm run build
npm test
```

## 🎯 Adding a target

- For a built-in target, add the directory `extensions/<target>/` with `target.pkrvars.hcl`, `builder.pkrvars.hcl`, `builder.sh`, `pipeline.sh` and its stages, and follow the target contract in [`extensions/README.md`](extensions/README.md#-target-variables).
- For a target outside this repository, provide a target extension and test it with `--extension DIR`, or, when an existing pipeline fits, a target file with `pipeline = "<target>"`; for a full change to the embedded pipeline, use `teesta eject` and `--pipeline-dir`.
- For image customizations that do not need a new pipeline, use an add-on extension (`builder.sh`, `rootfs/`, `init.sh`, or ordered `stages/`); see [`extensions/README.md`](extensions/README.md#-add-on-extensions).
- Keep target-specific choices in target data rather than copying the shared pipeline. Declare the exact artifacts and measurements, and document how to use the result.
- Keep credentials and private signing material out of the repository, build output, and test fixtures. Use public or synthetic test data where possible.

## 🤖 AI-assisted contributions

Contributions written with AI tools are welcome and are reviewed like any other.

- A person opens each pull request and answers for it. Read the change, run the checks and reply to the review yourself; a pull request that an agent opens or answers unattended is not accepted.
- Disclosure is optional and up to the author. You do not have to say that you used a tool, and a casual mention of one in a pull request or a discussion is fine.
- Do not credit a tool. No `Co-authored-by` trailer for a tool or a model, and none of the "generated with" lines that tools add to commits, pull requests and documentation. Human co-authors are credited as usual.
- Keep product, vendor and model names out of the files of the repository. The one exception is where something needs the name to work, such as an entry in `.gitignore`.
- Do not commit model or tool configuration: no model, provider or router settings and no instruction files of a specific tool. The shared guidance for agents is [`AGENTS.md`](AGENTS.md).
- Never invent a checksum, a digest, a measurement or a validation result. A check is listed as run only when it ran.
- Reproduce a suspected vulnerability yourself before reporting it; see [SECURITY.md](SECURITY.md).

## 🔀 Pull requests

Keep changes focused and explain the user-visible or operational reason for them. Include the affected targets, validation performed and any checks not run; update relevant documentation and tests with behavior changes. For security-sensitive changes, describe the threat or trust assumptions without publishing secrets or exploitable details in a public pull request; see [SECURITY.md](SECURITY.md).