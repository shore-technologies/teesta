<p align="center">
  <img src="docs/assets/banner.svg" alt="TEESTA | trusted execution images, built with care" width="100%">
</p>

# TEESTA

[![CI](https://github.com/shore-technologies/teesta/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shore-technologies/teesta/actions/workflows/ci.yml) [![License](https://img.shields.io/badge/license-MIT-58C2A9)](LICENSE) [![Docs](https://img.shields.io/badge/docs-teesta.io-288C80)](https://teesta.io)

TEESTA builds images for trusted execution environments (TEEs), records what went into them, and signs and verifies that record. Its `teesta` CLI packages a payload into an image for a target, records the build inputs and the expected measurements, signs the output with cosign, and verifies the signed output.

The documentation is at **[teesta.io](https://teesta.io)**. It is the reference for everything this page mentions.

## 🚀 Quick start

Install the canary, the build of `main`. It is unstable, and it is the only build until the first release; see the [Roadmap](https://teesta.io/project/roadmap/).

```sh
curl -fsSL https://teesta.io/install.sh | TEESTA_VERSION=canary sh
```

Build an image:

```sh
teesta build sev-snp ./payload
```

A build needs [Docker](https://docs.docker.com/get-docker/), [Packer](https://developer.hashicorp.com/packer/install) and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/); see [Requirements](https://teesta.io/quick-start/#requirements). `./payload` is a directory whose executable file `run` is the command of the guest; a single statically linked Linux binary works too. The image and its build record are written to `output/sev-snp/`.

- [Quick Start](https://teesta.io/quick-start/): what TEESTA is, and a first build step by step.
- [Installation](https://teesta.io/install/): packages, Homebrew, the container image and the GitHub Actions setup action.
- [Verify a Release](https://teesta.io/validation/): release channels and how to check a download.

## 📚 Documentation

- [Targets](https://teesta.io/targets/): the supported environments, what each build writes and what has been validated
- [Sign a Build](https://teesta.io/sign/)
- [Verify a Build](https://teesta.io/verify/build/)
- [Customizing Images](https://teesta.io/build/customizing/)
- [CLI Reference](https://teesta.io/reference/cli/)
- [Validation](https://teesta.io/targets/#validation): what the recorded measurements are, and what has not been confirmed on TEE hardware or a cloud service
- [Roadmap](https://teesta.io/project/roadmap/): the release path and the Sigstore changes it depends on

## 🤝 Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the checks, the branches and how a release is made. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## 📄 License

MIT License. See [`LICENSE`](LICENSE).
