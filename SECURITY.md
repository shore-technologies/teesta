# Security policy

## 🔖 Supported versions

Fixes go to `main` and to the release line of the newest release. A release line is a `release/X.Y.0` branch: `release/0.X.0` carries the versions `0.X.*`, and `release/N.0.0` carries the versions `N.*.*` from 1.0 on. An older line gets a fix when the maintainers say so in its advisory.

The rolling `canary` prerelease is built from `main` for trying changes early. It is signed on the Sigstore staging instance and is not a supported release.

## 🚨 Reporting a vulnerability

Please report suspected vulnerabilities privately through **Report a vulnerability** on the repository's [Security tab](https://github.com/shore-technologies/teesta/security). Do not disclose a suspected vulnerability in a public issue or pull request.

Reports are most useful when they include the affected component or target, impact, conditions needed to reproduce the issue, and a suggested mitigation. Do not include secrets, private signing keys, or sensitive payloads in a report.

## 🔭 Scope and security notes

Reports are in scope when they affect this repository's build pipeline, scripts, packaging, target configuration, or documented security properties. This project also uses upstream tools, images, and source projects; identify the affected upstream component when known.

The `imx95` profile of the `trusty` target signs as the description of the app says: with a key pair of the applet, or, with `key = "nxp-development"`, with NXP's public development key, which is not suitable for production signing. The `optee` target signs its trusted applications as the project file says: with a key of the project, or, with `key = "optee-development"`, with OP-TEE's public development key, which is not suitable for production signing either. The `qemu` profile of `nitro`, the `qemu` profile of `trusty`, the `cca` target and the `optee` target are development tooling: their images run under QEMU's emulation and are not protected by TEE hardware. The `qemu` profile of `sev-snp`, `tdx` and `cvm` boots an image under QEMU outside a TEE, as a boot test. The measurements that a build records are expected values computed offline; TEESTA does not collect or appraise attestation evidence. See the [target guides](https://teesta.io/targets/) and the [validation status](https://teesta.io/targets/#validation) for these limitations and each target's details.

There is no stated response-time commitment or bug-bounty program. Maintainers should acknowledge reports and coordinate disclosure with the reporter where possible.