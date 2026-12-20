# Private Sigstore testing

TEESTA uses the upstream Sigstore command-line client, `cosign`, for signatures and attestations. A private instance can use the same service types as Sigstore's public deployment: an OIDC issuer, Fulcio certificate authority, certificate-transparency log, Rekor transparency log, timestamp authority and a trust root distributed to clients.

## 🧪 Local end-to-end test

Run the complete chain with:

```sh
make e2e
```

The test uses the upstream Sigstore scaffolding test environment. It starts isolated Compose projects for fake OIDC, Fulcio, a certificate-transparency log, Rekor v1, Rekor v2 tiles and the timestamp authority, and generates a local trust root and signing configuration. It then builds a static Linux TEESTA binary and runs two `sev-snp` builds with it. The checksum signatures use cosign's default algorithm in one run and explicitly select `ecdsa-sha2-384-nistp384` in another; provenance attestations use cosign's default algorithm. The last part is the chain of the published builder images: a registry container on a free local port takes the place of the public registry, and a CLI that is built with a release version, that registry and the identity of the private stack prepares a builder image, pushes it, signs it by digest with `teesta sign`, pulls and verifies it in a build, runs the builder script of an add-on on top of it, and refuses the image when it expects another signer.

- A build with a directory payload, a start script. The test signs and verifies the output. It checks that `manifest.json` records the payload of the kind `dir` and the inputs `payload`, `busybox`, `module-tsm`, `module-sev-guest`, `kernel` and `firmware`, that `SHA256SUMS` covers `firmware.fd` and `launch.json`, that the initramfs holds the payload and no program of TEESTA, and that a modified image fails verification. When `qemu-system-x86_64` is installed, the test boots the kernel and the initramfs under QEMU, outside a TEE, and checks the console for the line of the payload with its arguments and for its exit status. Without QEMU it prints a warning and skips the boot.
- A build with a signed binary payload. The test signs a binary with `cosign`, verifies that signature before Packer starts, builds and signs the image output, and verifies both the checksum signature and the SLSA provenance attestation.

The test also expects rejection of modified artifacts and measurements, a substituted provenance bundle, incorrect builder and payload identities, corrupted Fulcio, CT, Rekor and TSA trust material, and verification of private signatures against production trust. It needs Docker Compose, Go, Packer and cosign on the `PATH`, `jq` and network access to fetch the pinned scaffolding sources and build their service images; QEMU for x86-64 is optional. The test stops the containers and removes the temporary state directory when it exits. No production or public staging transparency log is used.

The test verifies the signed output with `--checksums sha384` and checks both checksum-signing paths: cosign's ECDSA P-256 default and an explicitly selected ECDSA P-384 key. The provenance attestation uses cosign's default algorithm.

The test-only fake issuer returns a fixed identity and is not suitable for a hosted service. The stack binds its published ports to loopback and refuses to start if its required ports, container names, network names or the local `cosign` image tag are already in use. Do not expose it to an untrusted network.

The stack publishes the ports 8080, 5555, 3000, 3003, 3004 and 2113 on `127.0.0.1`. When another local service holds one of them, set `TEESTA_SIGSTORE_BIND_ADDRESS` to another IPv4 loopback address; any other address is refused.

```sh
TEESTA_SIGSTORE_BIND_ADDRESS=127.0.0.2 make e2e
```

The scaffold and service sources are checked out at pinned commits by `images/sigstore/bootstrap.sh`; generated keys and trust files use a private temporary directory. To keep the generated files for inspection, set `TEESTA_SIGSTORE_STATE_DIR` to an empty directory before running `make e2e`. An explicit state directory is not deleted by the cleanup routine; remove it only after confirming that it contains no data you need.

## 🏠 Using a hosted private instance

For a hosted private service, use the [Sigstore scaffolding project](https://github.com/sigstore/scaffolding) or its [Kubernetes Helm chart](https://github.com/sigstore/helm-charts/tree/main/charts/scaffold) to configure and operate the services. A hosted deployment needs persistent custody and backup for its Fulcio, CT, Rekor and timestamp-authority keys, an OIDC issuer trusted by Fulcio, protected service endpoints, and a way to distribute updated trust material. The local test setup is not a production deployment.

Generate a `trusted_root.json` and `signing_config.json` with the matching version of cosign, or obtain the files from the private instance's trust distribution. Pass those files explicitly to TEESTA:

```sh
teesta build sev-snp ./app.bin \
  --trusted-root ./trust/trusted_root.json \
  --signing-config ./trust/signing_config.json \
  --identity-token "$SIGSTORE_ID_TOKEN" \
  --verify-payload --sign

teesta verify ./output/sev-snp \
  --trusted-root ./trust/trusted_root.json \
  --certificate-identity 'https://github.com/example/project/.github/workflows/build.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

`--trusted-root` selects the private trust material for signing and verification. Signing also requires `--signing-config`, which selects the private service endpoints. TEESTA keeps the trust data of a private instance in a directory of its own, `sigstore-private-<digest>` in the directory of its working files, named after the digest of the trusted root; the trust data of the production instance is not used for these commands. Keep `SIGSTORE_ID_TOKEN` private and grant OIDC permissions only to the workflow that needs to sign.

Sigstore's public staging environment is separate from a private instance, but its transparency log is publicly readable. Use staging only for non-sensitive test artifacts. Use a private instance when the transparency log entries or signer identities must not be public.

## 🔗 Upstream references

- [Cosign custom components and private trust roots](https://docs.sigstore.dev/cosign/system_config/custom_components/)
- [Sigstore scaffolding](https://github.com/sigstore/scaffolding)
- [Sigstore Helm chart](https://github.com/sigstore/helm-charts/tree/main/charts/scaffold)
- [Rekor v2 tile server](https://github.com/sigstore/rekor-tiles)
- [Fulcio](https://github.com/sigstore/fulcio)
- [Timestamp authority](https://github.com/sigstore/timestamp-authority)