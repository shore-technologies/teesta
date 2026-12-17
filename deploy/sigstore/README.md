# Private Sigstore testing

TEESTA uses the upstream Sigstore command-line client, `cosign`, for signatures and attestations. A private instance can use the same service types as Sigstore's public deployment: an OIDC issuer, Fulcio certificate authority, certificate-transparency log, Rekor transparency log, timestamp authority and a trust root distributed to clients.

## Local end-to-end test

Run the complete chain with:

```sh
make e2e
```

The test uses the upstream Sigstore scaffolding test environment. It starts isolated Compose projects for fake OIDC, Fulcio, Rekor v1, Rekor v2 tiles and the timestamp authority, generates a local trust root and signing configuration, signs a static TEESTA binary, verifies that binary as the `sev-snp` payload, signs the image output and verifies the output chain. The test stops the containers and removes the temporary state directory when it exits. No production or public staging transparency log is used.

The test-only fake issuer returns a fixed identity and is not suitable for a hosted service. The stack binds its published ports to loopback and refuses to start if its required ports, container names, network names or the local `cosign` image tag are already in use. Do not expose it to an untrusted network.

The scaffold and service sources are checked out at pinned commits by `deploy/sigstore/bootstrap.sh`; generated keys and trust files use a private temporary directory. To keep the generated files for inspection, set `TEESTA_SIGSTORE_STATE_DIR` to an empty directory before running `make e2e`. An explicit state directory is not deleted by the cleanup routine; remove it only after confirming that it contains no data you need.

## Using a hosted private instance

For a hosted private service, use the [Sigstore scaffolding project](https://github.com/sigstore/scaffolding) or its [Kubernetes Helm chart](https://github.com/sigstore/helm-charts/tree/main/charts/scaffold) to configure and operate the services. A hosted deployment needs persistent custody and backup for its Fulcio, CT, Rekor and timestamp-authority keys, an OIDC issuer trusted by Fulcio, protected service endpoints, and a way to distribute updated trust material. The local test setup is not a production deployment.

Generate a `trusted_root.json` and `signing_config.json` with the matching version of cosign, or obtain the files from the private instance's trust distribution. Pass those files explicitly to TEESTA:

```sh
teesta build sev-snp \
  --trusted-root ./trust/trusted_root.json \
  --signing-config ./trust/signing_config.json \
  --identity-token "$SIGSTORE_ID_TOKEN" \
  --verify-payload --sign

teesta verify ./output/sev-snp \
  --trusted-root ./trust/trusted_root.json \
  --certificate-identity 'https://github.com/example/project/.github/workflows/build.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

`--trusted-root` selects the private trust material for signing and verification. Signing also requires `--signing-config`, which selects the private service endpoints. TEESTA caches trust data separately under `.tools/sigstore-private`; the default production cache is not used for these commands. Keep `SIGSTORE_ID_TOKEN` private and grant OIDC permissions only to the workflow that needs to sign.

Sigstore's public staging environment is separate from a private instance, but its transparency log is publicly readable. Use staging only for non-sensitive test artifacts. Use a private instance when the transparency log entries or signer identities must not be public.

## Upstream references

- [Cosign custom components and private trust roots](https://docs.sigstore.dev/cosign/system_config/custom_components/)
- [Sigstore scaffolding](https://github.com/sigstore/scaffolding)
- [Sigstore Helm chart](https://github.com/sigstore/helm-charts/tree/main/charts/scaffold)
- [Rekor v2 tile server](https://github.com/sigstore/rekor-tiles)
- [Fulcio](https://github.com/sigstore/fulcio)
- [Timestamp authority](https://github.com/sigstore/timestamp-authority)