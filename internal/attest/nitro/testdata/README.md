# Test data of the `nitro` package

## `aws-nitro-enclaves-root-g1.pem`

The root certificate of the AWS Nitro Attestation PKI. It is the root that
the package pins (`roots.go` embeds this file), for the attestation documents
of Nitro Enclaves and of NitroTPM alike.

- Source: `https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip`
  (SHA-256 of the archive as downloaded:
  `8cf60e2b2efca96c6a9e71e851d00c1b6991cc09eadbe64a6a1d1b1eb9faff7c`), file
  `root.pem` of the archive, unchanged (SHA-256 of the file:
  `6eb9688305e4bbca67f44b59c29a0661ae930f09b5945b5d1d9ae01125c8d6c0`).
- Subject: `C=US, O=Amazon, OU=AWS, CN=aws.nitro-enclaves`; ECDSA P-384;
  valid from 2019-10-28 13:28:05 UTC to 2049-10-28 14:28:05 UTC.
- SHA-256 fingerprint of the certificate (DER):
  `64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B`
- AWS publishes the download and this fingerprint in:
  - AWS Nitro Enclaves User Guide, "Verifying the root of trust"
    (`https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html`);
  - Amazon EC2 User Guide, "Validate a NitroTPM Attestation Document"
    (`https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html`).
- How it was checked: `openssl x509 -in root.pem -noout -fingerprint -sha256`
  on the downloaded file gives the fingerprint above, which is the value on
  both pages. The first entry of the `cabundle` of the two sample documents
  below is this certificate. The package compares the embedded certificate
  with `RootFingerprint` every time it loads it.

## `enclave-attestation-document.hex`, `enclave-attestation-document-debug.hex`

Two attestation documents of real Nitro Enclaves, the second of an enclave in
debug mode (PCR0 to PCR2 are zeros), as hexadecimal text of the COSE_Sign1
bytes.

- Repository: `https://github.com/evervault/attestation-doc-validation`
- Paths: `test-data/beta/valid-attestation-doc-bytes` and
  `test-data/beta/debug-mode-attestation-doc-bytes`
- Commit: `04f79cd3` (HEAD of the default branch when the files were fetched)
- Licence: Apache License 2.0 (the `LICENSE` file of that repository)
- Change: the bytes are unchanged; they are stored as hexadecimal text.

These are third-party samples, not published by AWS. AWS publishes no sample
document in its documentation, in `aws/aws-nitro-enclaves-nsm-api` or in
`aws/NitroTPM-Tools`. The tests verify the chain and the signature of both
documents against the pinned root, at the time that the documents state and
at a fixed `Options.Now`; the documents bind values of their issuer, so their
appraisal ends at the `freshness` link.
