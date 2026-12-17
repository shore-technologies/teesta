# Test data of `azurevtpm`

## Recorded samples

All five files come from `kinvolk/azure-cvm-tooling`
(`https://github.com/kinvolk/azure-cvm-tooling`), directory
`az-cvm-vtpm/test/`, at commit `e6b091f747faf3835385887ef18b19dae1602aed`
(the head of the default branch when the files were copied). The repository
is licensed under the MIT License, "Copyright © 2022 Microsoft Corporation"
(`LICENSE` and `az-cvm-vtpm/LICENSE`). The binary files are stored here as
hexadecimal text, 64 bytes per line; the PEM files are unchanged.

| File here | File there | SHA-256 of the file there | What it is |
| --- | --- | --- | --- |
| `hcl-report-snp.hex` | `hcl-report-snp.bin` | `c1035b2534e3066942a34a4b4e2b88fe5b9e66256ebb59f3699a794667d85185` | NV index `0x01400001` of an SEV-SNP confidential VM: 2048 bytes, an HCL report of 1819 bytes (report version 1, SEV-SNP report version 2, runtime claims of 583 bytes with `current-time` 1678652405, 2023-03-12) and padding. |
| `hcl-report-tdx.hex` | `hcl-report-tdx.bin` | `39b661783d459589bb71f0a7fda604e09563ad49f1e72cd17d549d7442ce1d65` | NV index `0x01400001` of a TDX confidential VM: 2600 bytes, an HCL report of 2438 bytes (report version 2, a TD report, runtime claims of 1202 bytes) and padding. |
| `quote.hex` | `quote.bin` | `77e53555e774d1312aa310593cb48bc7e712abc9cd00c450dce56e38248c9f79` | A TPM quote of a confidential VM as the `az-cvm-vtpm` crate serialized it: a 64-bit little-endian length and the RSA signature (256 bytes), a length and the `TPMS_ATTEST` (122 bytes, qualifying data `challenge`, all 24 PCRs of the SHA-256 bank), a count and 24 PCR values of 32 bytes. |
| `akpub.pem` | `akpub.pem` | `15789ecbd7129963c34fb73e2520feacb5d6aecfc94d5f2e79d307f449b0739b` | The public attestation key (`0x81000003`) of the machine of `quote.bin`. |
| `certs.pem` | `certs.pem` | `084b94a562a0fdc51167766c3c8567a928c400348c12189489dd1e3888de3222` | A VCEK certificate (valid from 2023-01-01), the ASK and the ARK of Milan, as the instance metadata service returns them. |

What the samples can and cannot show (`TestGenuineSamples`):

- The files are of different machines. The attestation key of `akpub.pem` is
  not the `HCLAkPub` of either report, and the hardware ID of the VCEK
  certificate is not the chip ID of the SEV-SNP report. No TD quote was
  recorded.
- Shown: both reports parse; the report data of each hardware report is the
  SHA-256 hash of its runtime claims, followed by zeros; the VCEK certificate
  chains to AMD's root pinned in `sevsnp` at the time of the report; the
  quote verifies under `akpub.pem` as RSASSA with SHA-256, and its PCR digest
  is the SHA-256 hash of the 24 recorded values.
- Not shown: a genuine SEV-SNP report passing its signature check (the
  recorded certificate is of another chip; the right one was not fetched from
  AMD), a genuine quote under the key of a genuine report, a genuine TD quote.
  No recorded evidence passes the appraiser as a whole.

## Sources of the formats

- HCL report and runtime claims: `microsoft/openvmm`,
  `openhcl/openhcl_attestation_protocol/src/igvm_attest/get.rs`
  (`IgvmAttestRequestHeader`, `IgvmAttestRequestData`, the extension of
  version 2, `IgvmAttestReportType`, `IgvmAttestHashType`, `runtime_claims`)
  and `openhcl/underhill_attestation/src/igvm_attest/mod.rs`
  (`create_request`: where the extension and the claims are placed);
  `az-cvm-vtpm/src/hcl/mod.rs` of `kinvolk/azure-cvm-tooling`.
- NV index `0x01400001`, read with the owner authorization; attestation key
  at `0x81000003`; quote over the 24 PCRs of the SHA-256 bank:
  `az-cvm-vtpm/src/vtpm/mod.rs` and `verify.rs`;
  `Azure/confidential-computing-cvm-guest-attestation`,
  `client-library/src/Attestation/LinuxTpm/lib/Tss2Util.h` and
  `cvm-guest-attestation.md` (`tpm2_nvread -C o 0x01400001`).
- TD quote from the instance metadata service
  (`http://169.254.169.254/acc/tdquote`, a POST of `{"report": base64url}`,
  answered with `{"quote": base64url}`): `az-cvm-vtpm/az-tdx-vtpm/src/imds.rs`.
- VCEK certificate from the instance metadata service
  (`http://169.254.169.254/metadata/THIM/amd/certification`, header
  `Metadata: true`, answered with `vcekCert` and `certificateChain` in PEM):
  `az-cvm-vtpm/az-snp-vtpm/src/imds.rs` and `cvm-guest-attestation.md`.
- TD report layout: `az-cvm-vtpm/src/tdx/mod.rs` and the offsets of
  `TDREPORT_STRUCT` of the Intel TDX module specification; checked against
  `hcl-report-tdx.bin` (report type `0x81`, report data at offset 128).
