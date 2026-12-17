# Test data of the TDX appraiser

## `intel-pcs-2026-12-15/`

Responses of Intel's provisioning certification service (PCS), recorded on
2026-12-15 at 13:20 UTC with `curl`, without an API key. The service answers
these two addresses without authentication.

| File | Origin |
| --- | --- |
| `tcb-50806f000000.json` | body of `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=50806f000000` |
| `tcb-50806f000000.issuer-chain` | value of the response header `TCB-Info-Issuer-Chain` of that request, URL-encoded as the service sends it |
| `qe-identity.json` | body of `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity` |
| `qe-identity.issuer-chain` | value of the response header `SGX-Enclave-Identity-Issuer-Chain` of that request, URL-encoded as the service sends it |

The TCB info was issued on 2026-12-15T12:48:52Z and the QE identity on
2026-12-15T12:36:45Z; both state 2027-01-14 as their next update, and a
verifier rejects them after that date. The test that reads them fixes the
verification time to 2026-12-15T14:00:00Z.

FMSPC `50806f000000` is the platform of the sample quote of go-tdx-guest (see
below). The test uses these files to show what the appraiser reports when
collateral that Intel signed does not list a TCB level that the platform of a
quote reaches.

SHA-256 of the files:

```
95b025b00a69718fa6bec70f752a97fad30fa103563653f03e4c6e0c8a3d9724  tcb-50806f000000.json
7a5277f3de4bdb761dac7be45f29560e87ac510c384c4c9e9f2bace86148c523  tcb-50806f000000.issuer-chain
d81c95dafbecd7f7403108c3e0cfff8a0470fcb94bc100c56b2b9f61b4916576  qe-identity.json
7a5277f3de4bdb761dac7be45f29560e87ac510c384c4c9e9f2bace86148c523  qe-identity.issuer-chain
```

Licence: the responses carry no licence statement. They are statements that
Intel signs and serves to every verifier of a TDX quote; the API is described
at <https://api.portal.trustedservices.intel.com/content/documentation.html>.
Remove the directory and `TestAppraiseAGenuineQuoteAgainstLaterCollateral` if
recorded responses of Intel's service must not be kept in this repository.

## Data that is not copied here

The tests read the following from the module `github.com/google/go-tdx-guest`
(v0.3.1, Apache-2.0) in the module cache, through its packages `testing` and
`testing/testdata`:

- `testing/testdata/tdx_prod_quote_SPR_E4.dat`: a version 4 quote of a TD on
  a production platform, as `testdata.RawQuote`;
- `testing/testdata/sample_tcbInfo_response`, `sample_qeIdentity_response`,
  `pckcrl` and `rootcrl.der`: sample responses of Intel's service, as
  `testing.TestGetter`. The tests of the library verify them at
  2023-07-01T01:00:00Z, and so do the tests here.

## The pinned root

`roots.go` holds the Intel SGX Root CA, SHA-256 fingerprint
`44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`
(of the DER encoding). Origin:
<https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem>,
downloaded on 2026-12-15. `TestAppraiseAGenuineQuote` checks that the root
certificate inside the sample quote has this fingerprint.
