# Test data

Public test material of the Arm CCA reference software. None of it is secret
and none of it is a vendor root.

| File | Origin | Licence |
| --- | --- | --- |
| `tfa-qemu-platform-token.hex` | `sample_platform_token` in `plat/qemu/common/qemu_plat_attest_token.c` of TF-A, <https://gitlab.com/Linaro/cca-public/tf-a/trusted-firmware-a> at commit `05b2f6834c7299187aac50765ae02c8a4d7745c8` (the commit the `cca` family pins). TF-A returns this fixed token as the platform token on QEMU. | BSD-3-Clause |
| `tfa-qemu-realm-attestation-key.hex` | `sample_delegated_key` in `plat/qemu/common/qemu_realm_attest_key.c` of the same commit: the P-384 private scalar that TF-A hands to the RMM as the realm attestation key on QEMU. | BSD-3-Clause |
| `tfm-cca-platform.pub` | Public half of `iat-verifier/tests/data/cca_platform.pem` of <https://git.trustedfirmware.org/TF-M/tf-m-tools.git>, the key that signed the token above (`openssl ec -in cca_platform.pem -pubout`). Also distributed as `realm/testvectors/tf-rmm/cca_platform.pub` in `github.com/veraison/ccatoken`. | BSD-3-Clause |
| `tf-rmm-legacy-token.hex` | `realm/testvectors/tf-rmm/cca_token.cbor` of `github.com/veraison/ccatoken` (unchanged from v1.4.0 to the pinned commit `a2e5a09e075e`): a token of an older TF-RMM, in the format that preceded the profile claims. | Apache-2.0 |
