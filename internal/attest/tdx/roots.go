package tdx

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// intelRootPEM is the Intel SGX Root CA, the root of the provisioning
// certification key (PCK) chain of TDX quotes and of the certificates that
// sign Intel's TCB collateral. Intel publishes it at
// https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem;
// it is the certificate that go-tdx-guest embeds as verify/trusted_root.pem.
const intelRootPEM = `-----BEGIN CERTIFICATE-----
MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw
aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv
cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ
BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG
A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0
aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT
AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7
1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB
uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ
MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50
ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV
Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI
KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg
AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=
-----END CERTIFICATE-----
`

// RootFingerprint is the SHA-256 fingerprint of the pinned Intel SGX Root CA.
const RootFingerprint = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"

// pinnedRoots returns the Intel SGX Root CA as the only trusted root.
func pinnedRoots() (*x509.CertPool, error) {
	block, _ := pem.Decode([]byte(intelRootPEM))
	if block == nil {
		return nil, errors.New("pinned Intel SGX Root CA is not PEM")
	}
	fingerprint := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(fingerprint[:]) != RootFingerprint {
		return nil, errors.New("pinned Intel SGX Root CA does not have its recorded fingerprint")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pinned Intel SGX Root CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return roots, nil
}

// emulationRoots returns the certificates of a PEM bundle as the only trusted
// roots.
func emulationRoots(bundle []byte) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	count := 0
	for {
		var block *pem.Block
		block, bundle = pem.Decode(bundle)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("emulation root: unexpected PEM block %q", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("emulation root: invalid certificate: %v", err)
		}
		if !certificate.IsCA {
			return nil, fmt.Errorf("emulation root: certificate %q is not a certificate authority", certificate.Subject.CommonName)
		}
		roots.AddCert(certificate)
		count++
	}
	if count == 0 {
		return nil, errors.New("emulation root must contain the root certificate of the test-only chain in PEM")
	}
	return roots, nil
}
