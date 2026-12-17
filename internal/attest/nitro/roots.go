package nitro

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// RootFingerprint is the SHA-256 fingerprint of the root certificate of the
// AWS Nitro Attestation PKI, as AWS publishes it in "Verifying the root of
// trust" (https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html)
// and in "Validate a NitroTPM Attestation Document": the documents of Nitro
// Enclaves and of NitroTPM are signed under the same root.
const RootFingerprint = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

// rootPEM is root.pem of
// https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip
// (CN=aws.nitro-enclaves, valid from 2019-10-28 to 2049-10-28). See
// testdata/README.md for how it was obtained and checked.
const rootPEM = `-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----
`

// pinnedRoots returns the AWS root embedded in the binary, after checking
// it against the published fingerprint.
func pinnedRoots() ([]*x509.Certificate, error) {
	roots, err := certificates([]byte(rootPEM))
	if err != nil {
		return nil, fmt.Errorf("pinned AWS Nitro root: %v", err)
	}
	if len(roots) != 1 || fingerprint(roots[0]) != RootFingerprint {
		return nil, errors.New("pinned AWS Nitro root does not have the fingerprint that AWS publishes")
	}
	return roots, nil
}

// emulationRoots reads the roots of a test chain: one or more PEM
// certificates, each of which is trusted as a root.
func emulationRoots(bundle []byte) ([]*x509.Certificate, error) {
	roots, err := certificates(bundle)
	if err != nil {
		return nil, fmt.Errorf("emulation root: %v", err)
	}
	return roots, nil
}

func certificates(bundle []byte) ([]*x509.Certificate, error) {
	const expected = "expected PEM blocks of type CERTIFICATE"
	var parsed []*x509.Certificate
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s, got a %s block", expected, block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate: %v", err)
		}
		parsed = append(parsed, certificate)
	}
	if len(parsed) == 0 {
		return nil, errors.New(expected + ", got none")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New(expected + ", got other data after them")
	}
	return parsed, nil
}

func fingerprint(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}
