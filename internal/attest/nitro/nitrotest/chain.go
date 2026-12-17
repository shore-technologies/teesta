package nitrotest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"
)

// Chain is a generated certificate chain in the shape of the AWS Nitro
// Attestation PKI: a root, intermediates with decreasing path lengths and
// the certificate of a document, all ECDSA P-384 with SHA-384.
type Chain struct {
	Root          *x509.Certificate
	RootKey       *ecdsa.PrivateKey
	Intermediates []*x509.Certificate
	// IssuerKey is the key of the last intermediate, or of the root when
	// there is none.
	IssuerKey *ecdsa.PrivateKey
	Leaf      *x509.Certificate
	LeafKey   *ecdsa.PrivateKey
}

type ChainOptions struct {
	// Intermediates is the number of intermediates; 3 as in the AWS chain
	// when zero, none when negative.
	Intermediates int
	// NotBefore and NotAfter are the validity of the certificate of the
	// document; from a minute ago for three hours when zero.
	NotBefore time.Time
	NotAfter  time.Time
	// Leaf changes the template of the certificate of the document.
	Leaf func(template *x509.Certificate)
	// LeafKey is the key of the certificate of the document; a new P-384
	// key when nil.
	LeafKey *ecdsa.PrivateKey
}

// GenerateKey returns a new ECDSA P-384 key.
func GenerateKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issue(t testing.TB, template, parent *x509.Certificate, key *ecdsa.PrivateKey, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	template.SignatureAlgorithm = x509.ECDSAWithSHA384
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// NewChain generates a chain.
func NewChain(t testing.TB, options ChainOptions) *Chain {
	t.Helper()
	now := time.Now()
	count := options.Intermediates
	switch {
	case count == 0:
		count = 3
	case count < 0:
		count = 0
	}
	chain := &Chain{RootKey: GenerateKey(t), LeafKey: options.LeafKey}
	if chain.LeafKey == nil {
		chain.LeafKey = GenerateKey(t)
	}
	root := &x509.Certificate{
		Subject:               pkix.Name{Country: []string{"US"}, Organization: []string{"TEESTA test"}, CommonName: "test.nitro-enclaves"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(30, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	chain.Root = issue(t, root, root, chain.RootKey, chain.RootKey)

	issuer, issuerKey := chain.Root, chain.RootKey
	for index := 0; index < count; index++ {
		key := GenerateKey(t)
		template := &x509.Certificate{
			Subject:               pkix.Name{Country: []string{"US"}, Organization: []string{"TEESTA test"}, CommonName: fmt.Sprintf("intermediate-%d.test.nitro-enclaves", index+1)},
			NotBefore:             now.Add(-12 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			MaxPathLen:            count - 1 - index,
			MaxPathLenZero:        count-1-index == 0,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		certificate := issue(t, template, issuer, key, issuerKey)
		chain.Intermediates = append(chain.Intermediates, certificate)
		issuer, issuerKey = certificate, key
	}
	chain.IssuerKey = issuerKey

	leaf := &x509.Certificate{
		Subject:               pkix.Name{Country: []string{"US"}, Organization: []string{"TEESTA test"}, CommonName: "i-0000000000000test-enc0000000000000000.test"},
		NotBefore:             options.NotBefore,
		NotAfter:              options.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}
	if leaf.NotBefore.IsZero() {
		leaf.NotBefore = now.Add(-time.Minute)
	}
	if leaf.NotAfter.IsZero() {
		leaf.NotAfter = leaf.NotBefore.Add(3 * time.Hour)
	}
	if options.Leaf != nil {
		options.Leaf(leaf)
	}
	chain.Leaf = issue(t, leaf, issuer, chain.LeafKey, issuerKey)
	return chain
}

// Bundle is the CA bundle of a document: the root, then the intermediates
// from the one that the root issued to the one that issued the certificate
// of the document.
func (chain *Chain) Bundle() [][]byte {
	bundle := [][]byte{chain.Root.Raw}
	for _, certificate := range chain.Intermediates {
		bundle = append(bundle, certificate.Raw)
	}
	return bundle
}

// RootPEM is the root as a PEM certificate: the value of
// attest.Options.EmulationRoot.
func (chain *Chain) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})
}
