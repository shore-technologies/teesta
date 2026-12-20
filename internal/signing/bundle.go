package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxBundleSize = 16 << 20

const (
	BundleFormatReadable    = "readable"
	BundleFormatNotReadable = "not-readable"
	// BundleFormatExperimentalV2 marks the bundle format of cosign's
	// experimental post-quantum signing. Only its media type, signed statement
	// and log origin are read; cosign verifies everything else.
	BundleFormatExperimentalV2 = "experimental-v2"
)

// BundleV2MediaType is the media type of the experimental bundle format that
// carries a transparency-log proof in place of a certificate.
const BundleV2MediaType = "application/vnd.dev.sigstore.bundle.v2.0+json"

const tlogProofHeader = "c2sp.org/tlog-proof@v1"

type CertificateFacts struct {
	Subject            string `json:"subject,omitempty"`
	Identity           string `json:"identity,omitempty"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm,omitempty"`
	PublicKeyDetails   string `json:"publicKeyDetails,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
}

type BundleFacts struct {
	Bundle              string            `json:"bundle"`
	MediaType           string            `json:"mediaType,omitempty"`
	ContentKind         string            `json:"contentKind"`
	DigestAlgorithm     string            `json:"digestAlgorithm,omitempty"`
	Certificate         *CertificateFacts `json:"certificate,omitempty"`
	LogIDs              []string          `json:"logIds"`
	TransparencyEntries int               `json:"transparencyEntries"`
	TimestampCount      int               `json:"timestampCount"`
	Format              string            `json:"format"`
	Notices             []string          `json:"notices"`
}

type bundleJSON struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		TlogEntries []struct {
			LogID struct {
				KeyID string `json:"keyId"`
			} `json:"logId"`
		} `json:"tlogEntries"`
		TimestampVerificationData json.RawMessage `json:"timestampVerificationData"`
		TransparencyLogProof      *struct {
			Proof     string          `json:"proof"`
			Signature json.RawMessage `json:"signature"`
		} `json:"transparencyLogProof"`
	} `json:"verificationMaterial"`
	Payload *struct {
		PayloadType string `json:"payloadType"`
	} `json:"payload"`
	MessageSignature *struct {
		MessageDigest struct {
			Algorithm string `json:"algorithm"`
		} `json:"messageDigest"`
	} `json:"messageSignature"`
	DSSEEnvelope *struct {
		PayloadType string            `json:"payloadType"`
		Signatures  []json.RawMessage `json:"signatures"`
	} `json:"dsseEnvelope"`
}

// InspectBundle extracts facts from a cosign bundle. Call it only after the
// bundle has been verified by cosign; this function verifies nothing.
func InspectBundle(path string) (BundleFacts, error) {
	file, err := os.Open(path)
	if err != nil {
		return BundleFacts{}, fmt.Errorf("open cosign bundle: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBundleSize+1))
	if err != nil {
		return BundleFacts{}, fmt.Errorf("read cosign bundle: %w", err)
	}
	if len(data) > maxBundleSize {
		return BundleFacts{}, fmt.Errorf("cosign bundle exceeds 16 MiB")
	}
	var bundle bundleJSON
	if err := json.Unmarshal(data, &bundle); err != nil {
		return BundleFacts{}, fmt.Errorf("parse cosign bundle: %w", err)
	}
	if bundle.MediaType == BundleV2MediaType {
		return inspectBundleV2(filepath.Base(path), bundle), nil
	}
	facts := BundleFacts{
		Bundle:              filepath.Base(path),
		MediaType:           bundle.MediaType,
		ContentKind:         "unknown",
		LogIDs:              []string{},
		TransparencyEntries: len(bundle.VerificationMaterial.TlogEntries),
		TimestampCount:      countTimestamps(bundle.VerificationMaterial.TimestampVerificationData),
		Format:              BundleFormatReadable,
		Notices:             []string{},
	}
	if bundle.MessageSignature != nil {
		facts.ContentKind = "message-signature"
		facts.DigestAlgorithm = bundle.MessageSignature.MessageDigest.Algorithm
	}
	if bundle.DSSEEnvelope != nil {
		if facts.ContentKind != "unknown" {
			facts.Notices = append(facts.Notices, "bundle contains both message-signature and DSSE content")
		} else {
			facts.ContentKind = "dsse-attestation"
		}
	}
	for _, entry := range bundle.VerificationMaterial.TlogEntries {
		if entry.LogID.KeyID != "" {
			facts.LogIDs = append(facts.LogIDs, entry.LogID.KeyID)
		}
	}
	encodedCertificate := ""
	if bundle.VerificationMaterial.Certificate != nil {
		encodedCertificate = bundle.VerificationMaterial.Certificate.RawBytes
	}
	if encodedCertificate == "" && len(bundle.VerificationMaterial.X509CertificateChain.Certificates) > 0 {
		encodedCertificate = bundle.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes
	}
	if encodedCertificate != "" {
		certificateFacts, err := certificateFacts(encodedCertificate)
		if err != nil {
			return BundleFacts{}, fmt.Errorf("read signing certificate from cosign bundle: %w", err)
		}
		facts.Certificate = &certificateFacts
	}
	if bundle.MediaType != "" && bundle.MediaType != "application/vnd.dev.sigstore.bundle.v0.2+json" && bundle.MediaType != "application/vnd.dev.sigstore.bundle.v0.3+json" {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, fmt.Sprintf("bundle media type %q is not read by this version", bundle.MediaType))
	}
	if facts.ContentKind == "unknown" {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, "signed content format is not read by this version")
	}
	if facts.Certificate == nil {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, "bundle has no readable signing certificate")
	}
	if facts.TransparencyEntries == 0 {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, "bundle has no transparency-log entries; no-log bundle formats are not read by this version")
	}
	return facts, nil
}

// inspectBundleV2 reads the facts of an experimental v2 bundle. The origin of
// the log that issued the proof stands in the list of log identifiers, so that
// the key of that log can be found in a trusted root.
func inspectBundleV2(name string, bundle bundleJSON) BundleFacts {
	facts := BundleFacts{
		Bundle:      name,
		MediaType:   bundle.MediaType,
		ContentKind: "message-signature",
		LogIDs:      []string{},
		Format:      BundleFormatExperimentalV2,
		Notices: []string{
			"bundle v2 is an experimental format; cosign verified it, and this version reads only its media type, signed statement and log origin",
			"the bundle carries no signing certificate; the signer identity is checked by cosign and is not read from this format",
		},
	}
	if bundle.Payload != nil {
		facts.ContentKind = "in-toto-statement"
		if bundle.Payload.PayloadType != "application/vnd.in-toto+json" {
			facts.ContentKind = "unknown"
		}
	}
	material := bundle.VerificationMaterial.TransparencyLogProof
	if material == nil || material.Proof == "" {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, "bundle has no transparency-log proof")
		return facts
	}
	origin, ok := tlogProofOrigin(material.Proof)
	if !ok {
		facts.Format = BundleFormatNotReadable
		facts.Notices = append(facts.Notices, "transparency-log proof format is not read by this version")
		return facts
	}
	facts.TransparencyEntries = 1
	facts.LogIDs = append(facts.LogIDs, origin)
	if len(material.Signature) != 0 && string(material.Signature) != "null" {
		facts.Notices = append(facts.Notices, "the bundle carries a signature of a caller-held key in addition to the log proof")
	}
	return facts
}

// tlogProofOrigin returns the origin line of the checkpoint inside a
// c2sp.org/tlog-proof. The checkpoint follows the first empty line.
func tlogProofOrigin(encoded string) (string, bool) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || lines[0] != tlogProofHeader {
		return "", false
	}
	for index, line := range lines {
		if line != "" || index+1 >= len(lines) {
			continue
		}
		origin := lines[index+1]
		if origin == "" || len(origin) > 253 || strings.ContainsAny(origin, " \t\r") {
			return "", false
		}
		return origin, true
	}
	return "", false
}

func certificateFacts(encoded string) (CertificateFacts, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return CertificateFacts{}, fmt.Errorf("decode certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return CertificateFacts{}, fmt.Errorf("parse certificate: %w", err)
	}
	digest := sha256.Sum256(certificate.Raw)
	facts := CertificateFacts{
		Subject:            certificate.Subject.String(),
		Fingerprint:        hex.EncodeToString(digest[:]),
		PublicKeyAlgorithm: certificate.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: certificate.SignatureAlgorithm.String(),
	}
	if len(certificate.URIs) > 0 {
		facts.Identity = certificate.URIs[0].String()
	} else if len(certificate.EmailAddresses) > 0 {
		facts.Identity = certificate.EmailAddresses[0]
	} else if len(certificate.DNSNames) > 0 {
		facts.Identity = certificate.DNSNames[0]
	}
	switch publicKey := certificate.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if publicKey.Curve == elliptic.P256() {
			facts.PublicKeyDetails = "P-256"
		} else if publicKey.Curve == elliptic.P384() {
			facts.PublicKeyDetails = "P-384"
		} else if publicKey.Curve == elliptic.P521() {
			facts.PublicKeyDetails = "P-521"
		} else {
			facts.PublicKeyDetails = publicKey.Curve.Params().Name
		}
	case *rsa.PublicKey:
		facts.PublicKeyDetails = fmt.Sprintf("%d-bit", publicKey.N.BitLen())
	case ed25519.PublicKey:
		facts.PublicKeyDetails = "Ed25519"
	}
	return facts, nil
}

func countTimestamps(data json.RawMessage) int {
	if len(data) == 0 || string(data) == "null" {
		return 0
	}
	var value struct {
		RFC3161Timestamps []json.RawMessage `json:"rfc3161Timestamps"`
	}
	if json.Unmarshal(data, &value) != nil {
		return 0
	}
	return len(value.RFC3161Timestamps)
}
