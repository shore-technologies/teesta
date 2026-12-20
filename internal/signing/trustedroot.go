package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type TrustedKeyFacts struct {
	Purpose            string `json:"purpose"`
	ID                 string `json:"id,omitempty"`
	KeyDetails         string `json:"keyDetails,omitempty"`
	Subject            string `json:"subject,omitempty"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm,omitempty"`
	PublicKeyDetails   string `json:"publicKeyDetails,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
	ValidFrom          string `json:"validFrom,omitempty"`
	ValidUntil         string `json:"validUntil,omitempty"`
	MatchesLog         bool   `json:"matchesLog,omitempty"`
}

type TrustedRootFacts struct {
	Path      string            `json:"path,omitempty"`
	MediaType string            `json:"mediaType,omitempty"`
	Keys      []TrustedKeyFacts `json:"keys"`
	Notices   []string          `json:"notices"`
}

type trustedRootJSON struct {
	MediaType string `json:"mediaType"`
	Tlogs     []struct {
		BaseURL string `json:"baseUrl"`
		LogID   struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
		PublicKey struct {
			RawBytes   string `json:"rawBytes"`
			KeyDetails string `json:"keyDetails"`
			ValidFor   struct {
				Start string `json:"start"`
				End   string `json:"end"`
			} `json:"validFor"`
		} `json:"publicKey"`
	} `json:"tlogs"`
	CertificateAuthorities []struct {
		CertChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
	} `json:"certificateAuthorities"`
	TimestampAuthorities []struct {
		CertChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
	} `json:"timestampAuthorities"`
}

// FindTrustedRoot locates the cached public root for an instance. A private
// instance supplies its trusted root directly and does not use this function.
func FindTrustedRoot(tufRoot string) string {
	for _, candidate := range []string{
		filepath.Join(tufRoot, "trusted_root.json"),
		filepath.Join(tufRoot, "targets", "trusted_root.json"),
	} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

// FindTrustedRootFor locates the cached public root of an instance that
// holds the key of one of the given logs. cosign keeps one directory per TUF
// repository under its cache directory, and a cosign with post-quantum support
// keeps two repositories. Without a match the first root found is returned.
func FindTrustedRootFor(tufRoot string, logIDs []string) string {
	candidates := []string{}
	if direct := FindTrustedRoot(tufRoot); direct != "" {
		candidates = append(candidates, direct)
	}
	nested, _ := filepath.Glob(filepath.Join(tufRoot, "*", "targets", "trusted_root.json"))
	sort.Strings(nested)
	for _, candidate := range nested {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	for _, candidate := range candidates {
		facts, err := InspectTrustedRoot(candidate, logIDs)
		if err != nil {
			continue
		}
		for _, key := range facts.Keys {
			if key.MatchesLog {
				return candidate
			}
		}
	}
	return candidates[0]
}

// InspectTrustedRoot extracts public-key facts from a verified Sigstore
// trusted-root file. Log keys are marked when their key ID, or the host name
// of their base URL, is among the log identifiers of the bundle; this function
// verifies no signatures or trust-root metadata.
func InspectTrustedRoot(path string, logIDs []string) (TrustedRootFacts, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TrustedRootFacts{}, fmt.Errorf("read trusted root: %w", err)
	}
	if len(data) > maxBundleSize {
		return TrustedRootFacts{}, fmt.Errorf("trusted root exceeds 16 MiB")
	}
	var root trustedRootJSON
	if err := json.Unmarshal(data, &root); err != nil {
		return TrustedRootFacts{}, fmt.Errorf("parse trusted root: %w", err)
	}
	facts := TrustedRootFacts{Path: path, MediaType: root.MediaType, Keys: []TrustedKeyFacts{}, Notices: []string{}}
	logSet := make(map[string]struct{}, len(logIDs))
	for _, id := range logIDs {
		logSet[strings.TrimSpace(id)] = struct{}{}
	}
	for _, log := range root.Tlogs {
		key := TrustedKeyFacts{Purpose: "transparency-log", ID: log.LogID.KeyID, KeyDetails: log.PublicKey.KeyDetails, ValidFrom: log.PublicKey.ValidFor.Start, ValidUntil: log.PublicKey.ValidFor.End}
		_, key.MatchesLog = logSet[key.ID]
		if host := logHost(log.BaseURL); host != "" && !key.MatchesLog {
			_, key.MatchesLog = logSet[host]
			if key.ID == "" {
				key.ID = host
			}
		}
		if log.PublicKey.RawBytes != "" {
			if err := setTrustedPublicKeyFacts(&key, log.PublicKey.RawBytes); err != nil {
				if key.KeyDetails == "" {
					return TrustedRootFacts{}, fmt.Errorf("read transparency-log key %q: %w", key.ID, err)
				}
				// A key type that this Go version does not parse is named by
				// the key details that the trusted root states for it.
				key.PublicKeyAlgorithm, key.PublicKeyDetails = key.KeyDetails, keyDetailsOfTrustedRoot
			}
		}
		facts.Keys = append(facts.Keys, key)
	}
	for _, authority := range root.CertificateAuthorities {
		for _, certificate := range authority.CertChain.Certificates {
			key, err := trustedCertificateFacts("certificate-authority", certificate.RawBytes)
			if err != nil {
				return TrustedRootFacts{}, err
			}
			facts.Keys = append(facts.Keys, key)
		}
	}
	for _, authority := range root.TimestampAuthorities {
		for _, certificate := range authority.CertChain.Certificates {
			key, err := trustedCertificateFacts("timestamp-authority", certificate.RawBytes)
			if err != nil {
				return TrustedRootFacts{}, err
			}
			facts.Keys = append(facts.Keys, key)
		}
	}
	if len(facts.Keys) == 0 {
		facts.Notices = append(facts.Notices, "trusted-root key format is not read by this version")
	}
	if len(logSet) > 0 {
		matched := false
		for _, key := range facts.Keys {
			matched = matched || key.MatchesLog
		}
		if !matched {
			facts.Notices = append(facts.Notices, "no trusted-root transparency-log key matched a log ID in the bundle")
		}
	}
	return facts, nil
}

// keyDetailsOfTrustedRoot marks a key algorithm that was taken from the key
// details of the trusted root and not from the key itself.
const keyDetailsOfTrustedRoot = "(key details of the trusted root)"

func logHost(baseURL string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func setTrustedPublicKeyFacts(facts *TrustedKeyFacts, encoded string) error {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode public key: %w", err)
	}
	publicKey, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	setPublicKeyFacts(facts, publicKey)
	return nil
}

func trustedCertificateFacts(purpose, encoded string) (TrustedKeyFacts, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return TrustedKeyFacts{}, fmt.Errorf("decode %s certificate: %w", purpose, err)
	}
	certificate, err := x509.ParseCertificate(data)
	if err != nil {
		return TrustedKeyFacts{}, fmt.Errorf("parse %s certificate: %w", purpose, err)
	}
	facts := TrustedKeyFacts{Purpose: purpose, Subject: certificate.Subject.String(), SignatureAlgorithm: certificate.SignatureAlgorithm.String(), ValidFrom: certificate.NotBefore.UTC().Format("2006-01-02T15:04:05Z"), ValidUntil: certificate.NotAfter.UTC().Format("2006-01-02T15:04:05Z")}
	setPublicKeyFacts(&facts, certificate.PublicKey)
	return facts, nil
}

func setPublicKeyFacts(facts *TrustedKeyFacts, publicKey any) {
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		facts.PublicKeyAlgorithm = "ECDSA"
		switch key.Curve {
		case elliptic.P256():
			facts.PublicKeyDetails = "P-256"
		case elliptic.P384():
			facts.PublicKeyDetails = "P-384"
		case elliptic.P521():
			facts.PublicKeyDetails = "P-521"
		default:
			facts.PublicKeyDetails = key.Curve.Params().Name
		}
	case *rsa.PublicKey:
		facts.PublicKeyAlgorithm = "RSA"
		facts.PublicKeyDetails = fmt.Sprintf("%d-bit", key.N.BitLen())
	case ed25519.PublicKey:
		facts.PublicKeyAlgorithm = "Ed25519"
		facts.PublicKeyDetails = "Ed25519"
	default:
		if facts.KeyDetails != "" {
			facts.PublicKeyAlgorithm, facts.PublicKeyDetails = facts.KeyDetails, keyDetailsOfTrustedRoot
		} else {
			facts.PublicKeyAlgorithm = fmt.Sprintf("%T", publicKey)
		}
	}
}
