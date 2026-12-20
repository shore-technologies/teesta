package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInspectBundleFacts(t *testing.T) {
	certificate := testBundleCertificate(t)
	path := filepath.Join(t.TempDir(), "SHA256SUMS.sigstore.json")
	bundle := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate":               map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(certificate)},
			"tlogEntries":               []any{map[string]any{"logId": map[string]any{"keyId": "log-key-id"}}},
			"timestampVerificationData": map[string]any{"rfc3161Timestamps": []any{map[string]any{"signedTimestamp": "AQ=="}}},
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_384", "digest": "AQ=="},
			"signature":     "AQ==",
		},
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0644); err != nil {
		t.Fatal(err)
	}
	facts, err := InspectBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Bundle != filepath.Base(path) || facts.Format != BundleFormatReadable || facts.ContentKind != "message-signature" || facts.DigestAlgorithm != "SHA2_384" || facts.TransparencyEntries != 1 || facts.TimestampCount != 1 || len(facts.LogIDs) != 1 || facts.LogIDs[0] != "log-key-id" {
		t.Fatalf("bundle facts = %#v", facts)
	}
	if facts.Certificate == nil || facts.Certificate.Identity != "builder@example.test" || facts.Certificate.PublicKeyAlgorithm != "ECDSA" || facts.Certificate.PublicKeyDetails != "P-384" || facts.Certificate.SignatureAlgorithm == "" {
		t.Fatalf("certificate facts = %#v", facts.Certificate)
	}
}

func TestInspectBundleMarksUnreadableContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.sigstore.json")
	bundle := `{"mediaType":"application/vnd.example.pqc.bundle.v1+json","futureSignature":{"algorithm":"ML-DSA-44"}}`
	if err := os.WriteFile(path, []byte(bundle), 0644); err != nil {
		t.Fatal(err)
	}
	facts, err := InspectBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Format != BundleFormatNotReadable || len(facts.Notices) == 0 {
		t.Fatalf("future bundle facts = %#v", facts)
	}
	if !strings.Contains(strings.Join(facts.Notices, "; "), "not read by this version") {
		t.Fatalf("future bundle has no explicit format notice: %#v", facts.Notices)
	}
}

func TestInspectTrustedRootExtractsAndMatchesKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := testBundleCertificate(t)
	path := filepath.Join(t.TempDir(), "trusted_root.json")
	root := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs": []any{map[string]any{
			"logId": map[string]any{"keyId": "log-key-id"},
			"publicKey": map[string]any{
				"rawBytes":   base64.StdEncoding.EncodeToString(publicKey),
				"keyDetails": "PKIX_ECDSA_P384_SHA_384",
				"validFor":   map[string]any{"start": "2026-01-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"},
			},
		}},
		"certificateAuthorities": []any{map[string]any{"certChain": map[string]any{"certificates": []any{map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(certificate)}}}}},
		"timestampAuthorities":   []any{map[string]any{"certChain": map[string]any{"certificates": []any{map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(certificate)}}}}},
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0644); err != nil {
		t.Fatal(err)
	}
	facts, err := InspectTrustedRoot(path, []string{"log-key-id"})
	if err != nil {
		t.Fatal(err)
	}
	if facts.MediaType == "" || len(facts.Keys) != 3 || facts.Keys[0].Purpose != "transparency-log" || !facts.Keys[0].MatchesLog || facts.Keys[0].PublicKeyAlgorithm != "ECDSA" || facts.Keys[0].PublicKeyDetails != "P-384" {
		t.Fatalf("trusted-root facts = %#v", facts)
	}
	if facts.Keys[1].Purpose != "certificate-authority" || facts.Keys[2].Purpose != "timestamp-authority" {
		t.Fatalf("authority facts = %#v", facts.Keys)
	}
}

// testLogProof is a transparency-log proof in the layout of the experimental
// v2 bundle: the checkpoint, whose first line is the origin of the log,
// follows the first empty line.
func testLogProof(origin string) string {
	proof := "c2sp.org/tlog-proof@v1\nextra aWRlbnRpdHk6YnVpbGRlckBleGFtcGxlLnRlc3Q=\nindex 7\nq83vEjRWeJA=\n\n" + origin + "\n8\nq83vEjRWeJA=\n\n\u2014 " + origin + " c2ln\n"
	return base64.StdEncoding.EncodeToString([]byte(proof))
}

func TestInspectExperimentalV2Bundle(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	proof := testLogProof("pqc.log.example.test")
	signature := write("signature.json", `{"mediaType":"`+BundleV2MediaType+`","verificationMaterial":{"transparencyLogProof":{"proof":"`+proof+`"}}}`)
	facts, err := InspectBundle(signature)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Format != BundleFormatExperimentalV2 || facts.ContentKind != "message-signature" || facts.TransparencyEntries != 1 || facts.Certificate != nil || facts.TimestampCount != 0 {
		t.Fatalf("signature bundle facts = %#v", facts)
	}
	if len(facts.LogIDs) != 1 || facts.LogIDs[0] != "pqc.log.example.test" {
		t.Fatalf("log origin = %#v", facts.LogIDs)
	}
	if notices := strings.Join(facts.Notices, "; "); !strings.Contains(notices, "experimental format") || !strings.Contains(notices, "no signing certificate") {
		t.Fatalf("notices = %#v", facts.Notices)
	}

	statement := write("statement.json", `{"mediaType":"`+BundleV2MediaType+`","verificationMaterial":{"transparencyLogProof":{"proof":"`+proof+`","signature":{"signature":"c2ln"}}},"payload":{"payloadType":"application/vnd.in-toto+json","payload":"e30="}}`)
	facts, err = InspectBundle(statement)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Format != BundleFormatExperimentalV2 || facts.ContentKind != "in-toto-statement" || !strings.Contains(strings.Join(facts.Notices, "; "), "caller-held key") {
		t.Fatalf("statement bundle facts = %#v", facts)
	}

	for name, content := range map[string]string{
		"no proof":        `{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{}}`,
		"not base64":      `{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"%%%"}}}`,
		"another header":  `{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"` + base64.StdEncoding.EncodeToString([]byte("c2sp.org/other@v1\n\nlog.example.test\n")) + `"}}}`,
		"no checkpoint":   `{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"` + base64.StdEncoding.EncodeToString([]byte("c2sp.org/tlog-proof@v1\nindex 1\n")) + `"}}}`,
		"origin with gap": `{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"` + base64.StdEncoding.EncodeToString([]byte("c2sp.org/tlog-proof@v1\n\nlog example\n")) + `"}}}`,
	} {
		facts, err := InspectBundle(write("bad.json", content))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if facts.Format != BundleFormatNotReadable || facts.TransparencyEntries != 0 || len(facts.LogIDs) != 0 {
			t.Errorf("%s: facts = %#v", name, facts)
		}
	}
}

func TestTrustedRootNamesAKeyTypeItCannotParse(t *testing.T) {
	dir := t.TempDir()
	classical := filepath.Join(dir, "classical.example.test", "targets", "trusted_root.json")
	postQuantum := filepath.Join(dir, "pqc.example.test", "targets", "trusted_root.json")
	for path, content := range map[string]string{
		classical:   `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[{"baseUrl":"https://classical.log.example.test","logId":{"keyId":"AQ=="}}]}`,
		postQuantum: `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[{"baseUrl":"https://pqc.log.example.test","logId":{"keyId":"Ag=="},"publicKey":{"rawBytes":"` + base64.StdEncoding.EncodeToString([]byte("not a key this Go version parses")) + `","keyDetails":"ML_DSA_44"}}]}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if got := FindTrustedRootFor(dir, []string{"pqc.log.example.test"}); got != postQuantum {
		t.Fatalf("root for the post-quantum log = %q, want %q", got, postQuantum)
	}
	if got := FindTrustedRootFor(dir, []string{"AQ=="}); got != classical {
		t.Fatalf("root for the classical log = %q, want %q", got, classical)
	}
	if got := FindTrustedRootFor(dir, []string{"unknown"}); got != classical {
		t.Fatalf("root without a match = %q, want the first one, %q", got, classical)
	}
	if got := FindTrustedRootFor(t.TempDir(), nil); got != "" {
		t.Fatalf("empty cache resolved to %q", got)
	}
	facts, err := InspectTrustedRoot(postQuantum, []string{"pqc.log.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Keys) != 1 || !facts.Keys[0].MatchesLog || facts.Keys[0].PublicKeyAlgorithm != "ML_DSA_44" || facts.Keys[0].PublicKeyDetails != keyDetailsOfTrustedRoot {
		t.Fatalf("post-quantum log key facts = %#v", facts.Keys)
	}
	unnamed := filepath.Join(dir, "unnamed.json")
	if err := os.WriteFile(unnamed, []byte(`{"tlogs":[{"publicKey":{"rawBytes":"AAAA"}}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectTrustedRoot(unnamed, nil); err == nil {
		t.Fatal("a key that is neither parsed nor named was accepted")
	}
}

func TestFindTrustedRoot(t *testing.T) {
	dir := t.TempDir()
	if got := FindTrustedRoot(dir); got != "" {
		t.Fatalf("empty cache root resolved to %q", got)
	}
	path := filepath.Join(dir, "targets", "trusted_root.json")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := FindTrustedRoot(dir); got != path {
		t.Fatalf("trusted root path = %q, want %q", got, path)
	}
}

func testBundleCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: "TEESTA test signer"},
		EmailAddresses: []string{"builder@example.test"},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
