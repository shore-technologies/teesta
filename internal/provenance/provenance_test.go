package provenance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/signing"
)

func TestCreateAndValidateStatement(t *testing.T) {
	dir := writeOutput(t, true)
	bundleData, err := os.ReadFile(filepath.Join(dir, PayloadBundle))
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)
	verification := &PayloadVerification{
		Verified: true, PayloadDigest: "sha256:" + digest([]byte("demo binary")),
		BundleDigest: "sha256:" + digest(bundleData), Bundle: PayloadBundle, Instance: "private",
		RequiredIdentity: "builder@example.test", RequiredOIDCIssuer: "https://issuer.example.test",
		SignerIdentity: "https://release.example.test", SignerOIDCIssuer: "https://issuer.example.test",
	}
	statement, err := Create(dir, Options{
		TeestaVersion: "1.2.3", CosignVersion: "3.1.6", Settings: map[string]string{"debug": "true"},
		StartedOn: started, Payload: verification,
	})
	if err != nil {
		t.Fatal(err)
	}
	statementPath := filepath.Join(dir, StatementFilename)
	fromDisk, err := ReadStatement(statementPath)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, BundleFilename)
	writeBundle(t, bundlePath, statement)
	signed, err := ReadBundleStatement(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Validate(dir, fromDisk, signed)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || !record.Verified || record.Instance != "private" {
		t.Fatalf("payload verification record = %#v", record)
	}
	if statement.Predicate.BuildDefinition.BuildType != BuildType || statement.PredicateType != PredicateType {
		t.Fatalf("statement does not use SLSA provenance v1: %#v", statement)
	}
	statementJSON, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(statementJSON), `"debug":"true"`) {
		t.Fatal("statement exposed a raw setting value")
	}
	if len(statement.Subject) != 5 {
		t.Fatalf("statement subjects = %#v, want checksums, artifact, manifest, measurements and payload bundle", statement.Subject)
	}
}

func TestValidateRejectsChangedSignedStatementAndMeasurements(t *testing.T) {
	dir := writeOutput(t, false)
	statement, err := Create(dir, Options{TeestaVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(dir, statement, Statement{}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("statement mismatch error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "measurements.json"))
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), "expected", "tampered", 1))
	if err := os.WriteFile(filepath.Join(dir, "measurements.json"), data, 0644); err != nil {
		t.Fatal(err)
	}
	if err := signing.AddFileToChecksums(dir, "measurements.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(dir, statement, statement); err == nil {
		t.Fatalf("changed measurement error = %v", err)
	}
}

func TestValidateRejectsManifestDependencyMismatch(t *testing.T) {
	dir := writeOutput(t, false)
	statement, err := Create(dir, Options{TeestaVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	statement.Predicate.BuildDefinition.ResolvedDependencies[0].Digest["sha256"] = strings.Repeat("0", 64)
	if _, err := Validate(dir, statement, statement); err == nil || !strings.Contains(err.Error(), "dependency") {
		t.Fatalf("dependency mismatch error = %v", err)
	}
}

func TestReadBundleStatementRequiresDSSEPayload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBundleStatement(path); err == nil || !strings.Contains(err.Error(), "no DSSE payload") {
		t.Fatalf("bundle error = %v", err)
	}
}

func writeOutput(t *testing.T, payload bool) string {
	t.Helper()
	dir := t.TempDir()
	artifact := []byte("kernel artifact")
	if err := os.WriteFile(filepath.Join(dir, "kernel.bin"), artifact, 0644); err != nil {
		t.Fatal(err)
	}
	measurementsBytes := []byte(`{"target":"sev-snp","family":"sev","measurements":{"measurement":{"status":"computed","algorithm":"sha384","value":"expected","method":"fixture"}}}` + "\n")
	if err := os.WriteFile(filepath.Join(dir, "measurements.json"), measurementsBytes, 0644); err != nil {
		t.Fatal(err)
	}
	inputs := []map[string]string{{"name": "kernel", "kind": "file", "reference": "linux", "digest": "sha256:" + digest(artifact)}}
	if payload {
		binary := []byte("demo binary")
		bundle := testPayloadBundle(t, "https://release.example.test", "https://issuer.example.test")
		if err := os.WriteFile(filepath.Join(dir, "demo"), binary, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, PayloadBundle), bundle, 0644); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, map[string]string{"name": "payload", "kind": "binary", "reference": "demo", "digest": "sha256:" + digest(binary)})
	}
	manifestValue := map[string]any{
		"target": "sev-snp", "family": "sev", "payload": map[string]string{"kind": "binary", "reference": "demo"},
		"inputs": inputs, "tools": map[string]string{"packer": "1.16.3"},
		"artifacts":    []map[string]any{{"name": "kernel.bin", "sha256": digest(artifact), "size": len(artifact)}},
		"measurements": "measurements.json",
	}
	manifestBytes, err := json.MarshalIndent(manifestValue, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifestBytes, 0644); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		digest(artifact) + "  kernel.bin",
		digest(measurementsBytes) + "  measurements.json",
		digest(manifestBytes) + "  manifest.json",
	}
	if payload {
		bundleData, err := os.ReadFile(filepath.Join(dir, PayloadBundle))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, digest(bundleData)+"  "+PayloadBundle)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := signing.VerifyChecksums(dir); err != nil {
		t.Fatalf("invalid test fixture: %v", err)
	}
	return dir
}

func writeBundle(t *testing.T, path string, statement Statement) {
	t.Helper()
	payload, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	bundle := fmt.Sprintf(`{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":%q,"signatures":[]}}`, base64.StdEncoding.EncodeToString(payload))
	if err := os.WriteFile(path, []byte(bundle), 0644); err != nil {
		t.Fatal(err)
	}
}

func testPayloadBundle(t *testing.T, identity, issuer string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityURL, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	issuerValue, err := asn1.Marshal(issuer)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: identity},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{identityURL},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: issuerValue}},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf(`{"verificationMaterial":{"certificate":{"rawBytes":%q}}}`, base64.StdEncoding.EncodeToString(certificate)))
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
