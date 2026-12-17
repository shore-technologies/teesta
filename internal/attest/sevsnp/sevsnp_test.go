package sevsnp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
)

var fixtureMeasurement = bytes.Repeat([]byte{0xc4}, 48)

func rootBundle(certificates ...*x509.Certificate) []byte {
	var bundle bytes.Buffer
	for _, certificate := range certificates {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	return bundle.Bytes()
}

func linkStatus(claims attest.Claims, name string) string {
	for _, link := range claims.Links {
		if link.Name == name {
			return link.Status
		}
	}
	return ""
}

func TestAppraiseVCEKReportUnderTheEmulationRoot(t *testing.T) {
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	evidence := fixture.Evidence
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: fixture.VCEKRoot})
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if claims.Rooted != attest.RootedEmulation || claims.KeyType != "VCEK" || claims.Debug {
		t.Fatalf("claims = %#v", claims)
	}
	if claims.Measurements["LAUNCH_DIGEST"] != hex.EncodeToString(fixtureMeasurement) {
		t.Fatalf("LAUNCH_DIGEST = %s", claims.Measurements["LAUNCH_DIGEST"])
	}
	for _, name := range []string{"vendor-chain", "report-signature", "freshness", "appraisal-policy"} {
		if linkStatus(claims, name) != attest.StatusPass {
			t.Errorf("link %s = %q", name, linkStatus(claims, name))
		}
	}
	if len(claims.Chain) != 3 || !strings.Contains(claims.Chain[0].Subject, "ARK-") || !strings.Contains(claims.Chain[1].Subject, "CN=SEV-Milan") || len(claims.Chain[2].Fingerprint) != 64 {
		t.Fatalf("chain = %#v", claims.Chain)
	}
	if claims.TCB["reported"] != "0x0a04000000000302" || claims.TCB["launch"] != "0x0a04000000000302" {
		t.Fatalf("TCB = %#v", claims.TCB)
	}
}

func TestPinnedRootsHoldAMDsChainsForVCEKAndVLEK(t *testing.T) {
	roots, err := pinnedRoots()
	if err != nil {
		t.Fatal(err)
	}
	// SHA-256 fingerprints of AMD's root keys, as published with the chains
	// at kdsintf.amd.com/vcek/v1/<line>/cert_chain.
	arks := map[string]string{
		"Milan": "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
		"Genoa": "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
		"Turin": "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
	}
	for line, fingerprint := range arks {
		if len(roots[line]) != 1 {
			t.Fatalf("%s roots = %d", line, len(roots[line]))
		}
		certs := roots[line][0].ProductCerts
		if describe(certs.Ark).Fingerprint != fingerprint {
			t.Errorf("%s ARK fingerprint = %s", line, describe(certs.Ark).Fingerprint)
		}
		if certs.Ask.Subject.CommonName != "SEV-"+line || certs.Asvk.Subject.CommonName != "SEV-VLEK-"+line {
			t.Errorf("%s intermediates = %q, %q", line, certs.Ask.Subject.CommonName, certs.Asvk.Subject.CommonName)
		}
		for _, intermediate := range []*x509.Certificate{certs.Ask, certs.Asvk} {
			if err := intermediate.CheckSignatureFrom(certs.Ark); err != nil {
				t.Errorf("%s %s is not signed by the ARK: %v", line, intermediate.Subject.CommonName, err)
			}
		}
		if err := certs.Ark.CheckSignatureFrom(certs.Ark); err != nil {
			t.Errorf("%s ARK is not self-signed: %v", line, err)
		}
	}
}

func TestAppraiseVLEKReportNeedsTheVLEKChain(t *testing.T) {
	fixture := sevsnptest.New(t, sevsnptest.Options{VLEK: true})
	evidence := fixture.Evidence
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if claims.KeyType != "VLEK" || claims.Rooted != attest.RootedEmulation || linkStatus(claims, "vendor-chain") != attest.StatusPass {
		t.Fatalf("claims = %#v", claims)
	}
	if len(claims.Chain) != 3 || !strings.Contains(claims.Chain[1].Subject, "SEV-VLEK-") {
		t.Fatalf("chain = %#v", claims.Chain)
	}

	claims, err = NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: fixture.VCEKRoot})
	if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusFail || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("VLEK report passed against the VCEK chain only: %#v, %v", claims, err)
	}
	if claims.KeyType != "VLEK" {
		t.Fatalf("key type = %q", claims.KeyType)
	}
	if len(claims.Measurements) != 0 {
		t.Fatalf("measurements were reported from an unverified report: %#v", claims.Measurements)
	}
}

func TestAppraiseRejectsTheTestChainWithoutAnEmulationRoot(t *testing.T) {
	evidence := sevsnptest.New(t, sevsnptest.Options{}).Evidence
	// An empty collateral directory keeps the appraisal offline.
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{CollateralDir: t.TempDir()})
	if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusFail {
		t.Fatalf("test chain passed against AMD's roots: %#v, %v", claims, err)
	}
	if claims.Rooted != attest.RootedUnsigned || len(claims.Measurements) != 0 {
		t.Fatalf("claims = %#v", claims)
	}
}

func otherRoot(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	make := func(name string, parent *x509.Certificate) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: name, Organization: []string{"another test chain"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	ark := make("ARK-Milan", nil)
	return rootBundle(ark, make("SEV-Milan", ark))
}

func TestAppraiseRejectsBrokenEvidence(t *testing.T) {
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	evidence, root := fixture.Evidence, fixture.VCEKRoot

	replayed := evidence
	replayed.Nonce = bytes.Repeat([]byte{0x01}, 32)
	otherKey := evidence
	otherKey.KeyHash = bytes.Repeat([]byte{0x02}, attest.KeyHashSize)
	noKey := evidence
	noKey.KeyHash = nil
	modified := evidence
	modified.Report = append([]byte(nil), evidence.Report...)
	modified.Report[0x90] ^= 0x01
	truncated := evidence
	truncated.Report = evidence.Report[:100]
	otherTEE := evidence
	otherTEE.TEE = "tdx"

	for name, item := range map[string]struct {
		evidence attest.Evidence
		options  attest.Options
		link     string
	}{
		"replayed nonce":   {replayed, attest.Options{EmulationRoot: root}, "freshness"},
		"other key hash":   {otherKey, attest.Options{EmulationRoot: root}, "freshness"},
		"dropped key hash": {noKey, attest.Options{EmulationRoot: root}, "freshness"},
		"modified report":  {modified, attest.Options{EmulationRoot: root}, "report-signature"},
		"truncated report": {truncated, attest.Options{EmulationRoot: root}, "report-format"},
		"other TEE":        {otherTEE, attest.Options{EmulationRoot: root}, "report-format"},
		"wrong root":       {evidence, attest.Options{EmulationRoot: otherRoot(t)}, "vendor-chain"},
		"root without CA":  {evidence, attest.Options{EmulationRoot: fixture.VCEKRoot[:bytes.Index(fixture.VCEKRoot[1:], []byte("-----BEGIN"))+1]}, "vendor-chain"},
		"root not PEM":     {evidence, attest.Options{EmulationRoot: []byte("not a certificate")}, "vendor-chain"},
		"TCB too low":      {evidence, attest.Options{EmulationRoot: root, MinimumTCB: "0x0b04000000000302"}, "appraisal-policy"},
		"malformed TCB":    {evidence, attest.Options{EmulationRoot: root, MinimumTCB: "12"}, "appraisal-policy"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := NewAppraiser().Appraise(context.Background(), item.evidence, item.options)
			if err == nil {
				t.Fatalf("evidence passed: %#v", claims)
			}
			if linkStatus(claims, item.link) != attest.StatusFail {
				t.Fatalf("link %s did not fail: %#v (%v)", item.link, claims.Links, err)
			}
			if len(claims.Measurements) != 0 {
				t.Fatalf("measurements were reported for rejected evidence: %#v", claims.Measurements)
			}
		})
	}

	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: root, MinimumTCB: "0x0a04000000000302"})
	if err != nil || linkStatus(claims, "appraisal-policy") != attest.StatusPass {
		t.Fatalf("TCB equal to the minimum was rejected: %v", err)
	}
}

func TestAppraiseRejectsDebugUnlessAllowed(t *testing.T) {
	fixture := sevsnptest.New(t, sevsnptest.Options{Debug: true})
	evidence, root := fixture.Evidence, fixture.VCEKRoot
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: root})
	if err == nil || !claims.Debug || linkStatus(claims, "appraisal-policy") != attest.StatusFail || len(claims.Measurements) != 0 {
		t.Fatalf("debug report passed: %#v, %v", claims, err)
	}
	claims, err = NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: root, AllowDebug: true})
	if err != nil || !claims.Debug || claims.Measurements["LAUNCH_DIGEST"] == "" {
		t.Fatalf("allowed debug report: %#v, %v", claims, err)
	}
}

func TestVerifyAndInspectThroughTheRegistry(t *testing.T) {
	if err := attest.RegisterAppraiser(NewAppraiser()); err != nil {
		t.Fatal(err)
	}
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	evidence := fixture.Evidence
	options := attest.Options{EmulationRoot: fixture.VCEKRoot}
	expected := attest.MeasurementFile{Target: "sev-snp", Family: "sev", Measurements: map[string]attest.Measurement{
		"LAUNCH_DIGEST": {Status: "computed", Algorithm: "sha384", Value: hex.EncodeToString(fixtureMeasurement)},
	}}
	verdict := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "VCEK" {
		t.Fatalf("verdict:\n%s", verdict.Text())
	}
	if !strings.Contains(verdict.Text(), "measurement LAUNCH_DIGEST: match") || !strings.Contains(verdict.Text(), "NOT rooted in hardware: emulation") {
		t.Fatalf("verdict text:\n%s", verdict.Text())
	}

	expected.Measurements["LAUNCH_DIGEST"] = attest.Measurement{Status: "computed", Algorithm: "sha384", Value: strings.Repeat("00", 48)}
	if other := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options); other.Passed() {
		t.Fatalf("evidence passed for another build:\n%s", other.Text())
	}
	if hardware := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, attest.Options{CollateralDir: t.TempDir()}); hardware.Passed() || hardware.Rooted != attest.RootedUnsigned {
		t.Fatalf("evidence passed without the emulation root:\n%s", hardware.Text())
	}

	inspected := attest.Inspect(context.Background(), evidence, evidence.Nonce, options)
	if !inspected.Passed() || len(inspected.Measurements) != 1 || inspected.Measurements[0].Status != "not-compared" {
		t.Fatalf("inspect:\n%s", inspected.Text())
	}
	if attest.Inspect(context.Background(), evidence, bytes.Repeat([]byte{9}, 32), options).Passed() {
		t.Fatal("inspect passed with another nonce")
	}
	if attest.Inspect(context.Background(), evidence, evidence.Nonce, attest.Options{CollateralDir: t.TempDir()}).Passed() {
		t.Fatal("inspect passed for a test chain without the emulation root")
	}
}

type failingProvider struct{}

func (failingProvider) GetRawQuote([64]byte) ([]uint8, error) {
	return nil, errors.New("firmware busy")
}

func TestCollectorReportsUnavailableInterfacesAndErrors(t *testing.T) {
	missing := &Collector{provider: func() (QuoteProvider, error) { return nil, errors.New("no device") }}
	if available, detail := missing.Available(); available || !strings.Contains(detail, "no device") {
		t.Fatalf("Available() = %t, %q", available, detail)
	}
	if _, _, err := missing.Collect(context.Background(), [64]byte{}); err == nil {
		t.Fatal("Collect succeeded without a device")
	}
	failing := NewCollectorWithProvider(failingProvider{})
	if available, _ := failing.Available(); !available {
		t.Fatal("provider was reported as unavailable")
	}
	if _, _, err := failing.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "firmware busy") {
		t.Fatalf("Collect error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := failing.Collect(cancelled, [64]byte{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect with a cancelled context = %v", err)
	}
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	collected, err := attest.CollectEvidence(context.Background(), NewCollectorWithProvider(fixture.Provider), fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAppraiser().Appraise(context.Background(), collected, attest.Options{EmulationRoot: fixture.Root}); err != nil {
		t.Fatalf("collected evidence does not appraise: %v", err)
	}
	if NewCollector().TEE() != TEE {
		t.Fatal("collector TEE name")
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (transport roundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestCachedGetterCachesAndStaysOffline(t *testing.T) {
	const url = "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain"
	requests := 0
	client := &http.Client{Transport: roundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader("chain"))}, nil
	})}
	toolsDir := t.TempDir()
	getter := CachedGetter{ToolsDir: toolsDir, Client: client}
	for range 2 {
		data, err := getter.Get(url)
		if err != nil || string(data) != "chain" {
			t.Fatalf("Get = %q, %v", data, err)
		}
	}
	if requests != 1 {
		t.Fatalf("collateral was fetched %d times, want 1", requests)
	}
	cached := filepath.Join(toolsDir, "attestation", "amd", CacheFilename(url))
	if info, err := os.Stat(cached); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("cache file: %v, %v", info, err)
	}

	offline := CachedGetter{CollateralDir: filepath.Join(toolsDir, "attestation", "amd"), Offline: true, Client: client}
	if data, err := offline.Get(url); err != nil || string(data) != "chain" {
		t.Fatalf("offline Get = %q, %v", data, err)
	}
	if _, err := offline.Get("https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain"); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("offline miss error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("offline getter used the network")
	}

	for _, bad := range []string{"http://kdsintf.amd.com/x", "https://example.com/vcek", "://"} {
		if _, err := getter.Get(bad); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("Get(%q) error = %v", bad, err)
		}
	}
	failing := CachedGetter{ToolsDir: t.TempDir(), Client: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader(""))}, nil
	})}}
	if _, err := failing.Get(url); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("HTTP error = %v", err)
	}
}

func TestCollectorFallsBackToTheEmulatorPortOutsideSEVSNP(t *testing.T) {
	port := filepath.Join(t.TempDir(), "vport0p1")
	collector := &Collector{
		provider: func() (QuoteProvider, error) { return nil, errors.New("no device") },
		emulator: func() (string, bool) { return port, true },
	}
	available, detail := collector.Available()
	if !available || !strings.Contains(detail, "emulator port "+port) || !strings.Contains(detail, "test-only chain") {
		t.Fatalf("Available() = %t, %q", available, detail)
	}
	// The port has no device node here: the collection goes to the port, not
	// to the SEV-SNP interface.
	if _, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "open emulator port") {
		t.Fatalf("Collect error = %v", err)
	}

	// A real guest interface wins over the port.
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	real := &Collector{
		provider: func() (QuoteProvider, error) { return fixture.Provider, nil },
		emulator: func() (string, bool) { return port, true },
	}
	if available, detail := real.Available(); !available || strings.Contains(detail, "emulator") {
		t.Fatalf("Available() with a guest interface = %t, %q", available, detail)
	}
	if _, err := attest.CollectEvidence(context.Background(), real, fixture.Request); err != nil {
		t.Fatalf("collection through the guest interface: %v", err)
	}
}

func TestNewCollectorNeedsTheGuestDeviceOrTheEmulatorPort(t *testing.T) {
	if _, err := os.Stat(guestDevice); err == nil {
		t.Skip("this machine is an SEV-SNP guest")
	}
	collector := NewCollector()
	collector.emulator = func() (string, bool) { return "", false }
	if available, detail := collector.Available(); available || !strings.Contains(detail, guestDevice) {
		t.Fatalf("Available() = %t, %q", available, detail)
	}
}
