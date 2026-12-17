package tdx_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	testcases "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
	"github.com/shore-technologies/teesta/internal/attest/tdx/tdxtest"
	"github.com/shore-technologies/teesta/internal/emulate"
)

func appraise(t *testing.T, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	t.Helper()
	return tdx.NewAppraiser().Appraise(context.Background(), evidence, options)
}

func linkStatus(claims attest.Claims, name string) string {
	for _, link := range claims.Links {
		if link.Name == name {
			return link.Status
		}
	}
	return ""
}

func linkDetail(claims attest.Claims, name string) string {
	for _, link := range claims.Links {
		if link.Name == name {
			return link.Detail
		}
	}
	return ""
}

func linkNames(claims attest.Claims) string {
	names := make([]string, 0, len(claims.Links))
	for _, link := range claims.Links {
		names = append(names, link.Name+":"+link.Status)
	}
	return strings.Join(names, " ")
}

// requireFailure checks that the appraisal failed at the link, with every
// link before it passed, and that it reports no measurements.
func requireFailure(t *testing.T, claims attest.Claims, err error, link, detail string) {
	t.Helper()
	if err == nil {
		t.Fatalf("appraisal passed: %s", linkNames(claims))
	}
	if len(claims.Links) == 0 {
		t.Fatalf("appraisal failed without a link: %v", err)
	}
	last := claims.Links[len(claims.Links)-1]
	if last.Name != link || last.Status != attest.StatusFail || !strings.Contains(last.Detail, detail) {
		t.Fatalf("failed link = %s: %s (%s), want %s with %q", last.Name, last.Status, last.Detail, link, detail)
	}
	for _, earlier := range claims.Links[:len(claims.Links)-1] {
		if earlier.Status == attest.StatusFail {
			t.Fatalf("links = %s", linkNames(claims))
		}
	}
	if len(claims.Measurements) != 0 {
		t.Fatalf("failed evidence reports measurements: %v", claims.Measurements)
	}
}

func withReport(evidence attest.Evidence, report []byte) attest.Evidence {
	evidence.Report = report
	return evidence
}

func TestAppraiseAValidQuote(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	appraiser := tdx.NewAppraiser()
	if appraiser.TEE() != "tdx" || !reflect.DeepEqual(appraiser.Registers(), []string{"MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3"}) {
		t.Fatalf("appraiser of %q with registers %v", appraiser.TEE(), appraiser.Registers())
	}
	claims, err := appraise(t, fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil {
		t.Fatalf("%v: %s", err, linkNames(claims))
	}
	if got := linkNames(claims); got != "vendor-chain:pass report-signature:pass tcb-status:not-checked freshness:pass appraisal-policy:pass" {
		t.Fatalf("links = %s", got)
	}
	if claims.Rooted != attest.RootedEmulation || claims.Debug || claims.KeyType != "Intel PCK" {
		t.Fatalf("rooted %q, debug %v, key type %q", claims.Rooted, claims.Debug, claims.KeyType)
	}
	if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, "test-only emulation root; not an Intel root") {
		t.Fatalf("vendor-chain detail = %q", detail)
	}
	if !reflect.DeepEqual(claims.Measurements, fixture.Measurements) || len(claims.Measurements) != 5 || claims.Measurements["RTMR3"] != strings.Repeat("00", 48) {
		t.Fatalf("measurements = %v, want %v", claims.Measurements, fixture.Measurements)
	}
	if len(claims.Chain) != 3 || !strings.Contains(claims.Chain[0].Subject, "CN=Intel SGX Root CA") ||
		!strings.Contains(claims.Chain[1].Subject, "CN=Intel SGX PCK Platform CA") || !strings.Contains(claims.Chain[2].Subject, "CN=Intel SGX PCK Certificate") {
		t.Fatalf("chain = %#v", claims.Chain)
	}
	fingerprint := sha256.Sum256(fixture.Chain.PCK.Raw)
	if claims.Chain[2].Fingerprint != hex.EncodeToString(fingerprint[:]) {
		t.Fatalf("PCK fingerprint = %s", claims.Chain[2].Fingerprint)
	}
	for name, want := range map[string]string{
		"tee-tcb-svn":   hex.EncodeToString(tdxtest.TEETCBSVN),
		"td-attributes": "0x0000000010000000",
		"xfam":          "0x00000000000000e7",
		"qe-vendor-id":  hex.EncodeToString(tdxtest.IntelQEVendorID),
		"mrseam":        strings.Repeat("5e", 48),
		"pck-fmspc":     "7e577e570000",
		"pck-pce-id":    "0000",
		"pck-pce-svn":   "11",
		"quote-qe-svn":  "8",
	} {
		if claims.TCB[name] != want {
			t.Errorf("TCB %s = %q, want %q", name, claims.TCB[name], want)
		}
	}
	// A TCB status is reported only when Intel's collateral was evaluated.
	if _, exists := claims.TCB["status"]; exists {
		t.Fatalf("TCB status of an emulated platform = %q", claims.TCB["status"])
	}
	// Bytes after the signed data are not part of the quote; real quotes
	// carry some.
	padded, err := appraise(t, withReport(fixture.Evidence, append(append([]byte(nil), fixture.Evidence.Report...), 0, 1, 2)), attest.Options{EmulationRoot: fixture.Root})
	if err != nil || !reflect.DeepEqual(padded, claims) {
		t.Fatalf("quote with trailing bytes: %v", err)
	}
}

func TestAppraiseRoots(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	other := tdxtest.NewChain(t)
	publicKey, err := x509.MarshalPKIXPublicKey(&other.RootKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	for name, item := range map[string]struct {
		root   []byte
		detail string
	}{
		"Intel's pinned root":      {nil, "PCK certificate chain"},
		"root of another chain":    {other.RootPEM(), "PCK certificate chain"},
		"garbage":                  {[]byte("not a certificate"), "emulation root must contain the root certificate"},
		"a public key":             {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}), `unexpected PEM block "PUBLIC KEY"`},
		"a damaged certificate":    {certificate(fixture.Chain.Root.Raw[:200]), "invalid certificate"},
		"the PCK certificate":      {certificate(fixture.Chain.PCK.Raw), "is not a certificate authority"},
		"root and a damaged block": {append(fixture.Chain.RootPEM(), certificate([]byte{0x30, 0x00})...), "invalid certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := appraise(t, fixture.Evidence, attest.Options{EmulationRoot: item.root, CollateralDir: t.TempDir()})
			requireFailure(t, claims, err, "vendor-chain", item.detail)
			if claims.Rooted != attest.RootedUnsigned || len(claims.Links) != 1 || len(claims.Chain) != 0 {
				t.Fatalf("rooted %q, links %s", claims.Rooted, linkNames(claims))
			}
		})
	}
	// A bundle with the root of the chain among others verifies the quote.
	claims, err := appraise(t, fixture.Evidence, attest.Options{EmulationRoot: append(other.RootPEM(), fixture.Root...)})
	if err != nil || claims.Rooted != attest.RootedEmulation {
		t.Fatalf("bundle of two roots: %v, rooted %q", err, claims.Rooted)
	}
}

func TestAppraiseChainAndSignatureFaults(t *testing.T) {
	chain := tdxtest.NewChain(t)
	other := tdxtest.NewChain(t)
	request := tdxtest.New(t, tdxtest.Options{Chain: chain}).Request
	base := tdxtest.Quote{MRTD: bytes.Repeat([]byte{1}, 48), ReportData: tdxtest.Binding(request)}
	evidence := func(quote tdxtest.Quote) attest.Evidence {
		return attest.Evidence{Version: attest.EvidenceVersion, TEE: "tdx", Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: chain.Sign(t, quote)}
	}
	if claims, err := appraise(t, evidence(base), attest.Options{EmulationRoot: chain.RootPEM()}); err != nil {
		t.Fatalf("unchanged quote: %v: %s", err, linkNames(claims))
	}
	modify := func(change func(*tdxtest.Quote)) tdxtest.Quote {
		quote := base
		change(&quote)
		return quote
	}
	now := time.Now()
	for name, item := range map[string]struct {
		quote  tdxtest.Quote
		now    time.Time
		link   string
		detail string
	}{
		"QE report signed by another key":                  {modify(func(quote *tdxtest.Quote) { quote.QEReportSigner = tdxtest.NewKey(t) }), now, "report-signature", "QE report signature"},
		"QE report signed by the attestation key":          {modify(func(quote *tdxtest.Quote) { quote.QEReportSigner = chain.AttestationKey }), now, "report-signature", "QE report signature"},
		"quote signed by another key":                      {modify(func(quote *tdxtest.Quote) { quote.QuoteSigner = tdxtest.NewKey(t) }), now, "report-signature", "attestation key"},
		"quote signed by the PCK key":                      {modify(func(quote *tdxtest.Quote) { quote.QuoteSigner = chain.PCKKey }), now, "report-signature", "attestation key"},
		"attestation key that the QE report does not bind": {modify(func(quote *tdxtest.Quote) { quote.UnboundKey = true }), now, "report-signature", "QE report data"},
		"chain of another root": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{other.PCK, other.Platform, other.Root}
		}), now, "vendor-chain", "PCK certificate chain"},
		"chain of another root, signed by its PCK key": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{other.PCK, other.Platform, other.Root}
			quote.QEReportSigner = other.PCKKey
		}), now, "vendor-chain", "PCK certificate chain"},
		"PCK certificate of another chain": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{other.PCK, chain.Platform, chain.Root}
			quote.QEReportSigner = other.PCKKey
		}), now, "vendor-chain", "PCK leaf certificate"},
		"platform CA of another chain": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{chain.PCK, other.Platform, chain.Root}
		}), now, "vendor-chain", "Intermediate CA certificate"},
		"root of another chain in the quote": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{chain.PCK, chain.Platform, other.Root}
		}), now, "vendor-chain", "Intermediate CA certificate"},
		"chain without the root": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{chain.PCK, chain.Platform}
		}), now, "vendor-chain", "incomplete PCK Certificate chain"},
		"chain in another order": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{chain.Platform, chain.PCK, chain.Root}
		}), now, "vendor-chain", "PCK certificate"},
		"the platform CA as the PCK certificate": {modify(func(quote *tdxtest.Quote) {
			quote.Certificates = []*x509.Certificate{chain.Platform, chain.Platform, chain.Root}
			quote.QEReportSigner = chain.PlatformKey
		}), now, "vendor-chain", "PCK certificate"},
		"expired chain":       {base, now.Add(2 * 365 * 24 * time.Hour), "vendor-chain", "PCK certificate chain"},
		"chain not yet valid": {base, now.Add(-48 * time.Hour), "vendor-chain", "PCK certificate chain"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := appraise(t, evidence(item.quote), attest.Options{EmulationRoot: chain.RootPEM(), Now: item.now})
			requireFailure(t, claims, err, item.link, item.detail)
			if claims.Rooted != attest.RootedUnsigned {
				t.Fatalf("rooted %q for a quote whose %s failed", claims.Rooted, item.link)
			}
			if item.link == "report-signature" && linkStatus(claims, "vendor-chain") != attest.StatusPass {
				t.Fatalf("links = %s", linkNames(claims))
			}
		})
	}
}

func TestAppraiseFreshness(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	for name, change := range map[string]func(*attest.Evidence){
		"another nonce":    func(evidence *attest.Evidence) { evidence.Nonce = bytes.Repeat([]byte{0x6f}, 32) },
		"another key hash": func(evidence *attest.Evidence) { evidence.KeyHash = bytes.Repeat([]byte{0x4c}, attest.KeyHashSize) },
		"other user data":  func(evidence *attest.Evidence) { evidence.UserData = []byte("fixturf") },
		"no user data":     func(evidence *attest.Evidence) { evidence.UserData = nil },
	} {
		t.Run(name, func(t *testing.T) {
			evidence := fixture.Evidence
			change(&evidence)
			claims, err := appraise(t, evidence, attest.Options{EmulationRoot: fixture.Root})
			requireFailure(t, claims, err, "freshness", "does not bind")
			if linkStatus(claims, "report-signature") != attest.StatusPass || linkStatus(claims, "appraisal-policy") != "" {
				t.Fatalf("links = %s", linkNames(claims))
			}
		})
	}
	// A quote for other report data, with the nonce of this evidence.
	quote := fixture.Quote
	quote.ReportData[63] ^= 1
	claims, err := appraise(t, withReport(fixture.Evidence, fixture.Chain.Sign(t, quote)), attest.Options{EmulationRoot: fixture.Root})
	requireFailure(t, claims, err, "freshness", "does not bind")
}

func TestAppraisePolicy(t *testing.T) {
	debug := tdxtest.New(t, tdxtest.Options{Debug: true})
	claims, err := appraise(t, debug.Evidence, attest.Options{EmulationRoot: debug.Root})
	requireFailure(t, claims, err, "appraisal-policy", "allow debugging")
	if !claims.Debug || linkStatus(claims, "freshness") != attest.StatusPass {
		t.Fatalf("debug %v, links %s", claims.Debug, linkNames(claims))
	}
	claims, err = appraise(t, debug.Evidence, attest.Options{EmulationRoot: debug.Root, AllowDebug: true})
	if err != nil || !claims.Debug || !reflect.DeepEqual(claims.Measurements, debug.Measurements) ||
		!strings.Contains(linkDetail(claims, "appraisal-policy"), "allowed by the caller") || claims.TCB["td-attributes"] != "0x0000000010000001" {
		t.Fatalf("debug quote with AllowDebug: %v, debug %v, %s", err, claims.Debug, linkDetail(claims, "appraisal-policy"))
	}

	fixture := tdxtest.New(t, tdxtest.Options{})
	if claims, err := appraise(t, fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, AllowDebug: true}); err != nil || claims.Debug {
		t.Fatalf("AllowDebug for a quote without debugging: %v, debug %v", err, claims.Debug)
	}
	for minimum, detail := range map[string]string{
		"05010900000000000000000000000000":   "",
		"0x05010900000000000000000000000000": "",
		"00000000000000000000000000000000":   "",
		"04010800000000000000000000000000":   "",
		"06010900000000000000000000000000":   "less than the required minimum",
		"05020900000000000000000000000000":   "less than the required minimum",
		"05010900000000000000000000000001":   "less than the required minimum",
		"0501090000000000000000000000000":    "minimum TCB: expected the 16 bytes",
		"050109":                             "minimum TCB: expected the 16 bytes",
		"0x0a04000000000302":                 "minimum TCB: expected the 16 bytes",
		"zz010900000000000000000000000000":   "minimum TCB: expected the 16 bytes",
	} {
		claims, err := appraise(t, fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: minimum})
		if detail == "" {
			if err != nil || !strings.Contains(linkDetail(claims, "appraisal-policy"), "TEE TCB SVN is at least") || len(claims.Measurements) != 5 {
				t.Errorf("minimum TCB %s: %v (%s)", minimum, err, linkDetail(claims, "appraisal-policy"))
			}
			continue
		}
		if err == nil || linkStatus(claims, "appraisal-policy") != attest.StatusFail || !strings.Contains(linkDetail(claims, "appraisal-policy"), detail) || len(claims.Measurements) != 0 {
			t.Errorf("minimum TCB %s: %v (%s), want %q", minimum, err, linkDetail(claims, "appraisal-policy"), detail)
		}
	}

	// TD attributes and XFAM bits that the validator of go-tdx-guest does
	// not know fail the policy.
	quote := fixture.Quote
	quote.Attributes = 1 << 5
	claims, err = appraise(t, withReport(fixture.Evidence, fixture.Chain.Sign(t, quote)), attest.Options{EmulationRoot: fixture.Root})
	requireFailure(t, claims, err, "appraisal-policy", "TD quote policy")
}

func TestAppraiseRejectsOtherInput(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	patch := func(offset int, value byte) []byte {
		report := append([]byte(nil), fixture.Evidence.Report...)
		report[offset] = value
		return report
	}
	other := fixture.Evidence
	other.TEE = "sev-snp"
	for name, item := range map[string]struct {
		evidence attest.Evidence
		detail   string
	}{
		"evidence of another TEE":            {other, `received "sev-snp" evidence`},
		"quote version 5":                    {withReport(fixture.Evidence, patch(0, 5)), "quote version 5 is not supported"},
		"quote version 3":                    {withReport(fixture.Evidence, patch(0, 3)), "quote version 3 is not supported"},
		"ECDSA P-384 key":                    {withReport(fixture.Evidence, patch(2, 3)), "attestation key type 3 is not supported"},
		"SGX quote":                          {withReport(fixture.Evidence, patch(4, 0)), "not of a TDX guest"},
		"empty":                              {withReport(fixture.Evidence, nil), "at least 1020 bytes, got 0"},
		"short":                              {withReport(fixture.Evidence, fixture.Evidence.Report[:1019]), "at least 1020 bytes, got 1019"},
		"zeros":                              {withReport(fixture.Evidence, make([]byte, 4096)), "quote version 0"},
		"text":                               {withReport(fixture.Evidence, bytes.Repeat([]byte("not a quote "), 200)), "is not supported"},
		"certification data of another type": {withReport(fixture.Evidence, patch(0x27c+128, 5)), "certification data type invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := appraise(t, item.evidence, attest.Options{EmulationRoot: fixture.Root})
			requireFailure(t, claims, err, "report-format", item.detail)
			if claims.Rooted != attest.RootedUnsigned || len(claims.Links) != 1 {
				t.Fatalf("rooted %q, links %s", claims.Rooted, linkNames(claims))
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	claims, err := tdx.NewAppraiser().Appraise(ctx, fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
	if !errors.Is(err, context.Canceled) || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("cancelled appraisal: %v, rooted %q", err, claims.Rooted)
	}
}

// sweep appraises every variant of the quote on all processors.
func sweep(t *testing.T, count int, appraise func(index int)) {
	t.Helper()
	var group sync.WaitGroup
	indexes := make(chan int)
	for worker := 0; worker < runtime.GOMAXPROCS(0); worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range indexes {
				appraise(index)
			}
		}()
	}
	for index := 0; index < count; index++ {
		indexes <- index
	}
	close(indexes)
	group.Wait()
}

func TestAppraiseModifiedQuotes(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, Now: time.Now()}
	report := fixture.Evidence.Report
	baseline, err := appraise(t, fixture.Evidence, options)
	if err != nil {
		t.Fatal(err)
	}
	certificates := bytes.Index(report, []byte("-----BEGIN CERTIFICATE-----"))
	if certificates < 0x27c+128+6+384+64+2 {
		t.Fatalf("certificates of the quote start at %d", certificates)
	}
	// One bit of every byte. A changed quote must fail and report nothing,
	// or state exactly what the unchanged quote states.
	var mutex sync.Mutex
	unchanged := map[int]bool{}
	sweep(t, len(report), func(index int) {
		modified := append([]byte(nil), report...)
		modified[index] ^= 1 << (index % 8)
		claims, err := tdx.NewAppraiser().Appraise(context.Background(), withReport(fixture.Evidence, modified), options)
		mutex.Lock()
		defer mutex.Unlock()
		switch {
		case err == nil && reflect.DeepEqual(claims, baseline):
			unchanged[index] = true
		case err == nil:
			t.Errorf("bit flip in byte %d passed with other claims: %s", index, linkNames(claims))
		case len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned && linkStatus(claims, "report-signature") != attest.StatusPass:
			t.Errorf("bit flip in byte %d failed with measurements or a root: %v, rooted %q, %s", index, err, claims.Rooted, linkNames(claims))
		}
	})
	// Everything before the certificates is signed or bound by a signature.
	for index := range unchanged {
		if index < certificates {
			t.Errorf("bit flip in byte %d, before the certificates, left the quote valid", index)
		}
	}
	// The certificates are PEM text: a flip in it either breaks a
	// certificate or decodes to the same certificate.
	if len(unchanged) > (len(report)-certificates)/10 {
		t.Errorf("%d of %d bit flips in the certificates left the quote valid", len(unchanged), len(report)-certificates)
	}
	t.Logf("%d bytes; %d bit flips, all in the PEM text of the certificates, changed no claim", len(report), len(unchanged))

	// Every truncation fails.
	sweep(t, len(report), func(length int) {
		claims, err := tdx.NewAppraiser().Appraise(context.Background(), withReport(fixture.Evidence, report[:length:length]), options)
		if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned || linkStatus(claims, "report-format") != attest.StatusFail {
			mutex.Lock()
			t.Errorf("quote truncated to %d bytes: %v, rooted %q, %s", length, err, claims.Rooted, linkNames(claims))
			mutex.Unlock()
		}
	})
}

func registerAppraiser(t *testing.T) {
	t.Helper()
	if _, exists := attest.AppraiserFor(tdx.TEE); !exists {
		if err := attest.RegisterAppraiser(tdx.NewAppraiser()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyThroughTheRegistry(t *testing.T) {
	registerAppraiser(t)
	fixture := tdxtest.New(t, tdxtest.Options{})
	expected := fixture.MeasurementFile()
	ctx := context.Background()
	nonce := fixture.Request.Nonce

	verdict := attest.Verify(ctx, fixture.Evidence, expected, nonce, attest.Options{EmulationRoot: fixture.Root, KeyHash: fixture.Request.KeyHash})
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.TEE != "tdx" {
		t.Fatalf("verdict:\n%s", verdict.Text())
	}
	statuses := map[string]string{}
	for _, measurement := range verdict.Measurements {
		statuses[measurement.Name] = measurement.Status
	}
	if !reflect.DeepEqual(statuses, map[string]string{"MRTD": "match", "RTMR0": "not-compared", "RTMR1": "match", "RTMR2": "match"}) ||
		!strings.Contains(verdict.Text(), "3 of 4 measurements compared, all match") || !strings.Contains(verdict.Text(), "NOT rooted in hardware: emulation") {
		t.Fatalf("verdict:\n%s", verdict.Text())
	}

	changed := fixture.MeasurementFile()
	changed.Measurements["RTMR2"] = attest.Measurement{Status: "computed", Algorithm: "sha384", Value: strings.Repeat("a3", 48)}
	if mismatch := attest.Verify(ctx, fixture.Evidence, changed, nonce, attest.Options{EmulationRoot: fixture.Root}); mismatch.Passed() || !strings.Contains(mismatch.Text(), "RTMR2: mismatch") {
		t.Fatalf("changed RTMR2:\n%s", mismatch.Text())
	}
	reference := attest.Verify(ctx, fixture.Evidence, expected, nonce, attest.Options{EmulationRoot: fixture.Root, References: map[string]string{"RTMR0": fixture.Measurements["RTMR0"]}})
	if !reference.Passed() || !strings.Contains(reference.Text(), "4 of 4 measurements compared, all match") {
		t.Fatalf("reference for RTMR0:\n%s", reference.Text())
	}
	wrong := attest.Verify(ctx, fixture.Evidence, expected, nonce, attest.Options{EmulationRoot: fixture.Root, References: map[string]string{"RTMR0": strings.Repeat("00", 48)}})
	if wrong.Passed() || !strings.Contains(wrong.Text(), "RTMR0: mismatch") {
		t.Fatalf("wrong reference for RTMR0:\n%s", wrong.Text())
	}
	if hardware := attest.Verify(ctx, fixture.Evidence, expected, nonce, attest.Options{CollateralDir: t.TempDir()}); hardware.Passed() ||
		hardware.Rooted != attest.RootedUnsigned || len(hardware.Measurements) != 0 || !strings.Contains(hardware.Text(), "vendor-chain: fail") {
		t.Fatalf("fixture quote under Intel's root:\n%s", hardware.Text())
	}
	if replayed := attest.Verify(ctx, fixture.Evidence, expected, bytes.Repeat([]byte{1}, 32), attest.Options{EmulationRoot: fixture.Root}); replayed.Passed() {
		t.Fatalf("another nonce:\n%s", replayed.Text())
	}

	inspected := attest.Inspect(ctx, fixture.Evidence, nonce, attest.Options{EmulationRoot: fixture.Root})
	if !inspected.Passed() || len(inspected.Measurements) != 5 || inspected.Scope != attest.ScopePlatform {
		t.Fatalf("inspection:\n%s", inspected.Text())
	}
	for _, measurement := range inspected.Measurements {
		if measurement.Status != "not-compared" || measurement.Reported != fixture.Measurements[measurement.Name] {
			t.Errorf("inspected %s = %s (%s)", measurement.Name, measurement.Reported, measurement.Status)
		}
	}

	service := attest.Service{Name: "gcp-tdx", Evidence: "tdx", ImageLink: attest.ImageLinkNone, DependsOn: []string{"Intel", "Google"}}
	platform := attest.VerifyService(ctx, fixture.Evidence, expected, service, nonce, attest.Options{EmulationRoot: fixture.Root})
	if platform.Passed() || len(platform.Links) != 1 || platform.Links[0].Name != "image-link" || platform.Links[0].Status != attest.StatusFail {
		t.Fatalf("service without an image link:\n%s", platform.Text())
	}
}

// sampleTime is when the sample quote of go-tdx-guest and its collateral are
// valid.
var sampleTime = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

// sampleCollateral fills a collateral directory with the responses that
// go-tdx-guest ships for its sample quote.
func sampleCollateral(t *testing.T, skip string) string {
	t.Helper()
	directory := t.TempDir()
	for rawURL, response := range testcases.TestGetter.Responses {
		if skip != "" && strings.Contains(rawURL, skip) {
			continue
		}
		if err := tdx.StoreCollateral(directory, rawURL, response.Header, response.Body); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func sampleEvidence() attest.Evidence {
	return attest.Evidence{
		Version: attest.EvidenceVersion, TEE: "tdx", Nonce: bytes.Repeat([]byte{0x11}, 32),
		KeyHash: bytes.Repeat([]byte{0x22}, attest.KeyHashSize), Report: testdata.RawQuote,
	}
}

// The quote that go-tdx-guest ships was produced by a TD on a production
// platform. The TCB info that the library ships with it lists no TCB level
// that the platform reaches (the library's own tests expect that), so its
// appraisal ends at the tcb-status link.
func TestAppraiseAGenuineQuote(t *testing.T) {
	evidence := sampleEvidence()
	block, _ := pem.Decode(testdata.RawQuote[bytes.LastIndex(testdata.RawQuote, []byte("-----BEGIN CERTIFICATE-----")):])
	if block == nil {
		t.Fatal("the sample quote carries no root certificate")
	}
	if fingerprint := sha256.Sum256(block.Bytes); hex.EncodeToString(fingerprint[:]) != tdx.RootFingerprint {
		t.Fatalf("the root of the sample quote has fingerprint %x, the pinned root %s", fingerprint, tdx.RootFingerprint)
	}

	for _, revocation := range []bool{false, true} {
		claims, err := appraise(t, evidence, attest.Options{CollateralDir: sampleCollateral(t, ""), Now: sampleTime, CheckRevocation: revocation})
		requireFailure(t, claims, err, "tcb-status", "no matching TCB level found")
		if linkNames(claims) != "vendor-chain:pass report-signature:pass tcb-status:fail" || claims.Rooted != attest.RootedHardware {
			t.Fatalf("links = %s, rooted %q", linkNames(claims), claims.Rooted)
		}
		if _, exists := claims.TCB["status"]; exists {
			t.Fatalf("TCB status %q of a platform that the collateral does not rate", claims.TCB["status"])
		}
		if !strings.Contains(linkDetail(claims, "vendor-chain"), "Intel SGX Root CA pinned in this binary") {
			t.Fatalf("vendor-chain: %s", linkDetail(claims, "vendor-chain"))
		}
		if len(claims.Chain) != 3 || claims.Chain[0].Fingerprint != tdx.RootFingerprint || !strings.Contains(claims.Chain[2].Subject, "O=Intel Corporation") {
			t.Fatalf("chain = %#v", claims.Chain)
		}
		if claims.TCB["pck-fmspc"] != "50806f000000" || claims.TCB["tee-tcb-svn"] != "03000400000000000000000000000000" || claims.TCB["qe-vendor-id"] != hex.EncodeToString(tdxtest.IntelQEVendorID) {
			t.Fatalf("TCB = %v", claims.TCB)
		}
	}

	for name, item := range map[string]struct {
		options attest.Options
		link    string
		detail  string
	}{
		"no collateral":           {attest.Options{CollateralDir: t.TempDir(), Now: sampleTime}, "tcb-status", "was not evaluated: Intel's collateral is unavailable"},
		"no QE identity":          {attest.Options{CollateralDir: sampleCollateral(t, "qe/identity"), Now: sampleTime}, "tcb-status", "was not evaluated: Intel's collateral is unavailable"},
		"stale collateral":        {attest.Options{CollateralDir: sampleCollateral(t, ""), Now: sampleTime.Add(10 * 24 * time.Hour)}, "tcb-status", "has expired"},
		"no revocation list":      {attest.Options{CollateralDir: sampleCollateral(t, "pckcrl"), Now: sampleTime, CheckRevocation: true}, "revocation", "revocation was not checked"},
		"no root revocation list": {attest.Options{CollateralDir: sampleCollateral(t, "IntelSGXRootCA.der"), Now: sampleTime, CheckRevocation: true}, "revocation", "revocation was not checked"},
		"stale revocation list":   {attest.Options{CollateralDir: sampleCollateral(t, ""), Now: sampleTime.Add(8 * 24 * time.Hour), CheckRevocation: true}, "", "has expired"},
		"an emulation root":       {attest.Options{EmulationRoot: tdxtest.NewChain(t).RootPEM(), Now: sampleTime}, "vendor-chain", "PCK certificate chain"},
		"expired PCK chain":       {attest.Options{CollateralDir: sampleCollateral(t, ""), Now: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}, "vendor-chain", "PCK certificate chain"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := appraise(t, evidence, item.options)
			link := item.link
			if link == "" {
				link = claims.Links[len(claims.Links)-1].Name
				if link != "revocation" && link != "tcb-status" {
					t.Fatalf("links = %s", linkNames(claims))
				}
			}
			requireFailure(t, claims, err, link, item.detail)
			// Collateral that a directory lacks is not fetched from Intel.
			if strings.Contains(item.detail, "was not") && !strings.Contains(linkDetail(claims, link), "is not present in the offline cache") {
				t.Fatalf("%s: %s", link, linkDetail(claims, link))
			}
			if _, exists := claims.TCB["status"]; exists {
				t.Fatalf("TCB status %q was reported without an evaluation that passed", claims.TCB["status"])
			}
			if linkStatus(claims, "tcb-status") == attest.StatusPass || linkStatus(claims, "freshness") != "" {
				t.Fatalf("links = %s", linkNames(claims))
			}
		})
	}
}

// changedCollateral is the sample collateral with one response changed after
// Intel signed it.
func changedCollateral(t *testing.T, which string) string {
	t.Helper()
	directory := sampleCollateral(t, "")
	changed := false
	for rawURL, response := range testcases.TestGetter.Responses {
		if strings.Contains(rawURL, which) {
			body := append([]byte(nil), response.Body...)
			// A character of a date in JSON, or a byte of the list of a CRL.
			index := bytes.Index(body, []byte("2023-0"))
			if index < 0 {
				index = len(body) / 2
			} else {
				index += 3
			}
			body[index] ^= 1
			if err := tdx.StoreCollateral(directory, rawURL, response.Header, body); err != nil {
				t.Fatal(err)
			}
			changed = true
		}
	}
	if !changed {
		t.Fatalf("no sample collateral for %q", which)
	}
	return directory
}

// The whole verification with collateral, against a chain whose root stands
// in for the pinned root: Intel's collateral for a genuine quote that it
// rates UpToDate is not available as test data.
func TestAppraiseWithCollateral(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	appraiser := tdx.NewAppraiserWithRoots(fixture.Root)
	store := func(t *testing.T, chain *tdxtest.Chain, options tdxtest.CollateralOptions, skip string) string {
		t.Helper()
		directory := t.TempDir()
		for rawURL, response := range chain.Collateral(t, options) {
			if skip != "" && strings.Contains(rawURL, skip) {
				continue
			}
			if err := tdx.StoreCollateral(directory, rawURL, response.Header, response.Body); err != nil {
				t.Fatal(err)
			}
		}
		return directory
	}
	for _, revocation := range []bool{false, true} {
		claims, err := appraiser.Appraise(context.Background(), fixture.Evidence, attest.Options{CollateralDir: store(t, fixture.Chain, tdxtest.CollateralOptions{}, ""), CheckRevocation: revocation})
		want := "vendor-chain:pass report-signature:pass tcb-status:pass freshness:pass appraisal-policy:pass"
		if revocation {
			want = "vendor-chain:pass report-signature:pass revocation:pass tcb-status:pass freshness:pass appraisal-policy:pass"
		}
		if err != nil || linkNames(claims) != want {
			t.Fatalf("%v: %s (%s)", err, linkNames(claims), linkDetail(claims, "tcb-status"))
		}
		if claims.Rooted != attest.RootedHardware || claims.TCB["status"] != "UpToDate" || !reflect.DeepEqual(claims.Measurements, fixture.Measurements) ||
			!strings.Contains(linkDetail(claims, "tcb-status"), "offline Intel collateral") {
			t.Fatalf("rooted %q, TCB status %q, %s", claims.Rooted, claims.TCB["status"], linkDetail(claims, "tcb-status"))
		}
	}
	// Without the revocation lists the status is evaluated all the same,
	// unless revocation is to be checked.
	withoutLists := store(t, fixture.Chain, tdxtest.CollateralOptions{}, "crl")
	if err := os.Remove(filepath.Join(withoutLists, tdx.CacheFilename(tdxtest.RootCRLURL))); err != nil {
		t.Fatal(err)
	}
	if claims, err := appraiser.Appraise(context.Background(), fixture.Evidence, attest.Options{CollateralDir: withoutLists}); err != nil || claims.TCB["status"] != "UpToDate" {
		t.Fatalf("collateral without revocation lists: %v: %s", err, linkNames(claims))
	}

	other := tdxtest.NewChain(t)
	month := 31 * 24 * time.Hour
	for name, item := range map[string]struct {
		directory string
		options   attest.Options
		link      string
		detail    string
	}{
		"platform out of date":           {store(t, fixture.Chain, tdxtest.CollateralOptions{Status: "OutOfDate"}, ""), attest.Options{}, "tcb-status", `TCB Status is not "UpToDate", found "OutOfDate"`},
		"platform needs hardening":       {store(t, fixture.Chain, tdxtest.CollateralOptions{Status: "SWHardeningNeeded"}, ""), attest.Options{}, "tcb-status", `found "SWHardeningNeeded"`},
		"platform revoked":               {store(t, fixture.Chain, tdxtest.CollateralOptions{Status: "Revoked"}, ""), attest.Options{}, "tcb-status", `found "Revoked"`},
		"TDX module out of date":         {store(t, fixture.Chain, tdxtest.CollateralOptions{ModuleStatus: "OutOfDate"}, ""), attest.Options{}, "tcb-status", `TDX Module TCB Status is not "UpToDate"`},
		"quoting enclave out of date":    {store(t, fixture.Chain, tdxtest.CollateralOptions{QEStatus: "OutOfDate"}, ""), attest.Options{}, "tcb-status", "QE Identity reported by Intel PCS failed TCB status check"},
		"expired collateral":             {store(t, fixture.Chain, tdxtest.CollateralOptions{Issued: time.Now().Add(-month)}, ""), attest.Options{}, "tcb-status", "has expired"},
		"collateral of another root":     {store(t, other, tdxtest.CollateralOptions{}, ""), attest.Options{}, "tcb-status", "response verification failed"},
		"no TCB info":                    {store(t, fixture.Chain, tdxtest.CollateralOptions{}, "/tcb?"), attest.Options{}, "tcb-status", "was not evaluated: Intel's collateral is unavailable"},
		"revoked PCK certificate":        {store(t, fixture.Chain, tdxtest.CollateralOptions{RevokePCK: true}, ""), attest.Options{CheckRevocation: true}, "revocation", "PCK Leaf certificate in PCK certificate chain was revoked"},
		"revoked platform CA":            {store(t, fixture.Chain, tdxtest.CollateralOptions{RevokePlatformCA: true}, ""), attest.Options{CheckRevocation: true}, "revocation", "intermediate certificate in PCK certificate chain was revoked"},
		"revocation lists of another CA": {store(t, other, tdxtest.CollateralOptions{}, ""), attest.Options{CheckRevocation: true}, "revocation", "CRL"},
		"expired revocation lists":       {store(t, fixture.Chain, tdxtest.CollateralOptions{Issued: time.Now().Add(-month)}, ""), attest.Options{CheckRevocation: true}, "", "has expired"},
		"no PCK revocation list":         {store(t, fixture.Chain, tdxtest.CollateralOptions{}, "pckcrl"), attest.Options{CheckRevocation: true}, "revocation", "revocation was not checked"},
	} {
		t.Run(name, func(t *testing.T) {
			item.options.CollateralDir = item.directory
			claims, err := appraiser.Appraise(context.Background(), fixture.Evidence, item.options)
			link := item.link
			if link == "" && len(claims.Links) != 0 {
				link = claims.Links[len(claims.Links)-1].Name
			}
			requireFailure(t, claims, err, link, item.detail)
			// Collateral that a directory lacks is not fetched from Intel.
			if strings.Contains(item.detail, "was not") && !strings.Contains(linkDetail(claims, link), "is not present in the offline cache") {
				t.Fatalf("%s: %s", link, linkDetail(claims, link))
			}
			if _, exists := claims.TCB["status"]; exists || linkStatus(claims, "tcb-status") == attest.StatusPass || linkStatus(claims, "freshness") != "" {
				t.Fatalf("TCB status %q, links %s", claims.TCB["status"], linkNames(claims))
			}
		})
	}
	// A revoked certificate is noticed only when revocation is checked.
	revoked := store(t, fixture.Chain, tdxtest.CollateralOptions{RevokePCK: true}, "")
	if claims, err := appraiser.Appraise(context.Background(), fixture.Evidence, attest.Options{CollateralDir: revoked}); err != nil || linkStatus(claims, "revocation") != "" {
		t.Fatalf("revoked PCK certificate without a revocation check: %v: %s", err, linkNames(claims))
	}
	// Under an emulation root no collateral is read.
	claims, err := appraiser.Appraise(context.Background(), fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, CollateralDir: t.TempDir(), CheckRevocation: true})
	if err != nil || claims.Rooted != attest.RootedEmulation || linkStatus(claims, "tcb-status") != attest.StatusNotChecked || linkStatus(claims, "revocation") != "" || claims.TCB["status"] != "" {
		t.Fatalf("emulation root: %v: %s", err, linkNames(claims))
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := (&tdx.CachedGetter{CollateralDir: revoked, Offline: true, Context: cancelled}).Get(tdxtest.TCBInfoURL); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read of collateral: %v", err)
	}
}

// What Intel's service answered on 2026-12-15 no longer rates the platform
// of the sample quote, which is of 2023.
func TestAppraiseAGenuineQuoteAgainstLaterCollateral(t *testing.T) {
	directory := t.TempDir()
	for name, item := range map[string]struct{ url, header string }{
		"tcb-50806f000000": {"https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=50806f000000", "Tcb-Info-Issuer-Chain"},
		"qe-identity":      {"https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity", "Sgx-Enclave-Identity-Issuer-Chain"},
	} {
		body, err := os.ReadFile(filepath.Join("testdata", "intel-pcs-2026-12-15", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		chain, err := os.ReadFile(filepath.Join("testdata", "intel-pcs-2026-12-15", name+".issuer-chain"))
		if err != nil {
			t.Fatal(err)
		}
		if err := tdx.StoreCollateral(directory, item.url, map[string][]string{item.header: {strings.TrimSpace(string(chain))}}, body); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, time.December, 15, 14, 0, 0, 0, time.UTC)
	claims, err := appraise(t, sampleEvidence(), attest.Options{CollateralDir: directory, Now: now})
	requireFailure(t, claims, err, "tcb-status", "TCB")
	if strings.Contains(linkDetail(claims, "tcb-status"), "verification failed") || strings.Contains(linkDetail(claims, "tcb-status"), "unavailable") {
		t.Fatalf("the collateral was not evaluated: %s", linkDetail(claims, "tcb-status"))
	}
	if claims.Rooted != attest.RootedHardware || claims.TCB["status"] != "" || linkNames(claims) != "vendor-chain:pass report-signature:pass tcb-status:fail" {
		t.Fatalf("links = %s, rooted %q, TCB status %q", linkNames(claims), claims.Rooted, claims.TCB["status"])
	}
	t.Logf("tcb-status: %s", linkDetail(claims, "tcb-status"))
	// The collateral of 2026 is not yet valid for a verification in 2023 as
	// far as its signing certificate goes.
	claims, err = appraise(t, sampleEvidence(), attest.Options{CollateralDir: directory, Now: sampleTime})
	requireFailure(t, claims, err, "tcb-status", "")
}

type roundTripper func(*http.Request) (*http.Response, error)

func (transport roundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestCachedGetter(t *testing.T) {
	const tcbURL = "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=50806f000000"
	requests := 0
	status := http.StatusOK
	client := &http.Client{Transport: roundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.String() != tcbURL {
			t.Errorf("request for %s", request.URL)
		}
		header := http.Header{}
		header.Set("TCB-Info-Issuer-Chain", "chain")
		header.Set("Request-ID", "1")
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Body: io.NopCloser(strings.NewReader("body")), Request: request}, nil
	})}
	toolsDir := t.TempDir()
	getter := &tdx.CachedGetter{ToolsDir: toolsDir, Client: client}
	for attempt := 0; attempt < 2; attempt++ {
		header, body, err := getter.Get(tcbURL)
		if err != nil || string(body) != "body" || !reflect.DeepEqual(header, map[string][]string{"Tcb-Info-Issuer-Chain": {"chain"}}) {
			t.Fatalf("attempt %d: %v, %q, %v", attempt, err, body, header)
		}
	}
	if requests != 1 {
		t.Fatalf("%d requests for two reads within the lifetime of the cache", requests)
	}
	cacheFile := filepath.Join(toolsDir, "attestation", "intel", tdx.CacheFilename(tcbURL))
	if info, err := os.Stat(cacheFile); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("cache file: %v, %v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(cacheFile)); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("cache directory: %v, %v", info, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(cacheFile)); len(entries) != 1 {
		t.Fatalf("cache directory holds %d files", len(entries))
	}
	// An old cache file is fetched again; an offline getter takes it as it is.
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(cacheFile, old, old); err != nil {
		t.Fatal(err)
	}
	offline := &tdx.CachedGetter{CollateralDir: filepath.Dir(cacheFile), Offline: true, Client: client}
	if _, body, err := offline.Get(tcbURL); err != nil || string(body) != "body" || requests != 1 {
		t.Fatalf("offline read: %v, %q, %d requests", err, body, requests)
	}
	if _, _, err := getter.Get(tcbURL); err != nil || requests != 2 {
		t.Fatalf("read of an old cache file: %v, %d requests", err, requests)
	}

	empty := &tdx.CachedGetter{CollateralDir: t.TempDir(), Offline: true, Client: client}
	if _, _, err := empty.Get(tcbURL); err == nil || !strings.Contains(err.Error(), "not present in the offline cache") || requests != 2 {
		t.Fatalf("offline miss: %v, %d requests", err, requests)
	}
	for _, rawURL := range []string{
		"http://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
		"https://api.trustedservices.intel.com.example.org/tdx/certification/v4/qe/identity",
		"https://example.org/IntelSGXRootCA.der",
		"https://api.trustedservices.intel.com:8443/tdx/certification/v4/qe/identity",
		"https://kdsintf.amd.com/vcek/v1/Milan/cert_chain",
		"file:///etc/passwd",
		"://",
	} {
		if _, _, err := getter.Get(rawURL); err == nil || !strings.Contains(err.Error(), "refusing non-Intel collateral URL") {
			t.Errorf("%s: %v", rawURL, err)
		}
	}
	if requests != 2 {
		t.Fatalf("%d requests after refused URLs", requests)
	}

	status = http.StatusNotFound
	fresh := &tdx.CachedGetter{ToolsDir: t.TempDir(), Client: client}
	if _, _, err := fresh.Get(tcbURL); err == nil || !strings.Contains(err.Error(), "HTTP Not Found") {
		t.Fatalf("HTTP 404: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fresh.ToolsDir, "attestation", "intel", tdx.CacheFilename(tcbURL))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed download was cached: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := &tdx.CachedGetter{ToolsDir: t.TempDir(), Client: client, Context: ctx}
	if _, _, err := cancelled.Get(tcbURL); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled download: %v", err)
	}

	// Damaged cache files and files of another URL are not used.
	directory := t.TempDir()
	if err := tdx.StoreCollateral(directory, tcbURL+"0", nil, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(directory, tdx.CacheFilename(tcbURL+"0")), filepath.Join(directory, tdx.CacheFilename(tcbURL))); err != nil {
		t.Fatal(err)
	}
	damaged := &tdx.CachedGetter{CollateralDir: directory, Offline: true}
	if _, _, err := damaged.Get(tcbURL); err == nil || !strings.Contains(err.Error(), "another URL") {
		t.Fatalf("cache file of another URL: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, tdx.CacheFilename(tcbURL)), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := damaged.Get(tcbURL); err == nil || !strings.Contains(err.Error(), "is damaged") {
		t.Fatalf("damaged cache file: %v", err)
	}
}

func TestCollectorAvailability(t *testing.T) {
	// This machine is not a TDX guest and has no emulator port.
	if _, err := os.Stat(tdx.GuestDevice); err == nil {
		t.Skipf("%s exists", tdx.GuestDevice)
	}
	if _, found := attest.FindEmulatorPort(); !found {
		available, detail := tdx.NewCollector().Available()
		want := "the TDX guest device /dev/tdx_guest does not exist"
		if runtime.GOARCH != "amd64" {
			want = "a TDX guest is an amd64 machine"
		}
		if available || !strings.Contains(detail, want) {
			t.Fatalf("available %v: %s", available, detail)
		}
		if _, _, err := tdx.NewCollector().Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("collection on this machine: %v", err)
		}
	}
	if tdx.NewCollector().TEE() != "tdx" {
		t.Fatal("TEE of the collector")
	}

	quote := func([64]byte) ([]byte, error) { return []byte("quote"), nil }
	for name, item := range map[string]struct {
		collector *tdx.Collector
		tsm       *tdxtest.TSM
		detail    string
		created   int
	}{
		"no provider configured": {&tdx.Collector{}, nil, "TDX report provider is not configured", 0},
		"nil provider":           {tdx.NewCollectorWithProvider(nil), nil, "TDX report provider is not configured", 0},
		"no TSM interface": {tdx.NewCollectorForTest(func() (tdx.ReportProvider, error) {
			return nil, errors.New("configfs is not mounted")
		}, nil, nil, nil), nil, "no TSM report interface in configfs: configfs is not mounted", 0},
	} {
		available, detail := item.collector.Available()
		if available || !strings.Contains(detail, item.detail) {
			t.Errorf("%s: available %v: %s", name, available, detail)
		}
	}
	for name, item := range map[string]struct {
		provider string
		guest    func() error
		detail   string
		created  int
	}{
		"SEV-SNP guest":          {"sev_guest", nil, `the TSM report provider is "sev_guest", not the TDX guest driver "tdx_guest"`, 1},
		"CCA realm":              {"arm_cca_guest", nil, `the TSM report provider is "arm_cca_guest"`, 1},
		"no registered provider": {"", nil, "the TSM report interface in configfs is not usable", 0},
		"not a TDX guest":        {"sev_guest", func() error { return errors.New("the TDX guest device does not exist") }, "the TDX guest device does not exist", 0},
	} {
		tsm := tdxtest.NewTSM(item.provider, quote)
		collector := tdx.NewCollectorForTest(func() (tdx.ReportProvider, error) { return tsm, nil }, item.guest, nil, nil)
		available, detail := collector.Available()
		if available || !strings.Contains(detail, item.detail) {
			t.Errorf("%s: available %v: %s", name, available, detail)
		}
		_, _, err := collector.Collect(context.Background(), [64]byte{})
		if err == nil || !strings.Contains(err.Error(), item.detail) {
			t.Errorf("%s: collection: %v", name, err)
		}
		// No entry is left behind, no quote was requested, and a machine
		// that is not a TDX guest never had an entry created.
		if tsm.Entries() != 0 || tsm.Requests() != 0 || tsm.Created() != 2*item.created {
			t.Errorf("%s: %d entries, %d requests, %d created", name, tsm.Entries(), tsm.Requests(), tsm.Created())
		}
	}

	tsm := tdxtest.NewTSM("tdx_guest", quote)
	collector := tdx.NewCollectorWithProvider(tsm)
	for attempt := 0; attempt < 3; attempt++ {
		if available, detail := collector.Available(); !available || detail != "TDX guest report interface is available" {
			t.Fatalf("available %v: %s", available, detail)
		}
	}
	if tsm.Entries() != 0 || tsm.Requests() != 0 || tsm.Created() != 3 {
		t.Fatalf("availability checks left %d entries and made %d requests", tsm.Entries(), tsm.Requests())
	}
}

func TestCollect(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	collector := tdx.NewCollectorWithProvider(fixture.Provider)
	request := attest.Request{Nonce: bytes.Repeat([]byte{0x77}, 32), KeyHash: bytes.Repeat([]byte{0x78}, attest.KeyHashSize), UserData: []byte("collected")}
	report, endorsements, err := collector.Collect(context.Background(), tdxtest.Binding(request))
	if err != nil || len(endorsements) != 0 {
		t.Fatalf("collection: %v, %d endorsements", err, len(endorsements))
	}
	if fixture.Provider.Entries() != 0 || fixture.Provider.Requests() != 1 || fixture.Provider.Created() != 1 {
		t.Fatalf("%d entries, %d requests, %d created", fixture.Provider.Entries(), fixture.Provider.Requests(), fixture.Provider.Created())
	}
	evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: collector.TEE(), Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: report}
	claims, err := appraise(t, evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil || !reflect.DeepEqual(claims.Measurements, fixture.Measurements) {
		t.Fatalf("collected evidence: %v: %s", err, linkNames(claims))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := collector.Collect(ctx, [64]byte{}); !errors.Is(err, context.Canceled) || fixture.Provider.Created() != 1 {
		t.Fatalf("cancelled collection: %v, %d entries created", err, fixture.Provider.Created())
	}
	fixture.Provider.FailReports(syscall.EIO)
	if _, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "collect TDX quote") || !strings.Contains(err.Error(), syscall.EIO.Error()) {
		t.Fatalf("failed collection: %v", err)
	}
	if fixture.Provider.Entries() != 0 {
		t.Fatalf("a failed collection left %d entries", fixture.Provider.Entries())
	}
	empty := tdxtest.NewTSM("tdx_guest", func([64]byte) ([]byte, error) { return nil, nil })
	if _, _, err := tdx.NewCollectorWithProvider(empty).Collect(context.Background(), [64]byte{}); err == nil || empty.Entries() != 0 {
		t.Fatalf("empty quote: %v, %d entries", err, empty.Entries())
	}
}

func TestCollectThroughTheEmulatorPort(t *testing.T) {
	chain, err := emulate.LoadOrCreateTDXChain(filepath.Join(t.TempDir(), "tdx"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(chain.Root)
	if err != nil {
		t.Fatal(err)
	}
	var measurements emulate.TDXMeasurements
	copy(measurements.MRTD[:], bytes.Repeat([]byte{0xe0}, 48))
	respond := chain.Respond(measurements)
	requests := 0
	port := func() (string, bool) { return "/dev/vport1p1", true }
	emulated := func(ctx context.Context, port, tee string, binding [64]byte) ([]byte, [][]byte, error) {
		requests++
		if port != "/dev/vport1p1" || tee != "tdx" {
			t.Errorf("request to %s for %q", port, tee)
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		quote, err := respond(binding)
		return quote, nil, err
	}
	notGuest := func() error { return errors.New("the TDX guest device /dev/tdx_guest does not exist") }
	sevGuest := tdxtest.NewTSM("sev_guest", func([64]byte) ([]byte, error) { return []byte("report"), nil })
	collector := tdx.NewCollectorForTest(func() (tdx.ReportProvider, error) { return sevGuest, nil }, notGuest, port, emulated)
	available, detail := collector.Available()
	if !available || !strings.Contains(detail, "using the emulator port /dev/vport1p1, whose quotes are signed by a test-only chain") || requests != 0 {
		t.Fatalf("available %v: %s", available, detail)
	}
	request := attest.Request{Nonce: bytes.Repeat([]byte{0x51}, 32), KeyHash: bytes.Repeat([]byte{0x52}, attest.KeyHashSize)}
	report, endorsements, err := collector.Collect(context.Background(), tdxtest.Binding(request))
	if err != nil || len(endorsements) != 0 || requests != 1 || sevGuest.Created() != 0 {
		t.Fatalf("collection: %v, %d requests, %d entries created", err, requests, sevGuest.Created())
	}
	evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: "tdx", Nonce: request.Nonce, KeyHash: request.KeyHash, Report: report}
	claims, err := appraise(t, evidence, attest.Options{EmulationRoot: root})
	if err != nil || claims.Rooted != attest.RootedEmulation || claims.Measurements["MRTD"] != strings.Repeat("e0", 48) || claims.Measurements["RTMR0"] != strings.Repeat("00", 48) {
		t.Fatalf("evidence of the emulator: %v: %s", err, linkNames(claims))
	}
	claims, err = appraise(t, evidence, attest.Options{CollateralDir: t.TempDir()})
	requireFailure(t, claims, err, "vendor-chain", "PCK certificate chain")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := collector.Collect(ctx, [64]byte{}); !errors.Is(err, context.Canceled) || requests != 1 {
		t.Fatalf("cancelled collection: %v, %d requests", err, requests)
	}

	// Without a port the collector is unavailable, and a TDX guest does not
	// use the port.
	none := tdx.NewCollectorForTest(func() (tdx.ReportProvider, error) { return sevGuest, nil }, notGuest, func() (string, bool) { return "", false }, emulated)
	if available, detail := none.Available(); available || !strings.Contains(detail, "no TDX guest interface is usable: the TDX guest device /dev/tdx_guest does not exist") {
		t.Fatalf("available %v: %s", available, detail)
	}
	if _, _, err := none.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "open TDX guest interface") {
		t.Fatalf("collection without a port: %v", err)
	}
	fixture := tdxtest.New(t, tdxtest.Options{})
	guest := tdx.NewCollectorForTest(func() (tdx.ReportProvider, error) { return fixture.Provider, nil }, nil, port, emulated)
	if available, detail := guest.Available(); !available || detail != "TDX guest report interface is available" {
		t.Fatalf("available %v: %s", available, detail)
	}
	if _, _, err := guest.Collect(context.Background(), tdxtest.Binding(request)); err != nil || requests != 1 || fixture.Provider.Requests() != 1 {
		t.Fatalf("collection in a TDX guest with an emulator port: %v, %d emulator requests", err, requests)
	}
}
