package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type testAppraiser struct {
	tee    string
	claims Claims
	err    error
}

func (appraiser testAppraiser) TEE() string { return appraiser.tee }
func (appraiser testAppraiser) Registers() []string {
	return map[string][]string{"tdx": {"MRTD", "RTMR0", "RTMR1", "RTMR2"}, "nitro": {"PCR0"}, "cca": {"RIM"}}[appraiser.tee]
}
func (appraiser testAppraiser) Appraise(context.Context, Evidence, Options) (Claims, error) {
	return appraiser.claims, appraiser.err
}

func passingLinks() []Link {
	return []Link{
		{Name: "vendor-chain", Status: StatusPass},
		{Name: "report-signature", Status: StatusPass},
		{Name: "freshness", Status: StatusPass, Detail: "report data binds the nonce"},
		{Name: "appraisal-policy", Status: StatusPass},
	}
}

// The registry is process-wide; these tests register appraisers under the
// TEE names of real families so that Verify's family check applies.
func registerTestAppraisers(t *testing.T) {
	t.Helper()
	for _, appraiser := range []testAppraiser{
		{tee: "tdx", claims: Claims{Rooted: RootedHardware, KeyType: "TEST", Measurements: map[string]string{"MRTD": "aabb", "RTMR0": "ccdd"}, Links: passingLinks()}},
		{tee: "nitro", claims: Claims{Rooted: RootedUnsigned, Links: []Link{{Name: "vendor-chain", Status: StatusFail, Detail: "untrusted root"}}}, err: errors.New("untrusted root")},
		{tee: "cca", claims: Claims{Rooted: RootedEmulation, Measurements: map[string]string{"RIM": "0011"}, Links: passingLinks()}},
	} {
		if _, exists := AppraiserFor(appraiser.tee); !exists {
			if err := RegisterAppraiser(appraiser); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRegistryRejectsDuplicatesAndEmptyNames(t *testing.T) {
	registerTestAppraisers(t)
	if err := RegisterAppraiser(testAppraiser{tee: "tdx"}); err == nil {
		t.Fatal("duplicate appraiser was accepted")
	}
	if err := RegisterAppraiser(testAppraiser{}); err == nil {
		t.Fatal("appraiser without a TEE name was accepted")
	}
	if err := RegisterCollector(nil); err == nil {
		t.Fatal("nil collector was accepted")
	}
}

func TestTEEForFamily(t *testing.T) {
	for family, want := range map[string]string{"sev": "sev-snp", "tdx": "tdx", "nitro": "nitro", "cca": "cca"} {
		if tee, exists := TEEForFamily(family); !exists || tee != want {
			t.Errorf("TEEForFamily(%q) = %q, %t", family, tee, exists)
		}
	}
	if _, exists := TEEForFamily("trusty"); exists {
		t.Error("trusty has no runtime evidence")
	}
}

func verifyFixture(tee string) (Evidence, MeasurementFile) {
	evidence := Evidence{Version: EvidenceVersion, TEE: tee, Nonce: bytes.Repeat([]byte("n"), 32), Report: []byte{1}}
	expected := MeasurementFile{Target: "tdx", Family: "tdx", Measurements: map[string]Measurement{
		"MRTD":          {Status: "computed", Value: "aabb"},
		"RTMR0":         {Status: "not-computed", Reason: "depends on the host"},
		"kernel_sha256": {Status: "computed", Value: "1122"},
	}}
	return evidence, expected
}

func TestVerifyPassesAndListsUncomparedMeasurements(t *testing.T) {
	registerTestAppraisers(t)
	evidence, expected := verifyFixture("tdx")
	verdict := Verify(context.Background(), evidence, expected, evidence.Nonce, Options{})
	if !verdict.Passed() || verdict.Rooted != RootedHardware || verdict.Scope != ScopeImage || verdict.KeyHash != strings.Repeat("0", 64) {
		t.Fatalf("verdict = %#v", verdict)
	}
	if len(verdict.Measurements) != 3 || verdict.Measurements[0].Status != "match" || verdict.Measurements[1].Status != "not-compared" ||
		verdict.Measurements[2].Name != "kernel_sha256" || verdict.Measurements[2].Status != "not-compared" {
		t.Fatalf("measurements = %#v", verdict.Measurements)
	}
	text := verdict.Text()
	for _, want := range []string{"vendor-chain: pass", "measurement MRTD: match", "measurement RTMR0: not-compared", "measurement kernel_sha256: not-compared (not a value that the evidence reports)", "measurements: pass (1 of 3 measurements compared, all match)", "runtime: pass (rooted in hardware)"} {
		if !strings.Contains(text, want) {
			t.Errorf("verdict text does not contain %q:\n%s", want, text)
		}
	}
	data, err := verdict.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"transparency", "anchors"} {
		if list, ok := decoded[name].([]any); !ok || len(list) != 0 {
			t.Errorf("verdict JSON %s = %#v, want an empty list", name, decoded[name])
		}
	}
}

func TestVerifyRejectsBrokenLinks(t *testing.T) {
	registerTestAppraisers(t)
	evidence, expected := verifyFixture("tdx")
	otherKey := bytes.Repeat([]byte{9}, KeyHashSize)
	for name, verdict := range map[string]Verdict{
		"no nonce":         Verify(context.Background(), evidence, expected, nil, Options{}),
		"other nonce":      Verify(context.Background(), evidence, expected, bytes.Repeat([]byte("x"), 32), Options{}),
		"other key hash":   Verify(context.Background(), evidence, expected, evidence.Nonce, Options{KeyHash: otherKey}),
		"mismatch":         Verify(context.Background(), evidence, MeasurementFile{Target: "tdx", Family: "tdx", Measurements: map[string]Measurement{"MRTD": {Status: "computed", Value: "0000"}}}, evidence.Nonce, Options{}),
		"nothing compared": Verify(context.Background(), evidence, MeasurementFile{Target: "tdx", Family: "tdx", Measurements: map[string]Measurement{"RTMR0": {Status: "not-computed", Reason: "host"}}}, evidence.Nonce, Options{}),
		"computed ref":     Verify(context.Background(), evidence, expected, evidence.Nonce, Options{References: map[string]string{"MRTD": "aabb"}}),
		"other target":     Verify(context.Background(), evidence, MeasurementFile{Target: "sev-snp", Family: "sev", Measurements: expected.Measurements}, evidence.Nonce, Options{}),
		"no evidence fam":  Verify(context.Background(), evidence, MeasurementFile{Target: "trusty-qemu", Family: "trusty", Measurements: expected.Measurements}, evidence.Nonce, Options{}),
	} {
		if verdict.Passed() {
			t.Errorf("%s: verdict passed: %s", name, verdict.Text())
		}
		if !hasFailedLink(verdict.Links) {
			t.Errorf("%s: verdict has no failed link: %#v", name, verdict.Links)
		}
	}

	failing, nitroExpected := verifyFixture("nitro")
	nitroExpected.Family = "nitro"
	verdict := Verify(context.Background(), failing, nitroExpected, failing.Nonce, Options{})
	if verdict.Passed() || verdict.Rooted != RootedUnsigned || len(verdict.Measurements) != 0 {
		t.Fatalf("failed vendor chain verdict = %#v", verdict)
	}
	if !strings.Contains(verdict.Text(), "runtime: fail (NOT rooted in hardware") {
		t.Fatalf("verdict text = %s", verdict.Text())
	}
}

func TestVerifyAcceptsAReferenceOnlyForUncomputedValuesAndMatchingKeyHash(t *testing.T) {
	registerTestAppraisers(t)
	evidence, expected := verifyFixture("tdx")
	evidence.KeyHash = bytes.Repeat([]byte{3}, KeyHashSize)
	verdict := Verify(context.Background(), evidence, expected, evidence.Nonce, Options{
		References: map[string]string{"RTMR0": "ccdd"},
		KeyHash:    evidence.KeyHash,
	})
	if !verdict.Passed() || verdict.Measurements[1].Status != "match" || verdict.KeyHash != strings.Repeat("03", 32) {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	if !strings.Contains(verdict.Text(), "key-binding: pass") {
		t.Fatalf("verdict text has no key-binding link:\n%s", verdict.Text())
	}
	wrong := Verify(context.Background(), evidence, expected, evidence.Nonce, Options{References: map[string]string{"RTMR0": "0000"}})
	if wrong.Passed() {
		t.Fatal("a mismatching reference passed")
	}
}

func TestVerifyMarksEmulation(t *testing.T) {
	registerTestAppraisers(t)
	evidence, _ := verifyFixture("cca")
	expected := MeasurementFile{Target: "cca-emu", Family: "cca", Measurements: map[string]Measurement{"RIM": {Status: "not-computed", Reason: "not calculated offline"}}}
	verdict := Verify(context.Background(), evidence, expected, evidence.Nonce, Options{References: map[string]string{"RIM": "0011"}})
	if !verdict.Passed() || verdict.Rooted != RootedEmulation {
		t.Fatalf("verdict = %#v", verdict)
	}
	if !strings.Contains(verdict.Text(), "runtime: pass (NOT rooted in hardware: emulation)") {
		t.Fatalf("verdict text = %s", verdict.Text())
	}
}

func TestInspectNeverComparesMeasurements(t *testing.T) {
	registerTestAppraisers(t)
	evidence, _ := verifyFixture("tdx")
	verdict := Inspect(context.Background(), evidence, nil, Options{})
	if !verdict.Passed() || verdict.Scope != ScopePlatform || len(verdict.Measurements) != 2 {
		t.Fatalf("verdict = %#v", verdict)
	}
	for _, measurement := range verdict.Measurements {
		if measurement.Status != "not-compared" || measurement.Expected != "" || measurement.Reported == "" {
			t.Fatalf("measurement = %#v", measurement)
		}
	}
	text := verdict.Text()
	if !strings.Contains(text, "freshness: not-checked") || !strings.Contains(text, "image: not checked") || strings.Contains(text, "runtime:") {
		t.Fatalf("inspect text:\n%s", text)
	}
	withNonce := Inspect(context.Background(), evidence, evidence.Nonce, Options{})
	if !withNonce.Passed() || !strings.Contains(withNonce.Text(), "freshness: pass") {
		t.Fatalf("inspect with nonce:\n%s", withNonce.Text())
	}
	if Inspect(context.Background(), evidence, bytes.Repeat([]byte("x"), 32), Options{}).Passed() {
		t.Fatal("inspect passed with another nonce")
	}
	unknown := evidence
	unknown.TEE = "unknown-tee"
	if Inspect(context.Background(), unknown, nil, Options{}).Passed() {
		t.Fatal("inspect passed without an appraiser")
	}
}
