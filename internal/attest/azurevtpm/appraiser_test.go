package azurevtpm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/azurevtpm/azurevtpmtest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
	"github.com/shore-technologies/teesta/internal/attest/tdx/tdxtest"
)

var bothKinds = []string{HardwareSEVSNP, HardwareTDX}

func register(t *testing.T) {
	t.Helper()
	if _, registered := attest.AppraiserFor(TEE); !registered {
		if err := attest.RegisterAppraiser(NewAppraiser()); err != nil {
			t.Fatal(err)
		}
	}
}

func appraise(evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	return NewAppraiser().Appraise(context.Background(), evidence, options)
}

func describe(claims attest.Claims) string {
	var text strings.Builder
	fmt.Fprintf(&text, "rooted %s, key %q, debug %t, %d measurements\n", claims.Rooted, claims.KeyType, claims.Debug, len(claims.Measurements))
	for _, link := range claims.Links {
		fmt.Fprintf(&text, "  %s: %s (%s)\n", link.Name, link.Status, link.Detail)
	}
	return text.String()
}

func linkNames(claims attest.Claims) []string {
	names := make([]string, 0, len(claims.Links))
	for _, link := range claims.Links {
		names = append(names, link.Name)
	}
	return names
}

// requireFailure checks that evidence failed at one link, after links that
// passed, with a detail that contains the text, and reports no measurement.
func requireFailure(t *testing.T, claims attest.Claims, err error, link, text string) {
	t.Helper()
	if err == nil {
		t.Fatalf("evidence passed, want a failure of %s:\n%s", link, describe(claims))
	}
	if len(claims.Measurements) != 0 {
		t.Fatalf("failed evidence reports measurements:\n%s", describe(claims))
	}
	if len(claims.Links) == 0 {
		t.Fatalf("no link failed: %v", err)
	}
	for _, earlier := range claims.Links[:len(claims.Links)-1] {
		if earlier.Status == attest.StatusFail {
			t.Fatalf("more than one link failed:\n%s", describe(claims))
		}
	}
	last := claims.Links[len(claims.Links)-1]
	if last.Name != link || last.Status != attest.StatusFail || !strings.Contains(last.Detail, text) {
		t.Fatalf("want a failure of %s with %q, got:\n%s", link, text, describe(claims))
	}
}

func requirePass(t *testing.T, fixture azurevtpmtest.Fixture, claims attest.Claims, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("evidence failed: %v\n%s", err, describe(claims))
	}
	if claims.Rooted != attest.RootedEmulation {
		t.Fatalf("rooted = %s", claims.Rooted)
	}
	if !reflect.DeepEqual(claims.Measurements, fixture.Measurements) || len(claims.Measurements) != PCRCount+1 {
		t.Fatalf("measurements = %v, want %v", claims.Measurements, fixture.Measurements)
	}
	for _, link := range claims.Links {
		if link.Status == attest.StatusFail {
			t.Fatalf("a link of passing evidence failed:\n%s", describe(claims))
		}
	}
}

func TestAppraiseValidEvidence(t *testing.T) {
	links := map[string][]string{
		HardwareSEVSNP: {"vendor-chain", "report-signature", "vtpm-binding", "vtpm-quote", "freshness", "appraisal-policy", "paravisor"},
		HardwareTDX:    {"vendor-chain", "report-signature", "tcb-status", "vtpm-binding", "vtpm-quote", "freshness", "appraisal-policy", "paravisor"},
	}
	keyTypes := map[string]string{HardwareSEVSNP: "VCEK, vTPM attestation key", HardwareTDX: "Intel PCK, vTPM attestation key"}
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware, SecureBoot: true})
			claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
			requirePass(t, fixture, claims, err)
			if !reflect.DeepEqual(linkNames(claims), links[hardware]) {
				t.Fatalf("links = %v, want %v", linkNames(claims), links[hardware])
			}
			if claims.KeyType != keyTypes[hardware] || claims.Debug || len(claims.Chain) == 0 {
				t.Fatalf("claims:\n%s", describe(claims))
			}
			if claims.Measurements["PCR11"] != strings.Repeat("0c", 32) || claims.Measurements["PCR17"] != strings.Repeat("ff", 32) {
				t.Fatalf("measurements = %v", claims.Measurements)
			}
			// The measurement of the hardware report is that of the
			// paravisor: it is reported, but not as a register of an image.
			for _, name := range []string{"LAUNCH_DIGEST", "MRTD", "RTMR0"} {
				if _, reported := claims.Measurements[name]; reported {
					t.Fatalf("%s is reported as a measurement", name)
				}
			}
			want := map[string]string{
				"hardware":              hardware,
				"vm-secure-boot":        "true",
				"vm-console-enabled":    "true",
				"vm-tpm-persisted":      "true",
				"vm-vmUniqueId":         "D270E56B-F668-4990-A5BC-9B624576841D",
				"vtpm-firmware-version": "0x2020031200120003",
				"vtpm-reset-count":      "3",
				"vtpm-restart-count":    "1",
			}
			if hardware == HardwareSEVSNP {
				want["paravisor-launch-digest"] = strings.Repeat("c4", 48)
				want["reported"] = fmt.Sprintf("0x%016x", uint64(azurevtpmtest.SNPTCB))
			} else {
				want["paravisor-mrtd"] = hex.EncodeToString(azurevtpmtest.ParavisorMRTD)
				want["paravisor-rtmr3"] = strings.Repeat("00", 48)
				want["tee-tcb-svn"] = hex.EncodeToString(tdxtest.TEETCBSVN)
			}
			for name, value := range want {
				if claims.TCB[name] != value {
					t.Fatalf("TCB[%s] = %q, want %q; TCB = %v", name, claims.TCB[name], value, claims.TCB)
				}
			}
			if _, reported := claims.TCB["vm-user-data"]; reported {
				t.Fatalf("user data of zeros is reported: %v", claims.TCB)
			}
			if _, evaluated := claims.TCB["status"]; evaluated {
				t.Fatalf("a TCB status is reported under an emulation root: %v", claims.TCB)
			}
		})
	}
}

func TestRegisters(t *testing.T) {
	registers := NewAppraiser().Registers()
	if len(registers) != 25 || registers[0] != "PCR0" || registers[11] != "PCR11" || registers[23] != "PCR23" || registers[24] != ParavisorRegister {
		t.Fatalf("registers = %v", registers)
	}
	if NewAppraiser().TEE() != "azure-vtpm" || NewCollector().TEE() != "azure-vtpm" {
		t.Fatal("TEE name")
	}
}

func TestAppraiseWithoutTheEmulationRoot(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			offline := t.TempDir()
			// The pinned root of the vendor does not issue the test chain.
			claims, err := appraise(fixture.Evidence, attest.Options{CollateralDir: offline})
			requireFailure(t, claims, err, "vendor-chain", "")
			if claims.Rooted != attest.RootedUnsigned || len(claims.Links) != 1 {
				t.Fatalf("claims:\n%s", describe(claims))
			}
			// The root of the other vendor's test chain.
			other := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: map[string]string{HardwareSEVSNP: HardwareTDX, HardwareTDX: HardwareSEVSNP}[hardware]})
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: other.Root})
			requireFailure(t, claims, err, "vendor-chain", "")
			if claims.Rooted != attest.RootedUnsigned {
				t.Fatalf("rooted = %s", claims.Rooted)
			}
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")})
			requireFailure(t, claims, err, "vendor-chain", "")
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: []byte("garbage")})
			requireFailure(t, claims, err, "vendor-chain", "")
		})
	}
	// Another chain of the same shape.
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: HardwareTDX})
	claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: tdxtest.NewChain(t).RootPEM()})
	requireFailure(t, claims, err, "vendor-chain", "")
	if claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("rooted = %s", claims.Rooted)
	}
}

func TestAppraiseTheExpectedHardware(t *testing.T) {
	for _, hardware := range bothKinds {
		fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
		other := map[string]string{HardwareSEVSNP: HardwareTDX, HardwareTDX: HardwareSEVSNP}[hardware]
		claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, Hardware: hardware})
		requirePass(t, fixture, claims, err)
		claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, Hardware: other})
		requireFailure(t, claims, err, "report-format", fmt.Sprintf("a hardware report of %s, not of %s", hardware, other))
		if claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("rooted = %s", claims.Rooted)
		}
		for _, unknown := range []string{"nitro", "SEV-SNP", "sev-snp ", "cca"} {
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, Hardware: unknown})
			requireFailure(t, claims, err, "report-format", "cannot be asked for")
		}
	}
}

// rebuilt returns evidence of the machine with another HCL report.
func rebuilt(t *testing.T, fixture azurevtpmtest.Fixture, report []byte) attest.Evidence {
	t.Helper()
	parts := azurevtpmtest.Decode(t, fixture.Evidence.Report)
	parts.HCLReport = report
	return fixture.Assemble(t, fixture.Request, parts)
}

// hardwareReport returns a hardware report of the kind of the fixture with
// the given report data, and its endorsement.
func hardwareReport(t *testing.T, hardware string, reportData [64]byte) (report, endorsement []byte) {
	t.Helper()
	if hardware == HardwareTDX {
		report, endorsement, _ = azurevtpmtest.TDReport(t, reportData, false)
		return report, endorsement
	}
	report, endorsement, _ = azurevtpmtest.SNPReport(t, reportData, false)
	return report, endorsement
}

func reportType(hardware string) uint32 {
	if hardware == HardwareTDX {
		return azurevtpmtest.ReportTypeTDX
	}
	return azurevtpmtest.ReportTypeSNP
}

func TestAppraiseTheBindingOfTheKey(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			options := attest.Options{EmulationRoot: fixture.Root}
			intruder := azurevtpmtest.Key(t, 1)

			// The quote is signed by another key than that of the claims.
			evidence := fixture.Sign(t, fixture.Request, azurevtpmtest.Quote{})
			parts := azurevtpmtest.Decode(t, evidence.Report)
			parts.Quote, parts.Signature = azurevtpmtest.Quote{QualifyingData: azurevtpmtest.QualifyingData(fixture.Request), PCRs: fixture.Values}.Sign(t, intruder)
			claims, err := appraise(fixture.Assemble(t, fixture.Request, parts), options)
			requireFailure(t, claims, err, "vtpm-quote", "not signed by the attestation key of the runtime claims")

			// The claims name the key of an intruder, who signs the quote;
			// the hardware report binds the claims of the machine.
			forged := azurevtpmtest.RuntimeClaims(&intruder.PublicKey, false)
			report := azurevtpmtest.HCL{ReportType: reportType(hardware), HardwareReport: fixture.HardwareReport, Claims: forged}.Bytes()
			parts.HCLReport = report
			claims, err = appraise(fixture.Assemble(t, fixture.Request, parts), options)
			requireFailure(t, claims, err, "vtpm-binding", "does not bind the runtime claims")
			if claims.TCB["vm-secure-boot"] != "" {
				t.Fatalf("claims that the hardware does not bind are reported: %v", claims.TCB)
			}

			// The claims are changed after the hardware report was made.
			for _, change := range [][2]string{{`"secure-boot":false`, `"secure-boot":true `}, {"D270E56B", "D270E56C"}, {`"AQAB"`, `"AQAD"`}} {
				changed := bytes.Replace(fixture.Claims, []byte(change[0]), []byte(change[1]), 1)
				if bytes.Equal(changed, fixture.Claims) {
					t.Fatalf("the claims do not contain %s", change[0])
				}
				report := azurevtpmtest.HCL{ReportType: reportType(hardware), HardwareReport: fixture.HardwareReport, Claims: changed}.Bytes()
				claims, err = appraise(rebuilt(t, fixture, report), options)
				requireFailure(t, claims, err, "vtpm-binding", "does not bind the runtime claims")
			}

			// A hardware report of another machine: the chain is valid, the
			// report data binds other claims. For TDX the TD report and the
			// TD quote are both of that machine.
			foreign, endorsement := hardwareReport(t, hardware, azurevtpmtest.ReportData(forged, azurevtpmtest.HashSHA256))
			evidence = rebuilt(t, fixture, azurevtpmtest.HCL{ReportType: reportType(hardware), HardwareReport: foreign, Claims: fixture.Claims}.Bytes())
			evidence.Endorsements = [][]byte{endorsement}
			claims, err = appraise(evidence, options)
			requireFailure(t, claims, err, "vtpm-binding", "does not bind the runtime claims")
			if claims.Rooted != attest.RootedEmulation {
				t.Fatalf("rooted = %s", claims.Rooted)
			}

			// The hash in the report data is not followed by zeros.
			padded := azurevtpmtest.ReportData(fixture.Claims, azurevtpmtest.HashSHA256)
			padded[63] = 1
			tailed, endorsement := hardwareReport(t, hardware, padded)
			evidence = rebuilt(t, fixture, azurevtpmtest.HCL{ReportType: reportType(hardware), HardwareReport: tailed, Claims: fixture.Claims}.Bytes())
			evidence.Endorsements = [][]byte{endorsement}
			claims, err = appraise(evidence, options)
			requireFailure(t, claims, err, "vtpm-binding", "followed by zeros")
		})
	}
}

// bound returns evidence of the kind of the fixture whose hardware report
// binds the given claims with the given hash, and whose quote the key
// signs.
func bound(t *testing.T, fixture azurevtpmtest.Fixture, hcl azurevtpmtest.HCL, key *rsa.PrivateKey) attest.Evidence {
	t.Helper()
	hashType := hcl.HashType
	if hashType == 0 {
		hashType = azurevtpmtest.HashSHA256
	}
	report, endorsement := hardwareReport(t, fixture.Hardware, azurevtpmtest.ReportData(hcl.Claims, hashType))
	hcl.ReportType, hcl.HardwareReport = reportType(fixture.Hardware), report
	parts := azurevtpmtest.Decode(t, fixture.Evidence.Report)
	parts.HCLReport = hcl.Bytes()
	parts.Quote, parts.Signature = azurevtpmtest.Quote{QualifyingData: azurevtpmtest.QualifyingData(fixture.Request), PCRs: fixture.Values}.Sign(t, key)
	evidence := fixture.Assemble(t, fixture.Request, parts)
	evidence.Endorsements = [][]byte{endorsement}
	return evidence
}

func TestAppraiseTheRuntimeClaims(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			options := attest.Options{EmulationRoot: fixture.Root}

			// Other hashes of the claims, the runtime data of version 2
			// with its extension, and the first version of the report.
			for name, hcl := range map[string]azurevtpmtest.HCL{
				"SHA-384":        {HashType: azurevtpmtest.HashSHA384},
				"SHA-512":        {HashType: azurevtpmtest.HashSHA512},
				"data version 2": {DataVersion: 2},
				"version 1":      {Version: 1},
			} {
				hcl.Claims = fixture.Claims
				claims, err := appraise(bound(t, fixture, hcl, fixture.Key), options)
				if err != nil || !reflect.DeepEqual(claims.Measurements, fixture.Measurements) {
					t.Fatalf("%s: %v\n%s", name, err, describe(claims))
				}
				if hcl.HashType != 0 && !strings.Contains(claims.Links[len(claims.Links)-5].Detail, name+" hash of the runtime claims") {
					t.Fatalf("%s: %s", name, describe(claims))
				}
			}

			// Claims that the hardware binds and that carry no usable key.
			small, err := rsa.GenerateKey(rand.Reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			document := func(change func(keys []any) []any) []byte {
				var claims map[string]any
				if err := json.Unmarshal(fixture.Claims, &claims); err != nil {
					t.Fatal(err)
				}
				claims["keys"] = change(claims["keys"].([]any))
				encoded, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				return encoded
			}
			set := func(name string, value any) func(keys []any) []any {
				return func(keys []any) []any {
					keys[0].(map[string]any)[name] = value
					return keys
				}
			}
			for name, test := range map[string]struct {
				claims []byte
				key    *rsa.PrivateKey
				want   string
			}{
				"no key":           {document(func(keys []any) []any { return keys[1:] }), fixture.Key, "carry no key named HCLAkPub"},
				"no keys":          {[]byte(`{"vm-configuration":{}}`), fixture.Key, "carry no key named HCLAkPub"},
				"two keys":         {document(func(keys []any) []any { return append(keys, keys[0]) }), fixture.Key, "more than one key named HCLAkPub"},
				"another key type": {document(set("kty", "EC")), fixture.Key, "not RSA"},
				"a small key":      {azurevtpmtest.RuntimeClaims(&small.PublicKey, false), small, "modulus of 1024 bits"},
				"padded base64":    {document(set("e", "AQAB==")), fixture.Key, "not base64url"},
				"standard base64":  {document(set("n", strings.Repeat("+/", 171))), fixture.Key, "not base64url"},
				"an even exponent": {document(set("e", "AQAA")), fixture.Key, "unusable public exponent"},
				"exponent one":     {document(set("e", "AQ")), fixture.Key, "unusable public exponent"},
				"a large exponent": {document(set("e", "AQAAAAAB")), fixture.Key, "unusable public exponent"},
			} {
				claims, err := appraise(bound(t, fixture, azurevtpmtest.HCL{Claims: test.claims}, test.key), options)
				requireFailure(t, claims, err, "vtpm-binding", test.want)
				if claims.Rooted != attest.RootedEmulation {
					t.Fatalf("%s: rooted = %s", name, claims.Rooted)
				}
			}
			// Claims that are not a JSON document.
			claims, err := appraise(bound(t, fixture, azurevtpmtest.HCL{Claims: []byte(`{"keys":[`)}, fixture.Key), options)
			requireFailure(t, claims, err, "report-format", "not a JSON document")
		})
	}
}

func TestAppraiseTheQuote(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			options := attest.Options{EmulationRoot: fixture.Root}
			other := append([][]byte(nil), fixture.Values...)
			other[11] = bytes.Repeat([]byte{0x77}, 32)
			for name, test := range map[string]struct {
				quote azurevtpmtest.Quote
				want  string
			}{
				"not made by the TPM":       {azurevtpmtest.Quote{Magic: 0xff544346}, "not with TPM_GENERATED_VALUE"},
				"a certification":           {azurevtpmtest.Quote{Type: azurevtpmtest.AttestCertify}, "not a quote"},
				"another bank":              {azurevtpmtest.Quote{Bank: azurevtpmtest.AlgSHA384}, "not SHA-256"},
				"fewer PCRs":                {azurevtpmtest.Quote{Select: []byte{0xff, 0xff, 0x7f}}, "want all 24 PCRs"},
				"PCR 11 alone":              {azurevtpmtest.Quote{Select: []byte{0x00, 0x08, 0x00}, PCRs: fixture.Values[11:12]}, "want all 24 PCRs"},
				"a selection of two bytes":  {azurevtpmtest.Quote{Select: []byte{0xff, 0xff}}, "want all 24 PCRs"},
				"a selection of four bytes": {azurevtpmtest.Quote{Select: []byte{0xff, 0xff, 0xff, 0x00}}, "want all 24 PCRs"},
				"two banks":                 {azurevtpmtest.Quote{SecondBank: azurevtpmtest.AlgSHA384}, "selects PCRs of 2 banks"},
				"other PCR values":          {azurevtpmtest.Quote{PCRs: other}, "not those that the quote covers"},
				"another digest":            {azurevtpmtest.Quote{Digest: bytes.Repeat([]byte{1}, 32)}, "not those that the quote covers"},
				"a short digest":            {azurevtpmtest.Quote{Digest: pcrDigest(fixture.Values)[:31]}, "not those that the quote covers"},
				"data after the quote":      {azurevtpmtest.Quote{Trailer: []byte{0}}, "followed by other data"},
				"a PSS signature":           {azurevtpmtest.Quote{Scheme: azurevtpmtest.AlgRSAPSS}, "want RSASSA"},
				"a SHA-384 signature":       {azurevtpmtest.Quote{Hash: azurevtpmtest.AlgSHA384}, "want RSASSA"},
			} {
				claims, err := appraise(fixture.Sign(t, fixture.Request, test.quote), options)
				requireFailure(t, claims, err, "vtpm-quote", test.want)
				if !reflect.DeepEqual(linkNames(claims)[len(claims.Links)-2:], []string{"vtpm-binding", "vtpm-quote"}) {
					t.Fatalf("%s:\n%s", name, describe(claims))
				}
			}

			// PCR values of the evidence that the quote does not cover.
			for _, index := range []int{0, 11, 23} {
				parts := azurevtpmtest.Decode(t, fixture.Evidence.Report)
				parts.PCRs = append([][]byte(nil), parts.PCRs...)
				parts.PCRs[index] = bytes.Repeat([]byte{0x5a}, 32)
				claims, err := appraise(fixture.Assemble(t, fixture.Request, parts), options)
				requireFailure(t, claims, err, "vtpm-quote", "not those that the quote covers")
			}
			// Two PCR values in the other order.
			parts := azurevtpmtest.Decode(t, fixture.Evidence.Report)
			parts.PCRs = append([][]byte(nil), parts.PCRs...)
			parts.PCRs[3], parts.PCRs[4] = parts.PCRs[4], parts.PCRs[3]
			claims, err := appraise(fixture.Assemble(t, fixture.Request, parts), options)
			requireFailure(t, claims, err, "vtpm-quote", "not those that the quote covers")

			// A signature structure that is cut off, extended or changed.
			parts = azurevtpmtest.Decode(t, fixture.Evidence.Report)
			signature := parts.Signature
			for name, changed := range map[string][]byte{
				"cut off":  signature[:len(signature)-1],
				"extended": append(append([]byte(nil), signature...), 0),
				"changed":  append(append([]byte(nil), signature[:40]...), append([]byte{signature[40] ^ 1}, signature[41:]...)...),
				"header":   signature[:4],
			} {
				parts.Signature = changed
				claims, err := appraise(fixture.Assemble(t, fixture.Request, parts), options)
				requireFailure(t, claims, err, "vtpm-quote", "")
				if claims.Links[len(claims.Links)-2].Name != "vtpm-binding" {
					t.Fatalf("%s:\n%s", name, describe(claims))
				}
			}
			// The signature of another quote of the same key.
			parts = azurevtpmtest.Decode(t, fixture.Evidence.Report)
			_, parts.Signature = azurevtpmtest.Quote{QualifyingData: bytes.Repeat([]byte{1}, 32), PCRs: fixture.Values}.Sign(t, fixture.Key)
			claims, err = appraise(fixture.Assemble(t, fixture.Request, parts), options)
			requireFailure(t, claims, err, "vtpm-quote", "not signed by the attestation key")
		})
	}
}

func TestAppraiseFreshness(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			options := attest.Options{EmulationRoot: fixture.Root}
			for name, change := range map[string]func(evidence *attest.Evidence){
				"another nonce":     func(evidence *attest.Evidence) { evidence.Nonce = bytes.Repeat([]byte{0x6f}, 32) },
				"a longer nonce":    func(evidence *attest.Evidence) { evidence.Nonce = append(bytes.Repeat([]byte{0x6e}, 32), 0) },
				"another key hash":  func(evidence *attest.Evidence) { evidence.KeyHash = bytes.Repeat([]byte{0x4c}, 32) },
				"no key hash":       func(evidence *attest.Evidence) { evidence.KeyHash = nil },
				"other user data":   func(evidence *attest.Evidence) { evidence.UserData = []byte("fixturf") },
				"no user data":      func(evidence *attest.Evidence) { evidence.UserData = nil },
				"more user data":    func(evidence *attest.Evidence) { evidence.UserData = []byte("fixture ") },
				"swapped key hash":  func(evidence *attest.Evidence) { evidence.KeyHash, evidence.Nonce = evidence.Nonce, evidence.KeyHash },
				"another key hash2": func(evidence *attest.Evidence) { evidence.KeyHash = bytes.Repeat([]byte{0x4b}, 31) },
			} {
				evidence := fixture.Evidence
				change(&evidence)
				claims, err := appraise(evidence, options)
				if err == nil {
					t.Fatalf("%s: the evidence passed", name)
				}
				requireFailure(t, claims, err, "freshness", "")
				if claims.Links[len(claims.Links)-2].Name != "vtpm-quote" {
					t.Fatalf("%s:\n%s", name, describe(claims))
				}
			}
			// The core defines the binding over the nonce followed by the
			// user data, so a byte that moves from one to the other leaves
			// it unchanged; the nonce of the verifier is what fixes the two.
			moved := fixture.Evidence
			moved.Nonce, moved.UserData = append(append([]byte(nil), moved.Nonce...), 'f'), []byte("ixture")
			if _, err := appraise(moved, options); err != nil {
				t.Fatalf("the binding of the core changed: %v", err)
			}
			register(t)
			verdict := attest.VerifyService(context.Background(), moved, fixture.MeasurementFile(fixture.Service().Name), fixture.Service(), fixture.Request.Nonce, options)
			if verdict.Passed() || verdictLink(verdict, "freshness").Status != attest.StatusFail {
				t.Fatalf("evidence with a moved byte passed for the nonce of the verifier:\n%s", verdict.Text())
			}

			// A quote for another request passes with that request only.
			request := attest.Request{Nonce: bytes.Repeat([]byte{0x01}, 32), KeyHash: bytes.Repeat([]byte{0x02}, 32), UserData: []byte("other")}
			evidence := fixture.Sign(t, request, azurevtpmtest.Quote{})
			claims, err := appraise(evidence, options)
			requirePass(t, fixture, claims, err)
			evidence.Nonce, evidence.KeyHash, evidence.UserData = fixture.Request.Nonce, fixture.Request.KeyHash, fixture.Request.UserData
			claims, err = appraise(evidence, options)
			requireFailure(t, claims, err, "freshness", "not the SHA-256 digest of the binding")

			// Qualifying data that is derived in another way.
			binding := azurevtpmtest.Binding(fixture.Request)
			for name, qualifying := range map[string][]byte{
				"the binding":           binding[:],
				"half of the binding":   binding[:32],
				"the nonce":             fixture.Request.Nonce,
				"nothing":               {},
				"a longer digest":       append(azurevtpmtest.QualifyingData(fixture.Request), 0),
				"a shorter digest":      azurevtpmtest.QualifyingData(fixture.Request)[:31],
				"the digest of a nonce": QualifyingData([64]byte(append(append([]byte(nil), fixture.Request.Nonce...), fixture.Request.Nonce...))),
			} {
				claims, err := appraise(fixture.Sign(t, fixture.Request, azurevtpmtest.Quote{QualifyingData: qualifying}), options)
				requireFailure(t, claims, err, "freshness", "not the SHA-256 digest of the binding")
				_ = name
			}
		})
	}
}

func TestAppraiseThePolicyOfTheHardware(t *testing.T) {
	minimum := map[string]struct{ equal, higher, malformed string }{
		HardwareSEVSNP: {fmt.Sprintf("0x%016x", uint64(azurevtpmtest.SNPTCB)), fmt.Sprintf("0x%016x", uint64(azurevtpmtest.SNPTCB)+1), hex.EncodeToString(tdxtest.TEETCBSVN)},
		HardwareTDX:    {hex.EncodeToString(tdxtest.TEETCBSVN), "06" + hex.EncodeToString(tdxtest.TEETCBSVN)[2:], fmt.Sprintf("0x%016x", uint64(azurevtpmtest.SNPTCB))},
	}
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			// Debug is the debug policy of the hardware report.
			debug := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware, Debug: true})
			claims, err := appraise(debug.Evidence, attest.Options{EmulationRoot: debug.Root})
			requireFailure(t, claims, err, "appraisal-policy", "debugging")
			if !claims.Debug || claims.Rooted != attest.RootedEmulation || claims.Links[len(claims.Links)-2].Name != "freshness" {
				t.Fatalf("claims:\n%s", describe(claims))
			}
			claims, err = appraise(debug.Evidence, attest.Options{EmulationRoot: debug.Root, AllowDebug: true})
			requirePass(t, debug, claims, err)
			if !claims.Debug || !strings.Contains(claims.Links[len(claims.Links)-2].Detail, "debug is enabled and was allowed by the caller") {
				t.Fatalf("claims:\n%s", describe(claims))
			}
			// The quote is still checked when the policy fails.
			claims, err = appraise(debug.Sign(t, debug.Request, azurevtpmtest.Quote{Type: azurevtpmtest.AttestCertify}), attest.Options{EmulationRoot: debug.Root})
			requireFailure(t, claims, err, "vtpm-quote", "not a quote")

			// The minimum TCB is that of the hardware, in its format.
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: minimum[hardware].equal})
			requirePass(t, fixture, claims, err)
			if !strings.Contains(claims.Links[len(claims.Links)-2].Detail, minimum[hardware].equal) {
				t.Fatalf("claims:\n%s", describe(claims))
			}
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: minimum[hardware].higher})
			requireFailure(t, claims, err, "appraisal-policy", "")
			claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: minimum[hardware].malformed})
			requireFailure(t, claims, err, "appraisal-policy", "minimum TCB")
		})
	}
}

func TestAppraiseEvidenceOfAnotherTEE(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	for _, tee := range []string{"sev-snp", "tdx", "nitrotpm", "", "azure-vtpm "} {
		evidence := fixture.Evidence
		evidence.TEE = tee
		claims, err := appraise(evidence, options)
		requireFailure(t, claims, err, "report-format", "the Azure vTPM appraiser received")
	}
	// The reports of the hardware appraisers are not Azure evidence.
	snp := sevsnptest.New(t, sevsnptest.Options{})
	snp.Evidence.TEE = TEE
	claims, err := appraise(snp.Evidence, attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "report-format", "")
	td := tdxtest.New(t, tdxtest.Options{})
	td.Evidence.TEE = TEE
	claims, err = appraise(td.Evidence, attest.Options{EmulationRoot: td.Root})
	requireFailure(t, claims, err, "report-format", "")
	// And Azure evidence is not evidence of the hardware appraisers.
	register(t)
	evidence := fixture.Evidence
	evidence.TEE = "sev-snp"
	if verdict := attest.Inspect(context.Background(), evidence, evidence.Nonce, options); verdict.Passed() {
		t.Fatalf("Azure evidence passed as SEV-SNP evidence:\n%s", verdict.Text())
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	claims, err = NewAppraiser().Appraise(cancelled, fixture.Evidence, options)
	if err != context.Canceled || len(claims.Measurements) != 0 {
		t.Fatalf("cancelled appraisal: %v\n%s", err, describe(claims))
	}
}

func TestAppraiseTheEndorsements(t *testing.T) {
	snp := azurevtpmtest.New(t, azurevtpmtest.Options{})
	td := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: HardwareTDX})
	with := func(fixture azurevtpmtest.Fixture, endorsements ...[]byte) attest.Evidence {
		evidence := fixture.Evidence
		evidence.Endorsements = endorsements
		return evidence
	}

	// SEV-SNP: the certificate is optional, but an emulation root fetches
	// nothing, and the offline cache of a verifier does not hold it.
	claims, err := appraise(with(snp), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "vendor-chain", "")
	claims, err = appraise(with(snp), attest.Options{CollateralDir: t.TempDir()})
	requireFailure(t, claims, err, "vendor-chain", "")
	claims, err = appraise(with(snp, snp.Endorsement, snp.Endorsement), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "report-format", "at most one endorsement")
	claims, err = appraise(with(snp, []byte{}), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "report-format", "an endorsement of the evidence has 0 bytes")
	claims, err = appraise(with(snp, make([]byte, maxEndorsementSize+1)), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "report-format", "an endorsement of the evidence has")
	claims, err = appraise(with(snp, td.Endorsement), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "vendor-chain", "")
	claims, err = appraise(with(snp, snp.Endorsement[:len(snp.Endorsement)-1]), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "vendor-chain", "")

	// TDX: the TD quote is required.
	options := attest.Options{EmulationRoot: td.Root}
	claims, err = appraise(with(td), options)
	requireFailure(t, claims, err, "report-format", "needs one endorsement, the TD quote")
	claims, err = appraise(with(td, td.Endorsement, td.Endorsement), options)
	requireFailure(t, claims, err, "report-format", "needs one endorsement")
	claims, err = appraise(with(td, snp.Endorsement), options)
	requireFailure(t, claims, err, "report-format", "parse TDX quote")
	claims, err = appraise(with(td, snp.HardwareReport), options)
	requireFailure(t, claims, err, "report-format", "parse TDX quote")

	// A TD quote for another TD report: of a TD with other measurements
	// that binds the same claims, and of the same TD with other claims.
	reportData := azurevtpmtest.ReportData(td.Claims, azurevtpmtest.HashSHA256)
	chain := azurevtpmtest.TDXChain(t)
	for name, quote := range map[string]tdxtest.Quote{
		"MRTD":          {MRTD: bytes.Repeat([]byte{0x9b}, 48), ReportData: reportData},
		"RTMR0":         {MRTD: azurevtpmtest.ParavisorMRTD, RTMRs: [4][]byte{{1}}, ReportData: reportData},
		"RTMR3":         {MRTD: azurevtpmtest.ParavisorMRTD, RTMRs: [4][]byte{nil, nil, nil, {1}}, ReportData: reportData},
		"TD attributes": {MRTD: azurevtpmtest.ParavisorMRTD, Debug: true, ReportData: reportData},
		"TEE TCB SVN":   {MRTD: azurevtpmtest.ParavisorMRTD, TEETCBSVN: append([]byte{6}, tdxtest.TEETCBSVN[1:]...), ReportData: reportData},
		"report data":   {MRTD: azurevtpmtest.ParavisorMRTD, ReportData: [64]byte{1}},
	} {
		claims, err := appraise(with(td, chain.Sign(t, quote)), attest.Options{EmulationRoot: td.Root, AllowDebug: true})
		requireFailure(t, claims, err, "report-format", "was not issued for the TD report of the HCL report: "+name+" differs")
	}
	// Every value that the quote copies from the report is compared.
	compared := map[string]int{"report data": tdReportData, "TEE TCB SVN": tdTEETCBSVN, "MRSEAM": tdMRSEAM, "MRSIGNERSEAM": tdMRSignerSEAM,
		"TD attributes": tdAttributes, "XFAM": tdXFAM, "MRTD": tdMRTD, "MRCONFIGID": tdMRConfigID, "MROWNER": tdMROwner, "MROWNERCONFIG": tdMROwnerConfig,
		"RTMR0": tdRTMR0, "RTMR1": tdRTMR0 + 48, "RTMR2": tdRTMR0 + 96, "RTMR3": tdRTMR0 + 144}
	sizes := map[string]int{"report data": 64, "TEE TCB SVN": 16, "TD attributes": 8, "XFAM": 8}
	for name, offset := range compared {
		size := sizes[name]
		if size == 0 {
			size = 48
		}
		for _, position := range []int{offset, offset + size - 1} {
			report := append([]byte(nil), td.Report...)
			report[hclHeaderSize+position] ^= 0x10
			claims, err := appraise(rebuilt(t, td, report), options)
			requireFailure(t, claims, err, "report-format", name+" differs")
		}
	}
	// A valid TD quote of another chain for this TD report.
	foreign := tdxtest.NewChain(t)
	claims, err = appraise(with(td, foreign.Sign(t, tdxtest.Quote{MRTD: azurevtpmtest.ParavisorMRTD, ReportData: reportData})), options)
	requireFailure(t, claims, err, "vendor-chain", "")
	claims, err = appraise(with(td, foreign.Sign(t, tdxtest.Quote{MRTD: azurevtpmtest.ParavisorMRTD, ReportData: reportData})), attest.Options{EmulationRoot: foreign.RootPEM()})
	requirePass(t, td, claims, err)

	// The type of the hardware report is not signed: evidence whose type
	// is changed finds no report of that type.
	report := append([]byte(nil), snp.Report...)
	binary.LittleEndian.PutUint32(report[runtimeHeaderOffset+8:], reportTypeTDX)
	claims, err = appraise(rebuilt(t, snp, report), attest.Options{EmulationRoot: snp.Root})
	requireFailure(t, claims, err, "report-format", "parse TDX quote")
	report = append([]byte(nil), td.Report...)
	binary.LittleEndian.PutUint32(report[runtimeHeaderOffset+8:], reportTypeSNP)
	claims, err = appraise(rebuilt(t, td, report), options)
	if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("a TD report passed as an SEV-SNP report:\n%s", describe(claims))
	}
}

func TestAppraiseTheFormat(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	put := func(offset int, value uint32) func(report []byte) []byte {
		return func(report []byte) []byte {
			binary.LittleEndian.PutUint32(report[offset:], value)
			return report
		}
	}
	for name, test := range map[string]struct {
		change func(report []byte) []byte
		want   string
	}{
		"another signature":        {put(0, 0x414c4349), `not with the signature "HCLA"`},
		"version 0":                {put(4, 0), "version 0 of the HCL report is not supported"},
		"version 3":                {put(4, 3), "version 3 of the HCL report is not supported"},
		"a smaller size":           {put(8, uint32(len(fixture.Report)-1)), "is followed by data that is not padding"},
		"a larger size":            {put(8, uint32(len(fixture.Report)+1)), "states a size of"},
		"a size below the header":  {put(8, 1235), "states a size of"},
		"runtime data version 0":   {put(runtimeHeaderOffset+4, 0), "version 0 of the runtime data"},
		"runtime data version 2":   {put(runtimeHeaderOffset+4, 2), "sizes of the HCL report do not agree"},
		"runtime data version 3":   {put(runtimeHeaderOffset+4, 3), "version 3 of the runtime data"},
		"another data size":        {put(runtimeHeaderOffset, uint32(len(fixture.Claims))+21), "sizes of the HCL report do not agree"},
		"another claims size":      {put(runtimeHeaderOffset+16, uint32(len(fixture.Claims))-1), "sizes of the HCL report do not agree"},
		"no claims":                {put(runtimeHeaderOffset+16, 0), "sizes of the HCL report do not agree"},
		"a huge claims size":       {put(runtimeHeaderOffset+16, 0xffffffff), "sizes of the HCL report do not agree"},
		"a VBS report":             {put(runtimeHeaderOffset+8, 1), "neither SEV-SNP (2) nor TDX (4)"},
		"a CCA report":             {put(runtimeHeaderOffset+8, 5), "neither SEV-SNP (2) nor TDX (4)"},
		"no hash type":             {put(runtimeHeaderOffset+12, 0), "hash type 0"},
		"hash type 4":              {put(runtimeHeaderOffset+12, 4), "hash type 4"},
		"a size beyond the claims": {func(report []byte) []byte { return put(8, uint32(len(report)+4))(append(report, 0, 0, 0, 0)) }, "sizes of the HCL report do not agree"},
		"padding":                  {func(report []byte) []byte { return append(report, 0) }, "has 1 bytes of padding"},
		"data after the report":    {func(report []byte) []byte { return append(report, 1) }, "followed by data that is not padding"},
		"the header alone":         {func(report []byte) []byte { return report[:minHCLReportSize-1] }, "an HCL report has at least 1236 bytes"},
		"cut off claims":           {func(report []byte) []byte { return report[:len(report)-1] }, "states a size of"},
	} {
		claims, err := appraise(rebuilt(t, fixture, test.change(append([]byte(nil), fixture.Report...))), options)
		requireFailure(t, claims, err, "report-format", test.want)
		if claims.Rooted != attest.RootedUnsigned || len(claims.Links) != 1 {
			t.Fatalf("%s:\n%s", name, describe(claims))
		}
	}
	// A hardware report whose hash is not that which the header names.
	report := append([]byte(nil), fixture.Report...)
	binary.LittleEndian.PutUint32(report[runtimeHeaderOffset+12:], hashTypeSHA384)
	claims, err := appraise(rebuilt(t, fixture, report), options)
	requireFailure(t, claims, err, "vtpm-binding", "SHA-384 hash followed by zeros")

	// The container.
	parts := azurevtpmtest.Decode(t, fixture.Evidence.Report)
	for name, test := range map[string]struct {
		change func(parts *azurevtpmtest.Parts)
		want   string
	}{
		"version 0":         {func(parts *azurevtpmtest.Parts) { parts.Version = 0 }, "version 0 of the evidence"},
		"version 2":         {func(parts *azurevtpmtest.Parts) { parts.Version = 2 }, "version 2 of the evidence"},
		"no report":         {func(parts *azurevtpmtest.Parts) { parts.HCLReport = nil }, "the HCL report has 0 bytes"},
		"a large report":    {func(parts *azurevtpmtest.Parts) { parts.HCLReport = make([]byte, maxHCLReportSize+1) }, "the HCL report has"},
		"no quote":          {func(parts *azurevtpmtest.Parts) { parts.Quote = []byte{} }, "the TPM quote has 0 bytes"},
		"a large quote":     {func(parts *azurevtpmtest.Parts) { parts.Quote = make([]byte, maxQuoteSize+1) }, "the TPM quote has"},
		"no signature":      {func(parts *azurevtpmtest.Parts) { parts.Signature = nil }, "the signature of the TPM quote has 0 bytes"},
		"a large signature": {func(parts *azurevtpmtest.Parts) { parts.Signature = make([]byte, maxSignatureSize+1) }, "the signature of the TPM quote has"},
		"no PCRs":           {func(parts *azurevtpmtest.Parts) { parts.PCRs = nil }, "holds 0 PCR values"},
		"23 PCRs":           {func(parts *azurevtpmtest.Parts) { parts.PCRs = parts.PCRs[:23] }, "holds 23 PCR values"},
		"25 PCRs":           {func(parts *azurevtpmtest.Parts) { parts.PCRs = append(parts.PCRs[:24:24], parts.PCRs[0]) }, "holds 25 PCR values"},
		"a SHA-384 value": {func(parts *azurevtpmtest.Parts) {
			parts.PCRs = append([][]byte{make([]byte, 48)}, parts.PCRs[1:]...)
		}, "PCR 0 has 48 bytes"},
		"a short value": {func(parts *azurevtpmtest.Parts) {
			parts.PCRs = append(append([][]byte(nil), parts.PCRs[:23]...), make([]byte, 31))
		}, "PCR 23 has 31 bytes"},
	} {
		changed := parts
		test.change(&changed)
		claims, err := appraise(fixture.Assemble(t, fixture.Request, changed), options)
		requireFailure(t, claims, err, "report-format", test.want)
		_ = name
	}
	encoded := fixture.Evidence.Report
	for name, report := range map[string][]byte{
		"nothing":            {},
		"not CBOR":           []byte("azure"),
		"a JSON document":    []byte(`{"version":1}`),
		"an empty map":       {0xa0},
		"an array":           {0x80},
		"a tagged map":       append([]byte{0xc1}, encoded...),
		"data after the map": append(append([]byte(nil), encoded...), 0),
		"two maps":           append(append([]byte(nil), encoded...), encoded...),
		"a longer integer":   append([]byte{encoded[0]}, append(append(append([]byte(nil), encoded[1:9]...), 0x18, 0x01), encoded[10:]...)...),
		"an indefinite map":  append(append([]byte{0xbf}, encoded[1:]...), 0xff),
		"an unknown field":   append(append([]byte{encoded[0] + 1}, encoded[1:]...), 0x61, 'x', 0x00),
		"a duplicate field":  append(append([]byte{encoded[0] + 1}, encoded[1:]...), encoded[1:10]...),
		"too large":          make([]byte, maxContainerSize+1),
	} {
		evidence := fixture.Evidence
		evidence.Report = report
		claims, err := appraise(evidence, options)
		requireFailure(t, claims, err, "report-format", "")
		if len(claims.Links) != 1 || claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s:\n%s", name, describe(claims))
		}
	}
	if encoded[0] != 0xa5 || !bytes.Equal(encoded[1:10], append([]byte{0x67}, "version\x01"...)) {
		t.Fatalf("the evidence does not begin with a map of five entries and the version: %x", encoded[:10])
	}
}

// TestAppraiseChangedEvidence changes one bit in every byte of the report
// and of the endorsement and cuts both off at every length. Changed
// evidence fails without measurements, or it passes with exactly the claims
// of the unchanged evidence: that is so for bytes which nothing depends on,
// and those are in the HCL report alone, outside the runtime claims.
func TestAppraiseChangedEvidence(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			options := attest.Options{EmulationRoot: fixture.Root}
			original, err := appraise(fixture.Evidence, options)
			requirePass(t, fixture, original, err)
			check := func(what string, evidence attest.Evidence) bool {
				t.Helper()
				claims, err := appraise(evidence, options)
				if err != nil {
					if len(claims.Measurements) != 0 || len(claims.Links) == 0 || claims.Links[len(claims.Links)-1].Status != attest.StatusFail {
						t.Fatalf("%s: failed evidence:\n%s", what, describe(claims))
					}
					return false
				}
				if !reflect.DeepEqual(claims, original) {
					t.Fatalf("%s: the claims changed:\n%s\nwant:\n%s", what, describe(claims), describe(original))
				}
				return true
			}

			report := fixture.Evidence.Report
			start := bytes.Index(report, fixture.Report)
			if start < 0 {
				t.Fatal("the evidence does not hold the HCL report")
			}
			ignored := 0
			for index := range report {
				evidence := fixture.Evidence
				evidence.Report = append([]byte(nil), report...)
				evidence.Report[index] ^= 1 << (index % 8)
				if check(fmt.Sprintf("bit %d of byte %d of the report", index%8, index), evidence) {
					ignored++
					// The header of the HCL report from the request type on
					// and parts of the hardware report: the padding of the
					// signature of an SEV-SNP report, and what a TD quote
					// does not copy from a TD report.
					if within := index - start; within < 12 || within >= runtimeHeaderOffset {
						t.Fatalf("a change of byte %d of the report (byte %d of the HCL report) was ignored", index, within)
					}
				}
			}
			t.Logf("%d of %d changed bytes of the report change nothing", ignored, len(report))
			if limit := map[string]int{HardwareSEVSNP: 400, HardwareTDX: 640}[hardware]; ignored == 0 || ignored > limit {
				t.Fatalf("%d changes of the report were ignored", ignored)
			}
			for length := 0; length < len(report); length++ {
				evidence := fixture.Evidence
				evidence.Report = report[:length]
				claims, err := appraise(evidence, options)
				if length == 0 {
					if err == nil {
						t.Fatal("empty evidence passed")
					}
					continue
				}
				requireFailure(t, claims, err, "report-format", "")
			}

			// The endorsement. A change of the last character of the
			// base64 text of a certificate in a TD quote can leave the
			// certificate as it is: the bits that it changes are not part
			// of the encoded bytes. Nothing else is ignored.
			endorsement := fixture.Endorsement
			text := bytes.Index(endorsement, []byte("-----BEGIN CERTIFICATE-----"))
			ignored = 0
			for index := range endorsement {
				evidence := fixture.Evidence
				changed := append([]byte(nil), endorsement...)
				changed[index] ^= 1 << (index % 8)
				evidence.Endorsements = [][]byte{changed}
				if check(fmt.Sprintf("bit %d of byte %d of the endorsement", index%8, index), evidence) {
					ignored++
					if hardware != HardwareTDX || text < 0 || index < text {
						t.Fatalf("a change of byte %d of the endorsement was ignored", index)
					}
					if next := endorsement[index+1]; next != '=' && next != '\n' {
						t.Fatalf("a change of byte %d of the endorsement, inside the text of a certificate, was ignored", index)
					}
				}
			}
			if ignored > 3 {
				t.Fatalf("%d changes of the endorsement were ignored", ignored)
			}
			for length := 1; length < len(endorsement); length += 7 {
				evidence := fixture.Evidence
				evidence.Endorsements = [][]byte{endorsement[:length]}
				if check(fmt.Sprintf("an endorsement of %d bytes", length), evidence) {
					t.Fatalf("an endorsement of %d of %d bytes passed", length, len(endorsement))
				}
			}
		})
	}
}

func verdictLink(verdict attest.Verdict, name string) attest.Link {
	for _, link := range verdict.Links {
		if link.Name == name {
			return link
		}
	}
	return attest.Link{}
}

func TestVerifyTheServices(t *testing.T) {
	register(t)
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			service := fixture.Service()
			if service.Name != map[string]string{HardwareSEVSNP: "azure-snp", HardwareTDX: "azure-tdx"}[hardware] || service.Hardware != hardware {
				t.Fatalf("service = %#v", service)
			}
			expected := fixture.MeasurementFile(service.Name)
			nonce := fixture.Request.Nonce
			options := attest.Options{EmulationRoot: fixture.Root}

			verdict := attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, options)
			if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.Service != service.Name || verdict.TEE != TEE ||
				verdict.ImageLink != attest.ImageLinkViaVTPM || verdict.Debug {
				t.Fatalf("verdict = %s", verdict.Text())
			}
			// PCR 11 is compared. The measurement of the paravisor, for which
			// the build has no value, is listed as not compared, and a link
			// says what that leaves open.
			if len(verdict.Measurements) != 2 || verdict.Measurements[0].Name != service.Name+".PARAVISOR" || verdict.Measurements[0].Status != "not-compared" ||
				verdict.Measurements[1].Name != service.Name+".PCR11" || verdict.Measurements[1].Status != "match" {
				t.Fatalf("measurements = %#v", verdict.Measurements)
			}
			if link := verdictLink(verdict, "paravisor"); link.Status != attest.StatusNotChecked || !strings.Contains(link.Detail, fixture.Paravisor) ||
				!strings.Contains(link.Detail, "compared with no reference") {
				t.Fatalf("paravisor link = %#v", link)
			}
			// With a reference for the paravisor both are compared and the
			// link is gone; another reference fails the verdict.
			referenced := options
			referenced.References = map[string]string{service.Name + ".PARAVISOR": fixture.Paravisor}
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, referenced)
			if !verdict.Passed() || verdict.Measurements[0].Status != "match" || verdict.Measurements[0].Reported != fixture.Paravisor ||
				verdictLink(verdict, "paravisor").Name != "" || !strings.Contains(verdictLink(verdict, "measurements").Detail, "2 of 2") {
				t.Fatalf("verdict with a reference for the paravisor = %s", verdict.Text())
			}
			referenced.References = map[string]string{service.Name + ".PARAVISOR": strings.Repeat("00", 48)}
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, referenced)
			if verdict.Passed() || verdict.Measurements[0].Status != "mismatch" || verdictLink(verdict, "measurements").Status != attest.StatusFail {
				t.Fatalf("verdict with another reference for the paravisor = %s", verdict.Text())
			}
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, options)
			for _, name := range []string{"vendor-chain", "report-signature", "vtpm-binding", "vtpm-quote", "freshness", "appraisal-policy", "measurements"} {
				if verdictLink(verdict, name).Status != attest.StatusPass {
					t.Fatalf("link %s = %#v", name, verdictLink(verdict, name))
				}
			}

			// PCR 11 of another image.
			other := fixture.MeasurementFile(service.Name)
			other.Measurements[service.Name+".PCR11"] = attest.Measurement{Status: "computed", Algorithm: "sha256", Value: strings.Repeat("5a", 32)}
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, other, service, nonce, options)
			if verdict.Passed() || verdictLink(verdict, "measurements").Status != attest.StatusFail || verdict.Measurements[1].Status != "mismatch" {
				t.Fatalf("verdict with another PCR11 = %s", verdict.Text())
			}
			// A machine whose PCR 11 differs.
			changed := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware, PCRs: map[int][]byte{11: bytes.Repeat([]byte{0x11}, 32)}})
			verdict = attest.VerifyService(context.Background(), changed.Evidence, expected, service, nonce, options)
			if verdict.Passed() || verdictLink(verdict, "measurements").Status != attest.StatusFail {
				t.Fatalf("verdict of a machine with another PCR11 = %s", verdict.Text())
			}

			// Evidence with the report of the other TEE is not evidence of
			// the service, although it is Azure evidence with the same PCRs.
			crossed := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: map[string]string{HardwareSEVSNP: HardwareTDX, HardwareTDX: HardwareSEVSNP}[hardware]})
			verdict = attest.VerifyService(context.Background(), crossed.Evidence, expected, service, nonce, attest.Options{EmulationRoot: crossed.Root})
			if verdict.Passed() || verdictLink(verdict, "report-format").Status != attest.StatusFail || len(verdict.Measurements) != 0 ||
				!strings.Contains(verdictLink(verdict, "report-format").Detail, "not of "+hardware+" as expected") {
				t.Fatalf("verdict for evidence of the other hardware = %s", verdict.Text())
			}
			// The same evidence is evidence of the service of its hardware.
			verdict = attest.VerifyService(context.Background(), crossed.Evidence, crossed.MeasurementFile(crossed.Service().Name), crossed.Service(), nonce, attest.Options{EmulationRoot: crossed.Root})
			if !verdict.Passed() {
				t.Fatalf("verdict for the service of the other hardware = %s", verdict.Text())
			}

			// Without the test root, another nonce, evidence of the TEE.
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, attest.Options{CollateralDir: t.TempDir()})
			if verdict.Passed() || verdictLink(verdict, "vendor-chain").Status != attest.StatusFail || verdict.Rooted != attest.RootedUnsigned || len(verdict.Measurements) != 0 {
				t.Fatalf("verdict under the pinned root = %s", verdict.Text())
			}
			verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, bytes.Repeat([]byte{0x09}, 32), options)
			if verdict.Passed() || verdictLink(verdict, "freshness").Status != attest.StatusFail {
				t.Fatalf("verdict for another nonce = %s", verdict.Text())
			}
			bare := sevsnptest.New(t, sevsnptest.Options{})
			verdict = attest.VerifyService(context.Background(), bare.Evidence, expected, service, bare.Request.Nonce, attest.Options{EmulationRoot: bare.Root})
			if verdict.Passed() || verdictLink(verdict, "evidence-format").Status != attest.StatusFail {
				t.Fatalf("verdict for SEV-SNP evidence = %s", verdict.Text())
			}

			// Inspect lists every PCR of the quote and compares none.
			inspected := attest.Inspect(context.Background(), fixture.Evidence, nonce, options)
			if !inspected.Passed() || inspected.Scope != attest.ScopePlatform || len(inspected.Measurements) != PCRCount+1 ||
				verdictLink(inspected, "paravisor").Status != attest.StatusNotChecked {
				t.Fatalf("inspection = %s", inspected.Text())
			}
			for _, measurement := range inspected.Measurements {
				if measurement.Status != "not-compared" || measurement.Reported != fixture.Measurements[measurement.Name] || measurement.Reported == "" {
					t.Fatalf("inspected measurement = %#v", measurement)
				}
			}
		})
	}
}

// TestAppraiseWhatTheHardwareAppraisalReturns gives the appraiser results
// of the appraisal of the hardware report as they are and as they must not
// be: what the hardware appraisal evaluated is passed on, and nothing that
// it left open passes.
func TestAppraiseWhatTheHardwareAppraisalReturns(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: HardwareTDX})
	link := func(name, status string) attest.Link {
		return attest.Link{Name: name, Status: status, Detail: name + " is " + status}
	}
	const pass, failed = attest.StatusPass, attest.StatusFail
	chain := []attest.Link{link("vendor-chain", pass), link("report-signature", pass), link("tcb-status", pass)}
	with := func(links ...attest.Link) []attest.Link {
		return append(append([]attest.Link(nil), chain...), links...)
	}
	refused := errors.New("refused")
	options := attest.Options{MinimumTCB: "a minimum", Hardware: HardwareTDX, CheckRevocation: true}
	appraiser := func(result attest.Claims, err error) *Appraiser {
		return &Appraiser{
			snp: func(context.Context, []byte, []byte, [64]byte, attest.Options) (attest.Claims, error) {
				t.Fatal("the SEV-SNP appraisal was asked about a TD quote")
				return attest.Claims{}, nil
			},
			td: func(_ context.Context, quote []byte, reportData [64]byte, given attest.Options) (attest.Claims, error) {
				if !bytes.Equal(quote, fixture.Endorsement) || reportData != azurevtpmtest.ReportData(fixture.Claims, azurevtpmtest.HashSHA256) || !reflect.DeepEqual(given, options) {
					t.Fatal("the TDX appraisal was not given the TD quote, the hash of the runtime claims and the options of the caller")
				}
				return result, err
			},
		}
	}

	// A quote under the root of the vendor whose TCB status was evaluated.
	claims, err := appraiser(attest.Claims{
		Rooted:       attest.RootedHardware,
		KeyType:      "Intel PCK",
		TCB:          map[string]string{"status": "UpToDate"},
		Measurements: map[string]string{"MRTD": "aa", "RTMR0": "bb"},
		Chain:        []attest.CertificateInfo{{Subject: "CN=PCK"}},
		Links:        with(link("revocation", pass), link(tdx.ReportDataLink, pass), link("appraisal-policy", pass)),
	}, nil).Appraise(context.Background(), fixture.Evidence, options)
	if err != nil || claims.Rooted != attest.RootedHardware || claims.TCB["status"] != "UpToDate" || claims.TCB["paravisor-mrtd"] != "aa" || claims.TCB["paravisor-rtmr0"] != "bb" ||
		claims.Measurements[ParavisorRegister] != "aa" || len(claims.Measurements) != PCRCount+1 || claims.Measurements["PCR11"] != fixture.PCRs["PCR11"] ||
		len(claims.Chain) != 1 || claims.KeyType != "Intel PCK, vTPM attestation key" ||
		!reflect.DeepEqual(linkNames(claims), []string{"vendor-chain", "report-signature", "tcb-status", "revocation", "vtpm-binding", "vtpm-quote", "freshness", "appraisal-policy", "paravisor"}) {
		t.Fatalf("a quote under the root of the vendor: %v\n%s", err, describe(claims))
	}

	for name, test := range map[string]struct {
		links []attest.Link
		err   error
		link  string
		want  string
	}{
		"a TCB status that fails":           {[]attest.Link{chain[0], chain[1], link("tcb-status", failed)}, refused, "tcb-status", "tcb-status is fail"},
		"a revocation check that fails":     {with(link("revocation", failed)), refused, "revocation", "revocation is fail"},
		"a failed link without an error":    {[]attest.Link{link("vendor-chain", failed), link(tdx.ReportDataLink, pass), link("appraisal-policy", pass)}, nil, "vendor-chain", ""},
		"a failed link among passed ones":   {with(link("revocation", failed), link(tdx.ReportDataLink, pass), link("appraisal-policy", pass)), nil, "revocation", ""},
		"other report data":                 {with(link(tdx.ReportDataLink, failed)), refused, "vtpm-binding", "does not bind the runtime claims"},
		"report data that was not compared": {with(link(tdx.ReportDataLink, attest.StatusNotChecked), link("appraisal-policy", pass)), nil, "vtpm-binding", "does not bind the runtime claims"},
		"a policy that fails":               {with(link(tdx.ReportDataLink, pass), link("appraisal-policy", failed)), refused, "appraisal-policy", "TD quote: appraisal-policy is fail"},
		"a failed policy without an error":  {with(link(tdx.ReportDataLink, pass), link("appraisal-policy", failed)), nil, "appraisal-policy", "TD quote: appraisal-policy is fail"},
		"a policy that was not checked":     {with(link(tdx.ReportDataLink, pass), link("appraisal-policy", attest.StatusNotChecked)), nil, "appraisal-policy", ""},
		"no policy":                         {with(link(tdx.ReportDataLink, pass)), nil, "appraisal-policy", "ended without a result of the policy"},
		"an error after a passed policy":    {with(link(tdx.ReportDataLink, pass), link("appraisal-policy", pass)), refused, "appraisal-policy", "TD quote: refused"},
		"the report data of the other TEE":  {with(link("freshness", pass), link("appraisal-policy", pass)), nil, "", ""},
	} {
		claims, err := appraiser(attest.Claims{Rooted: attest.RootedHardware, Measurements: map[string]string{"MRTD": "aa"}, Links: test.links}, test.err).
			Appraise(context.Background(), fixture.Evidence, options)
		if test.link == "" {
			// An appraisal that never compared the report data.
			if err == nil || len(claims.Measurements) != 0 || claims.TCB["paravisor-mrtd"] != "" {
				t.Fatalf("%s: %v\n%s", name, err, describe(claims))
			}
			continue
		}
		requireFailure(t, claims, err, test.link, test.want)
		if claims.TCB["paravisor-mrtd"] != "" {
			t.Fatalf("%s: the measurement of a failed appraisal is reported: %v", name, claims.TCB)
		}
	}
	// An appraisal that ends without a link.
	for name, err := range map[string]error{"without an error": nil, "with an error": refused} {
		claims, err := appraiser(attest.Claims{Measurements: map[string]string{"MRTD": "aa"}}, err).Appraise(context.Background(), fixture.Evidence, options)
		if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned || !strings.Contains(err.Error(), "appraise the TD quote") {
			t.Fatalf("an appraisal %s and without a link: %v\n%s", name, err, describe(claims))
		}
	}
}
