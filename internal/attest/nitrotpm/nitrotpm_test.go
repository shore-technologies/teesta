package nitrotpm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/nitro"
	"github.com/shore-technologies/teesta/internal/attest/nitro/nitrotest"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm/nitrotpmtest"
)

var allLinks = []string{"vendor-chain", "report-signature", "freshness", "appraisal-policy"}

func register(t *testing.T) {
	t.Helper()
	if _, registered := attest.AppraiserFor(TEE); !registered {
		if err := attest.RegisterAppraiser(NewAppraiser()); err != nil {
			t.Fatal(err)
		}
	}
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

func linkNames(claims attest.Claims) []string {
	var names []string
	for _, link := range claims.Links {
		names = append(names, link.Name)
	}
	return names
}

func verdictLink(verdict attest.Verdict, name string) attest.Link {
	for _, link := range verdict.Links {
		if link.Name == name {
			return link
		}
	}
	return attest.Link{}
}

func appraise(evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	return NewAppraiser().Appraise(context.Background(), evidence, options)
}

// expectFailure checks that evidence fails at the link, with the links
// before it passed, and that nothing is reported for it.
func expectFailure(t *testing.T, claims attest.Claims, err error, link string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Appraise accepted the evidence: %#v", claims)
	}
	names := linkNames(claims)
	if len(names) == 0 || names[len(names)-1] != link || linkStatus(claims, link) != attest.StatusFail {
		t.Fatalf("links = %#v, want a failure of %s (error %v)", claims.Links, link, err)
	}
	for _, earlier := range claims.Links[:len(claims.Links)-1] {
		if earlier.Status != attest.StatusPass {
			t.Fatalf("link %s did not pass before %s: %#v", earlier.Name, link, claims.Links)
		}
	}
	if len(claims.Measurements) != 0 {
		t.Fatalf("measurements of rejected evidence = %#v", claims.Measurements)
	}
	if claims.Rooted == attest.RootedHardware {
		t.Fatalf("rejected evidence is rooted in hardware")
	}
}

// withReport returns the evidence of a fixture with another document.
func withReport(fixture nitrotpmtest.Fixture, report []byte) attest.Evidence {
	evidence := fixture.Evidence
	evidence.Report = report
	return evidence
}

// reissued returns the evidence of a fixture with its document changed and
// signed again by the certificate of the fixture.
func reissued(t *testing.T, fixture nitrotpmtest.Fixture, change func(document *nitrotest.Document)) attest.Evidence {
	t.Helper()
	document := fixture.Document
	change(&document)
	return withReport(fixture, nitrotest.Sign(t, fixture.Chain.LeafKey, document.Payload()))
}

func TestAppraiseDocumentUnderTheEmulationRoot(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil {
		t.Fatalf("Appraise: %v (%#v)", err, claims.Links)
	}
	if claims.Rooted != attest.RootedEmulation || claims.KeyType != "AWS NitroTPM" || claims.Debug {
		t.Fatalf("claims = %#v", claims)
	}
	if !reflect.DeepEqual(claims.Measurements, fixture.PCRs) || len(claims.Measurements) != 24 {
		t.Fatalf("measurements = %#v, want %#v", claims.Measurements, fixture.PCRs)
	}
	if !reflect.DeepEqual(linkNames(claims), allLinks) {
		t.Fatalf("links = %#v", claims.Links)
	}
	for _, link := range claims.Links {
		if link.Status != attest.StatusPass {
			t.Fatalf("link %s = %s (%s)", link.Name, link.Status, link.Detail)
		}
	}
	if !strings.Contains(linkDetail(claims, "vendor-chain"), "test-only emulation root, which is not the AWS Nitro root") {
		t.Fatalf("vendor-chain = %q", linkDetail(claims, "vendor-chain"))
	}
	if detail := linkDetail(claims, "appraisal-policy"); detail != "a NitroTPM document states no debug mode and no TCB version; no minimum TCB was asked for" {
		t.Fatalf("appraisal-policy = %q", detail)
	}
	if claims.TCB["digest"] != "SHA384" || claims.TCB["module-id"] != nitrotpmtest.ModuleID || claims.TCB["timestamp"] == "" {
		t.Fatalf("TCB = %#v", claims.TCB)
	}
	// The root, three intermediates and the certificate of the document.
	if len(claims.Chain) != 5 {
		t.Fatalf("chain = %#v", claims.Chain)
	}
}

func TestAppraiserNamesTheRegistersOfTheTPM(t *testing.T) {
	appraiser := NewAppraiser()
	registers := appraiser.Registers()
	if appraiser.TEE() != "nitrotpm" || len(registers) != 24 || registers[0] != "PCR0" || registers[4] != "PCR4" || registers[12] != "PCR12" || registers[23] != "PCR23" {
		t.Fatalf("TEE %q, registers %v", appraiser.TEE(), registers)
	}
	// Every register is one that a document reports under the same name.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	for _, name := range registers {
		if _, reported := fixture.PCRs[name]; !reported {
			t.Fatalf("register %s is not reported by a document", name)
		}
	}
}

func TestAppraiseRejectsOtherRoots(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	other := nitrotest.NewChain(t, nitrotest.ChainOptions{})
	for name, options := range map[string]attest.Options{
		"the pinned AWS root":               {},
		"the pinned root, unsigned allowed": {AllowUnsigned: true, AllowDebug: true},
		"the root of another chain":         {EmulationRoot: other.RootPEM()},
		"a root that is not PEM":            {EmulationRoot: []byte("not a certificate")},
	} {
		claims, err := appraise(fixture.Evidence, options)
		expectFailure(t, claims, err, "vendor-chain")
		if claims.Rooted != attest.RootedUnsigned || len(claims.Chain) != 0 {
			t.Fatalf("%s: claims = %#v", name, claims)
		}
	}
}

func TestAppraiseChecksTheChainAtTheTimeOfTheDocument(t *testing.T) {
	now := time.Now()
	chain := nitrotest.NewChain(t, nitrotest.ChainOptions{NotBefore: now.Add(-6 * time.Hour), NotAfter: now.Add(-3 * time.Hour)})
	valid := nitrotpmtest.New(t, nitrotpmtest.Options{Chain: chain, Timestamp: now.Add(-4 * time.Hour)})
	if claims, err := appraise(valid.Evidence, attest.Options{EmulationRoot: valid.Root}); err != nil {
		t.Fatalf("document issued while its certificate was valid: %v (%#v)", err, claims.Links)
	}
	// The caller asks whether the chain is valid at another time.
	claims, err := appraise(valid.Evidence, attest.Options{EmulationRoot: valid.Root, Now: now})
	expectFailure(t, claims, err, "vendor-chain")
	for name, timestamp := range map[string]time.Time{
		"after the certificate expired":  now,
		"before the certificate started": now.Add(-7 * time.Hour),
	} {
		expired := nitrotpmtest.New(t, nitrotpmtest.Options{Chain: chain, Timestamp: timestamp})
		claims, err := appraise(expired.Evidence, attest.Options{EmulationRoot: expired.Root})
		expectFailure(t, claims, err, "vendor-chain")
		if !strings.Contains(err.Error(), "expired") && !strings.Contains(err.Error(), "not yet valid") {
			t.Fatalf("%s: error = %v", name, err)
		}
	}
}

func TestAppraiseRequiresTheCABundleInTheDocumentedOrder(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	bundle := fixture.Chain.Bundle()
	root, first, second, third := bundle[0], bundle[1], bundle[2], bundle[3]
	for name, changed := range map[string][][]byte{
		"reversed":                {third, second, first, root},
		"intermediates swapped":   {root, second, first, third},
		"an intermediate missing": {root, first, third},
		"the root missing":        {first, second, third},
		"only the root":           {root},
	} {
		evidence := reissued(t, fixture, func(document *nitrotest.Document) { document.CABundle = changed })
		claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root})
		expectFailure(t, claims, err, "vendor-chain")
		if claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s: rooted = %s", name, claims.Rooted)
		}
	}
	missing := reissued(t, fixture, func(document *nitrotest.Document) { document.Replace = map[string]nitrotest.Item{"cabundle": nil} })
	claims, err := appraise(missing, attest.Options{EmulationRoot: fixture.Root})
	expectFailure(t, claims, err, "report-format")
}

func TestAppraiseRejectsAChangedDocument(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	report := fixture.Evidence.Report

	// A byte of PCR4 in the payload.
	position := bytes.Index(report, bytes.Repeat([]byte{0xb4}, 48))
	if position < 0 {
		t.Fatal("PCR4 not found in the document")
	}
	payload := append([]byte(nil), report...)
	payload[position+20] ^= 0x01
	claims, err := appraise(withReport(fixture, payload), options)
	expectFailure(t, claims, err, "report-signature")

	signature := append([]byte(nil), report...)
	signature[len(signature)-1] ^= 0x01
	claims, err = appraise(withReport(fixture, signature), options)
	expectFailure(t, claims, err, "report-signature")

	// Signed by another key than that of the certificate.
	forged := withReport(fixture, nitrotest.Sign(t, nitrotest.GenerateKey(t), fixture.Document.Payload()))
	claims, err = appraise(forged, options)
	expectFailure(t, claims, err, "report-signature")
	if claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("rooted = %s", claims.Rooted)
	}
}

func TestAppraiseRejectsEveryTruncationAndEveryBitFlip(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true}
	report := fixture.Evidence.Report
	for length := 0; length < len(report); length++ {
		claims, err := appraise(withReport(fixture, report[:length]), options)
		if err == nil || len(claims.Measurements) != 0 || linkStatus(claims, "report-format") != attest.StatusFail {
			t.Fatalf("document cut to %d of %d bytes: error %v, claims %#v", length, len(report), err, claims)
		}
	}
	for position := range report {
		changed := append([]byte(nil), report...)
		changed[position] ^= 1 << (position % 8)
		claims, err := appraise(withReport(fixture, changed), options)
		if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("bit flipped in byte %d of %d: error %v, claims %#v", position, len(report), err, claims)
		}
	}
	for name, input := range map[string][]byte{
		"nothing":        nil,
		"text":           []byte("not an attestation document"),
		"zeros":          make([]byte, 4096),
		"0xff":           bytes.Repeat([]byte{0xff}, 512),
		"a CBOR integer": {0x18, 0x2a},
		"data behind it": append(append([]byte(nil), report...), 0x00),
	} {
		claims, err := appraise(withReport(fixture, input), options)
		expectFailure(t, claims, err, "report-format")
		if name == "" {
			t.Fatal("unnamed case")
		}
	}
}

func TestAppraiseTakesTheSHA384BankOnly(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	bank := func(size int) map[int][]byte {
		registers := map[int][]byte{}
		for index := 0; index < 24; index++ {
			registers[index] = bytes.Repeat([]byte{byte(index + 1)}, size)
		}
		return registers
	}
	for name, item := range map[string]struct {
		digest string
		size   int
		want   string
	}{
		"the SHA-256 bank":                 {"SHA256", 32, `digest "SHA256" is not SHA384`},
		"the SHA-512 bank":                 {"SHA512", 64, `digest "SHA512" is not SHA384`},
		"the SHA-1 bank":                   {"SHA1", 20, `digest "SHA1" is not SHA384`},
		"SHA-256 values stated as SHA384":  {"SHA384", 32, "is 32 bytes; a SHA384 register is 48"},
		"SHA-384 values stated as SHA256":  {"SHA256", 48, `digest "SHA256" is not SHA384`},
		"the digest in another spelling":   {"sha384", 48, `digest "sha384" is not SHA384`},
		"an empty digest":                  {"", 48, "is not SHA384"},
		"SHA-384 values of the wrong size": {"SHA384", 47, "is 47 bytes"},
	} {
		evidence := reissued(t, fixture, func(document *nitrotest.Document) {
			document.Digest = item.digest
			document.PCRs = bank(item.size)
		})
		claims, err := appraise(evidence, options)
		expectFailure(t, claims, err, "report-format")
		if !strings.Contains(err.Error(), item.want) {
			t.Fatalf("%s: error = %v, want %q", name, err, item.want)
		}
	}
	// One register of another size among SHA-384 values.
	mixed := reissued(t, fixture, func(document *nitrotest.Document) {
		registers := bank(48)
		registers[12] = make([]byte, 32)
		document.PCRs = registers
	})
	claims, err := appraise(mixed, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), "PCR12 is 32 bytes") {
		t.Fatalf("error = %v", err)
	}
}

func TestAppraiseTellsTheDocumentsOfTheTwoServicesApart(t *testing.T) {
	instance := nitrotpmtest.New(t, nitrotpmtest.Options{})
	enclave := nitrotest.New(t, nitrotest.Options{Chain: instance.Chain})
	options := attest.Options{EmulationRoot: instance.Root, AllowDebug: true, AllowUnsigned: true}

	// Evidence of a Nitro Enclave, as it is and under the name of a NitroTPM.
	claims, err := appraise(enclave.Evidence, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `the NitroTPM appraiser received "nitro" evidence`) {
		t.Fatalf("error = %v", err)
	}
	relabelled := enclave.Evidence
	relabelled.TEE = TEE
	claims, err = appraise(relabelled, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `field "pcrs" makes this a document of Nitro Enclaves`) {
		t.Fatalf("error = %v", err)
	}

	// Evidence of a NitroTPM given to the appraiser of Nitro Enclaves.
	enclaves := nitro.NewAppraiser()
	claims, err = enclaves.Appraise(context.Background(), instance.Evidence, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `received "nitrotpm" evidence`) {
		t.Fatalf("error = %v", err)
	}
	relabelled = instance.Evidence
	relabelled.TEE = nitro.TEE
	claims, err = enclaves.Appraise(context.Background(), relabelled, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `field "nitrotpm_pcrs" makes this a document of NitroTPM`) {
		t.Fatalf("error = %v", err)
	}

	// A document with the registers of both.
	both := reissued(t, instance, func(document *nitrotest.Document) {
		document.Extra = []nitrotest.Field{{Name: "pcrs", Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Int(0), Value: nitrotest.Bytes(make([]byte, 48))})}}
	})
	claims, err = appraise(both, options)
	expectFailure(t, claims, err, "report-format")

	for _, tee := range []string{"sev-snp", "cca", "tdx", ""} {
		other := instance.Evidence
		other.TEE = tee
		claims, err := appraise(other, options)
		expectFailure(t, claims, err, "report-format")
	}
}

func TestAppraiseRequiresTheBindingOfTheEvidence(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	binding := nitrotest.Binding(t, fixture.Request)
	for name, change := range map[string]func(evidence *attest.Evidence){
		"another nonce":     func(evidence *attest.Evidence) { evidence.Nonce = bytes.Repeat([]byte{0x01}, 32) },
		"another key hash":  func(evidence *attest.Evidence) { evidence.KeyHash = bytes.Repeat([]byte{0x02}, 32) },
		"other user data":   func(evidence *attest.Evidence) { evidence.UserData = []byte("other") },
		"no user data":      func(evidence *attest.Evidence) { evidence.UserData = nil },
		"a nonce cut short": func(evidence *attest.Evidence) { evidence.Nonce = evidence.Nonce[:31] },
	} {
		evidence := fixture.Evidence
		change(&evidence)
		claims, err := appraise(evidence, options)
		expectFailure(t, claims, err, "freshness")
		if name == "" {
			t.Fatal("unnamed case")
		}
	}
	for name, item := range map[string]struct {
		change func(document *nitrotest.Document)
		link   string
	}{
		"another public_key": {func(document *nitrotest.Document) { document.PublicKey = bytes.Repeat([]byte{0x03}, 32) }, "freshness"},
		"another nonce":      {func(document *nitrotest.Document) { document.Nonce = bytes.Repeat([]byte{0x04}, 32) }, "freshness"},
		"no public_key":      {func(document *nitrotest.Document) { document.PublicKey = nil }, "freshness"},
		"no nonce":           {func(document *nitrotest.Document) { document.Nonce = nil }, "freshness"},
		"public_key and nonce swapped": {func(document *nitrotest.Document) {
			document.PublicKey, document.Nonce = document.Nonce, document.PublicKey
		}, "freshness"},
		"the binding in user_data": {func(document *nitrotest.Document) {
			document.PublicKey, document.Nonce, document.UserData = nil, nil, binding[:]
		}, "freshness"},
		"the whole binding as nonce": {func(document *nitrotest.Document) { document.Nonce = binding[:] }, "freshness"},
	} {
		claims, err := appraise(reissued(t, fixture, item.change), options)
		expectFailure(t, claims, err, item.link)
		if name == "" {
			t.Fatal("unnamed case")
		}
	}
	// user_data binds nothing and does not stand in the way.
	extra := reissued(t, fixture, func(document *nitrotest.Document) { document.UserData = []byte("anything") })
	claims, err := appraise(extra, options)
	if err != nil || !strings.Contains(linkDetail(claims, "freshness"), "the 8 bytes of user_data in the document bind nothing") {
		t.Fatalf("document with user_data: %v, %#v", err, claims.Links)
	}
}

func TestAppraisalPolicy(t *testing.T) {
	// Zero registers are no debug mode of an instance.
	zero := map[int][]byte{0: make([]byte, 48), 1: make([]byte, 48), 2: make([]byte, 48), 16: bytes.Repeat([]byte{0x16}, 48)}
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{PCRs: zero})
	for _, allowDebug := range []bool{false, true} {
		claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, AllowDebug: allowDebug})
		if err != nil || claims.Debug || claims.Measurements["PCR0"] != strings.Repeat("00", 48) || claims.Measurements["PCR16"] != strings.Repeat("16", 48) {
			t.Fatalf("AllowDebug %v: %v, claims %#v", allowDebug, err, claims)
		}
	}
	// A document that reports some registers only.
	few := reissued(t, fixture, func(document *nitrotest.Document) {
		document.PCRs = map[int][]byte{4: bytes.Repeat([]byte{0x44}, 48), 12: bytes.Repeat([]byte{0xcc}, 48)}
	})
	claims, err := appraise(few, attest.Options{EmulationRoot: fixture.Root})
	if err != nil || !reflect.DeepEqual(claims.Measurements, map[string]string{"PCR4": strings.Repeat("44", 48), "PCR12": strings.Repeat("cc", 48)}) {
		t.Fatalf("document with two registers: %v, %#v", err, claims.Measurements)
	}

	claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: "1"})
	expectFailure(t, claims, err, "appraisal-policy")
	if !strings.Contains(err.Error(), "a minimum TCB (--min-tcb) cannot be checked for NitroTPM") {
		t.Fatalf("error = %v", err)
	}
}

func TestAppraiseNeverAcceptsAnUnsignedDocument(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	unsigned := withReport(fixture, fixture.Document.Emulator())
	for name, options := range map[string]attest.Options{
		"as it is":               {},
		"unsigned allowed":       {AllowUnsigned: true},
		"under the test root":    {EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true},
		"under the root, strict": {EmulationRoot: fixture.Root},
	} {
		claims, err := appraise(unsigned, options)
		expectFailure(t, claims, err, "vendor-chain")
		if !strings.Contains(err.Error(), "no emulator issues NitroTPM documents") || claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s: error = %v, rooted %s", name, err, claims.Rooted)
		}
	}
	// A signed document whose signature is replaced by zeros.
	zeroed := withReport(fixture, nitrotest.Message(nitrotest.ProtectedES384, fixture.Document.Payload(), make([]byte, 96)))
	claims, err := appraise(zeroed, attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true})
	expectFailure(t, claims, err, "report-signature")
}

func TestAppraiseHonoursTheContext(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	claims, err := NewAppraiser().Appraise(ctx, fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
	if !errors.Is(err, context.Canceled) || len(claims.Measurements) != 0 {
		t.Fatalf("Appraise with a cancelled context: %v, %#v", err, claims)
	}
}

func TestVerifyServiceComparesTheRegistersOfTheService(t *testing.T) {
	register(t)
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	computed := func(value string) attest.Measurement {
		return attest.Measurement{Status: "computed", Algorithm: "sha384", Value: value, Method: "nitro-tpm-pcr-compute"}
	}
	expected := attest.MeasurementFile{
		Target: "cvm",
		Family: "cvm",
		Measurements: map[string]attest.Measurement{
			"aws-ec2.PCR4":  computed(fixture.PCRs["PCR4"]),
			"aws-ec2.PCR12": computed(fixture.PCRs["PCR12"]),
			"MEASUREMENT":   {Status: "computed", Algorithm: "sha384", Value: strings.Repeat("ab", 48)},
		},
	}
	service := attest.Service{Name: "aws-ec2", Evidence: "nitrotpm", ImageLink: attest.ImageLinkMeasured, Measurements: []string{"aws-ec2.PCR4", "aws-ec2.PCR12"}}
	nonce := fixture.Request.Nonce
	options := attest.Options{EmulationRoot: fixture.Root}
	statuses := func(verdict attest.Verdict) map[string]string {
		results := map[string]string{}
		for _, measurement := range verdict.Measurements {
			results[measurement.Name] = measurement.Status
		}
		return results
	}

	verdict := attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, options)
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.Service != "aws-ec2" || verdict.TEE != TEE || verdict.Debug {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	if want := map[string]string{"aws-ec2.PCR4": "match", "aws-ec2.PCR12": "match"}; !reflect.DeepEqual(statuses(verdict), want) {
		t.Fatalf("measurement statuses = %v", statuses(verdict))
	}
	if link := verdictLink(verdict, "measurements"); link.Status != attest.StatusPass || link.Detail != "2 of 2 measurements compared, all match" {
		t.Fatalf("measurements link = %#v", link)
	}
	for _, name := range allLinks {
		if verdictLink(verdict, name).Status != attest.StatusPass {
			t.Fatalf("link %s = %#v", name, verdictLink(verdict, name))
		}
	}

	// A register of another image.
	for _, name := range []string{"aws-ec2.PCR4", "aws-ec2.PCR12"} {
		other := attest.MeasurementFile{Target: "cvm", Family: "cvm", Measurements: map[string]attest.Measurement{}}
		for key, value := range expected.Measurements {
			other.Measurements[key] = value
		}
		other.Measurements[name] = computed(strings.Repeat("5a", 48))
		verdict := attest.VerifyService(context.Background(), fixture.Evidence, other, service, nonce, options)
		if verdict.Passed() || verdictLink(verdict, "measurements").Status != attest.StatusFail || statuses(verdict)[name] == "match" {
			t.Fatalf("verdict with another %s = %s", name, verdict.Text())
		}
	}
	// A value of the SHA-256 bank is not the value of the SHA-384 bank.
	sha256 := attest.MeasurementFile{Target: "cvm", Family: "cvm", Measurements: map[string]attest.Measurement{
		"aws-ec2.PCR4":  {Status: "computed", Algorithm: "sha256", Value: fixture.PCRs["PCR4"][:64]},
		"aws-ec2.PCR12": computed(fixture.PCRs["PCR12"]),
	}}
	if verdict := attest.VerifyService(context.Background(), fixture.Evidence, sha256, service, nonce, options); verdict.Passed() {
		t.Fatalf("verdict with a SHA-256 value = %s", verdict.Text())
	}
	// A document that does not report a register of the service.
	partial := reissued(t, fixture, func(document *nitrotest.Document) {
		document.PCRs = map[int][]byte{4: fixture.Document.PCRs[4]}
	})
	if verdict := attest.VerifyService(context.Background(), partial, expected, service, nonce, options); verdict.Passed() {
		t.Fatalf("verdict without PCR12 = %s", verdict.Text())
	}

	// Without the test root the chain does not reach the pinned one.
	verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, nonce, attest.Options{})
	if verdict.Passed() || verdictLink(verdict, "vendor-chain").Status != attest.StatusFail || verdict.Rooted != attest.RootedUnsigned || len(verdict.Measurements) != 0 {
		t.Fatalf("verdict under the pinned root = %s", verdict.Text())
	}
	// Another nonce than that of the verifier.
	verdict = attest.VerifyService(context.Background(), fixture.Evidence, expected, service, bytes.Repeat([]byte{0x09}, 32), options)
	if verdict.Passed() || verdictLink(verdict, "freshness").Status != attest.StatusFail {
		t.Fatalf("verdict for another nonce = %s", verdict.Text())
	}
	// Evidence of an enclave is not evidence of the service.
	enclave := nitrotest.New(t, nitrotest.Options{Chain: fixture.Chain})
	verdict = attest.VerifyService(context.Background(), enclave.Evidence, expected, service, nonce, options)
	if verdict.Passed() || verdictLink(verdict, "evidence-format").Status != attest.StatusFail {
		t.Fatalf("verdict for enclave evidence = %s", verdict.Text())
	}

	// Inspect lists every register that the document reports.
	inspected := attest.Inspect(context.Background(), fixture.Evidence, nonce, options)
	if !inspected.Passed() || inspected.Scope != attest.ScopePlatform || len(inspected.Measurements) != 24 {
		t.Fatalf("inspection = %s", inspected.Text())
	}
	for _, measurement := range inspected.Measurements {
		if measurement.Status != "not-compared" || measurement.Reported != fixture.PCRs[measurement.Name] || measurement.Reported == "" {
			t.Fatalf("inspected measurement = %#v", measurement)
		}
	}
}

func newCollector(tpm *nitrotpmtest.TPM) *Collector {
	return NewCollectorWithTransport(tpm.Open)
}

// settled checks that the collector left the TPM as nitro-tpm-attest does:
// no command that departs from its encoding, no NV index of its own left
// behind and no device open.
func settled(t *testing.T, tpm *nitrotpmtest.TPM) {
	t.Helper()
	if violations := tpm.Violations(); len(violations) != 0 {
		t.Fatalf("violations: %s", strings.Join(violations, "; "))
	}
	if leaked := tpm.Leaked(); len(leaked) != 0 {
		t.Fatalf("NV indexes left behind: %#x", leaked)
	}
	if created := len(tpm.Created()); created != tpm.Count(nitrotpmtest.NVUndefineSpace) && len(tpm.Busy[nitrotpmtest.NVUndefineSpace]) == 0 {
		t.Fatalf("%d NV indexes defined, %d undefined", created, tpm.Count(nitrotpmtest.NVUndefineSpace))
	}
	for _, device := range []string{nitrotpmtest.ResourceManagerDevice, nitrotpmtest.DirectDevice} {
		if _, open := tpm.Opened(device); open != 0 {
			t.Fatalf("%s is still open", device)
		}
	}
}

func codes(commands []nitrotpmtest.Command) []uint32 {
	var codes []uint32
	for _, command := range commands {
		codes = append(codes, command.Code)
	}
	return codes
}

// collected appraises what a collector returned for a request.
func collected(t *testing.T, fixture nitrotpmtest.Fixture, request attest.Request, report []byte) {
	t.Helper()
	evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: TEE, Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: report}
	claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil || !reflect.DeepEqual(claims.Measurements, fixture.PCRs) || claims.Rooted != attest.RootedEmulation {
		t.Fatalf("collected evidence: %v, claims %#v", err, claims)
	}
}

var otherRequest = attest.Request{Nonce: bytes.Repeat([]byte{0x11}, 32), KeyHash: bytes.Repeat([]byte{0x22}, 32), UserData: []byte("collected")}

func TestCollectorExchangesTheRequestOfNitroTPMAttest(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	tpm := fixture.TPM
	collector := newCollector(tpm)
	if collector.TEE() != "nitrotpm" {
		t.Fatalf("TEE = %q", collector.TEE())
	}
	if available, detail := collector.Available(); !available || detail != "NitroTPM with attestation is available at /dev/tpmrm0" {
		t.Fatalf("Available = %v, %q", available, detail)
	}
	// Available asks for capabilities and nothing else.
	probes := tpm.Commands()
	for _, command := range probes {
		if command.Code != nitrotpmtest.GetCapability || command.Device != nitrotpmtest.ResourceManagerDevice {
			t.Fatalf("Available sent command %#x to %s", command.Code, command.Device)
		}
	}
	if len(probes) != 2 || len(tpm.Created()) != 0 {
		t.Fatalf("Available sent %d commands and defined %d NV indexes", len(probes), len(tpm.Created()))
	}
	settled(t, tpm)
	// TPM2_GetCapability(TPM_CAP_COMMANDS, TPM_CC_FIRST, 254) and
	// TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_NV_INDEX_MAX, 1).
	if got := hex.EncodeToString(probes[0].Raw); got != "8001"+"00000016"+"0000017a"+"00000002"+"0000011f"+"000000fe" {
		t.Fatalf("capability command = %s", got)
	}
	if got := hex.EncodeToString(probes[1].Raw); got != "8001"+"00000016"+"0000017a"+"00000006"+"00000117"+"00000001" {
		t.Fatalf("property command = %s", got)
	}

	binding := nitrotest.Binding(t, otherRequest)
	report, endorsements, err := collector.Collect(context.Background(), binding)
	if err != nil || endorsements != nil {
		t.Fatalf("Collect: %v, endorsements %v", err, endorsements)
	}
	collected(t, fixture, otherRequest, report)
	settled(t, tpm)

	// The buffer held the request of the NSM API, and nothing else.
	request := nitro.AttestationRequest(binding)
	if requests := tpm.Requests(); len(requests) != 1 || !bytes.Equal(requests[0], request) {
		t.Fatalf("requests = %x, want %x", requests, request)
	}
	if created := tpm.Created(); !reflect.DeepEqual(created, []uint32{0x01000000}) || len(tpm.Indexes()) != 0 {
		t.Fatalf("NV indexes defined %#x, left %#x", created, tpm.Indexes())
	}
	if opened, _ := tpm.Opened(nitrotpmtest.DirectDevice); opened != 0 {
		t.Fatalf("%s was opened %d times", nitrotpmtest.DirectDevice, opened)
	}
	if opened, _ := tpm.Opened(nitrotpmtest.ResourceManagerDevice); opened != 2 {
		t.Fatalf("%s was opened %d times", nitrotpmtest.ResourceManagerDevice, opened)
	}

	// The commands, byte for byte. The response is read in chunks of the
	// NV buffer of the TPM, 1024 bytes, until its CBOR item is complete.
	response := len(report) + 26
	reads := (response + 1023) / 1024
	exchange := tpm.Commands()[len(probes):]
	want := []uint32{nitrotpmtest.GetCapability, nitrotpmtest.GetCapability, nitrotpmtest.GetCapability, nitrotpmtest.GetCapability, nitrotpmtest.GetCapability,
		nitrotpmtest.NVDefineSpace, nitrotpmtest.NVWrite, nitrotpmtest.NSMRequest}
	for read := 0; read < reads; read++ {
		want = append(want, nitrotpmtest.NVRead)
	}
	want = append(want, nitrotpmtest.NVUndefineSpace)
	if !reflect.DeepEqual(codes(exchange), want) {
		t.Fatalf("commands = %#x, want %#x", codes(exchange), want)
	}
	for _, command := range exchange {
		if command.Response != 0 || command.Device != nitrotpmtest.ResourceManagerDevice {
			t.Fatalf("command %#x on %s answered %#x", command.Code, command.Device, command.Response)
		}
	}
	// TPM_PT_NV_BUFFER_MAX and the NV indexes from the first handle on.
	if got := hex.EncodeToString(exchange[3].Raw); got != "8001"+"00000016"+"0000017a"+"00000006"+"0000012c"+"00000001" {
		t.Fatalf("property command = %s", got)
	}
	if got := hex.EncodeToString(exchange[4].Raw); got != "8001"+"00000016"+"0000017a"+"00000001"+"01000000"+"000000fe" {
		t.Fatalf("handles command = %s", got)
	}
	define := exchange[5].Raw
	if len(define) != 109 {
		t.Fatalf("TPM2_NV_DefineSpace has %d bytes: %x", len(define), define)
	}
	auth := hex.EncodeToString(define[29:93])
	owner := "00000009" + "40000009" + "0000" + "00" + "0000"
	session := "00000049" + "40000009" + "0000" + "00" + "0040" + auth
	// The owner hierarchy with an empty password; the authorization value;
	// the public area: the index, SHA-512, AUTHREAD|AUTHWRITE, no policy
	// and 5184 bytes, the 5120 of nitro-tpm-attest and the 64 of the two
	// parameters.
	if got := hex.EncodeToString(define); got != "8002"+"0000006d"+"0000012a"+"40000001"+owner+"0040"+auth+"000e"+"01000000"+"000d"+"00040004"+"0000"+"1440" {
		t.Fatalf("TPM2_NV_DefineSpace = %s", got)
	}
	if define[92] == 0 || bytes.Equal(define[29:93], make([]byte, 64)) {
		t.Fatalf("authorization value = %s", auth)
	}
	size := make([]byte, 4)
	binary.BigEndian.PutUint32(size, uint32(10+8+77+2+len(request)+2))
	if got := hex.EncodeToString(exchange[6].Raw); got != "8002"+hex.EncodeToString(size)+"00000137"+"01000000"+"01000000"+session+
		fmt.Sprintf("%04x", len(request))+hex.EncodeToString(request)+"0000" {
		t.Fatalf("TPM2_NV_Write = %s", got)
	}
	// The vendor command of nitro-tpm-attest: the index twice and the
	// password session of the index.
	if got := hex.EncodeToString(exchange[7].Raw); got != "8002"+"0000005f"+"20000001"+"01000000"+"01000000"+session {
		t.Fatalf("vendor command = %s", got)
	}
	for read := 0; read < reads; read++ {
		if got := hex.EncodeToString(exchange[8+read].Raw); got != "8002"+"00000063"+"0000014e"+"01000000"+"01000000"+session+"0400"+fmt.Sprintf("%04x", read*1024) {
			t.Fatalf("TPM2_NV_Read %d = %s", read, got)
		}
	}
	if got := hex.EncodeToString(exchange[len(exchange)-1].Raw); got != "8002"+"0000001f"+"00000122"+"40000001"+"01000000"+owner {
		t.Fatalf("TPM2_NV_UndefineSpace = %s", got)
	}

	// Another exchange has another authorization value.
	if _, _, err := collector.Collect(context.Background(), binding); err != nil {
		t.Fatal(err)
	}
	for _, command := range tpm.Commands()[len(probes)+len(exchange):] {
		if command.Code == nitrotpmtest.NVDefineSpace && hex.EncodeToString(command.Raw[29:93]) == auth {
			t.Fatal("two exchanges used the same authorization value")
		}
	}
	settled(t, tpm)
}

func TestCollectorReadsAndWritesInTheChunksOfTheTPM(t *testing.T) {
	for name, item := range map[string]struct {
		reported int
		chunk    int
	}{
		"a small NV buffer":          {64, 64},
		"an NV buffer of 2048 bytes": {2048, 2048},
		"an NV buffer above 2048":    {4000, 2048},
		"no NV buffer reported":      {-1, 2048},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.NVBufferMax = item.reported
		binding := nitrotest.Binding(t, otherRequest)
		report, _, err := newCollector(tpm).Collect(context.Background(), binding)
		if err != nil {
			t.Fatalf("%s: Collect: %v", name, err)
		}
		collected(t, fixture, otherRequest, report)
		settled(t, tpm)
		request := nitro.AttestationRequest(binding)
		if requests := tpm.Requests(); len(requests) != 1 || !bytes.Equal(requests[0], request) {
			t.Fatalf("%s: requests = %x", name, requests)
		}
		if writes, want := tpm.Count(nitrotpmtest.NVWrite), (len(request)+item.chunk-1)/item.chunk; writes != want {
			t.Fatalf("%s: %d writes, want %d", name, writes, want)
		}
		if reads, want := tpm.Count(nitrotpmtest.NVRead), (len(report)+26+item.chunk-1)/item.chunk; reads != want {
			t.Fatalf("%s: %d reads, want %d", name, reads, want)
		}
		for _, command := range tpm.Commands() {
			// The size of a read follows the handles and the session.
			if command.Code == nitrotpmtest.NVRead && int(binary.BigEndian.Uint16(command.Raw[95:])) > item.chunk {
				t.Fatalf("%s: a read of %d bytes", name, binary.BigEndian.Uint16(command.Raw[95:]))
			}
		}
	}
}

func TestCollectorIsUnavailableWithoutANitroTPMThatAttests(t *testing.T) {
	missing := map[string]error{nitrotpmtest.ResourceManagerDevice: fs.ErrNotExist, nitrotpmtest.DirectDevice: fs.ErrNotExist}
	for name, item := range map[string]struct {
		tpm  *nitrotpmtest.TPM
		want string
	}{
		"no TPM device": {&nitrotpmtest.TPM{Unavailable: missing},
			"no NitroTPM: the machine has no TPM device (/dev/tpmrm0, /dev/tpm0)"},
		"a device that may not be opened": {&nitrotpmtest.TPM{Unavailable: map[string]error{nitrotpmtest.ResourceManagerDevice: fs.ErrPermission}},
			"no NitroTPM: open /dev/tpmrm0: open /dev/tpmrm0: permission denied"},
		"a TPM 1.2": {&nitrotpmtest.TPM{NotTPM2: true},
			"/dev/tpmrm0 is not a usable TPM 2.0: TPM2_GetCapability: the device did not answer as a TPM 2.0 (response tag 0x00c4)"},
		"a TPM without the vendor command": {&nitrotpmtest.TPM{NoVendorCommand: true},
			"/dev/tpmrm0 is not a NitroTPM that attests: the TPM does not list the attestation command of the NitroTPM (0x20000001): it is another TPM, or a NitroTPM without attestation"},
		"a TPM without it, in pages": {&nitrotpmtest.TPM{NoVendorCommand: true, Page: 7},
			"the TPM does not list the attestation command of the NitroTPM"},
		"a TPM without it and with small NV indexes": {&nitrotpmtest.TPM{NoVendorCommand: true, NVIndexMax: 2048},
			"the TPM does not list the attestation command of the NitroTPM"},
		"NV indexes that are too small": {&nitrotpmtest.TPM{NVIndexMax: 2048},
			"/dev/tpmrm0 is not a NitroTPM that attests: the TPM takes NV indexes of at most 2048 bytes; the attestation buffer needs 5184"},
		"NV indexes one byte too small": {&nitrotpmtest.TPM{NVIndexMax: 5183},
			"the TPM takes NV indexes of at most 5183 bytes; the attestation buffer needs 5184"},
		"a TPM that refuses the capability": {&nitrotpmtest.TPM{Fail: map[uint32]nitrotpmtest.Failure{nitrotpmtest.GetCapability: {Response: nitrotpmtest.RCFailure}}},
			"/dev/tpmrm0 is not a usable TPM 2.0: TPM2_GetCapability failed with response code 0x101"},
		"a TPM that refuses the second capability": {&nitrotpmtest.TPM{Fail: map[uint32]nitrotpmtest.Failure{nitrotpmtest.GetCapability: {After: 1, Response: nitrotpmtest.RCFailure}}},
			"/dev/tpmrm0 is not a usable TPM 2.0: TPM2_GetCapability failed with response code 0x101"},
		"a device that fails": {&nitrotpmtest.TPM{Fail: map[uint32]nitrotpmtest.Failure{nitrotpmtest.GetCapability: {Err: errors.New("input/output error")}}},
			"/dev/tpmrm0 is not a usable TPM 2.0: send TPM2_GetCapability: input/output error"},
		"a TPM that stays busy": {&nitrotpmtest.TPM{Busy: map[uint32][]uint32{nitrotpmtest.GetCapability: {0x922, 0x922, 0x922, 0x922, 0x922, 0x922, 0x922, 0x922, 0x922, 0x922}}},
			"TPM2_GetCapability failed with response code 0x922 (TPM_RC_RETRY: the TPM is busy)"},
		"a response that is cut off": {&nitrotpmtest.TPM{Mangle: func(code uint32, response []byte) []byte { return response[:9] }},
			"a response of 9 bytes is shorter than the header of a TPM response"},
		"a response of another size": {&nitrotpmtest.TPM{Mangle: func(code uint32, response []byte) []byte { return response[:len(response)-4] }},
			"is not a usable TPM 2.0: TPM2_GetCapability: the response states"},
		"no response": {&nitrotpmtest.TPM{Mangle: func(code uint32, response []byte) []byte { return nil }},
			"TPM2_GetCapability: the device returned no response"},
	} {
		collector := newCollector(item.tpm)
		if available, detail := collector.Available(); available || !strings.Contains(detail, item.want) {
			t.Fatalf("%s: Available = %v, %q, want %q", name, available, detail, item.want)
		}
		if _, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil {
			t.Fatalf("%s: Collect succeeded", name)
		}
		// Nothing but capabilities was asked for, and nothing was defined.
		for _, command := range item.tpm.Commands() {
			if command.Code != nitrotpmtest.GetCapability {
				t.Fatalf("%s: command %#x was sent", name, command.Code)
			}
		}
		if len(item.tpm.Created()) != 0 || len(item.tpm.Indexes()) != 0 {
			t.Fatalf("%s: NV indexes %#x", name, item.tpm.Indexes())
		}
		settled(t, item.tpm)
	}

	for name, collector := range map[string]*Collector{
		"no opener":     {},
		"a nil opener":  NewCollectorWithTransport(nil),
		"a nil device":  NewCollectorWithTransport(func(string) (io.ReadWriteCloser, error) { return nil, nil }),
		"another error": NewCollectorWithTransport(func(string) (io.ReadWriteCloser, error) { return nil, errors.New("not on this system") }),
	} {
		if available, detail := collector.Available(); available || !strings.HasPrefix(detail, "no NitroTPM: ") {
			t.Fatalf("%s: Available = %v, %q", name, available, detail)
		}
		if _, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "open NitroTPM: ") {
			t.Fatalf("%s: Collect error = %v", name, err)
		}
	}

	// A TPM that would attest stays untouched by the question.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	fixture.TPM.Page = 5
	fixture.TPM.Defined = []uint32{0x01000000, 0x01c00002}
	for range 3 {
		if available, detail := newCollector(fixture.TPM).Available(); !available {
			t.Fatalf("Available = %v, %q", available, detail)
		}
	}
	if !reflect.DeepEqual(fixture.TPM.Indexes(), []uint32{0x01000000, 0x01c00002}) || len(fixture.TPM.Created()) != 0 {
		t.Fatalf("NV indexes after Available: %#x", fixture.TPM.Indexes())
	}
	settled(t, fixture.TPM)
}

func TestCollectorRemovesTheBufferWhenACommandFails(t *testing.T) {
	failure := errors.New("input/output error")
	for name, item := range map[string]struct {
		code    uint32
		failure nitrotpmtest.Failure
		chunk   int
		created int
		want    string
	}{
		"the capabilities of the exchange": {nitrotpmtest.GetCapability, nitrotpmtest.Failure{After: 2, Response: nitrotpmtest.RCFailure}, 0, 0, "TPM2_GetCapability failed with response code 0x101"},
		"the list of NV indexes":           {nitrotpmtest.GetCapability, nitrotpmtest.Failure{After: 4, Response: nitrotpmtest.RCFailure}, 0, 0, "TPM2_GetCapability failed with response code 0x101"},
		"no room for the index":            {nitrotpmtest.NVDefineSpace, nitrotpmtest.Failure{Response: 0x14b}, 0, 0, "TPM2_NV_DefineSpace failed with response code 0x14b (TPM_RC_NV_SPACE: the TPM has no room for another NV index)"},
		"an owner password":                {nitrotpmtest.NVDefineSpace, nitrotpmtest.Failure{Response: nitrotpmtest.RCBadAuth}, 0, 0, "an owner hierarchy with a password is not supported"},
		"defining, device error":           {nitrotpmtest.NVDefineSpace, nitrotpmtest.Failure{Err: failure}, 0, 0, "send TPM2_NV_DefineSpace: input/output error"},
		"the first write":                  {nitrotpmtest.NVWrite, nitrotpmtest.Failure{Response: nitrotpmtest.RCFailure}, 0, 1, "TPM2_NV_Write failed with response code 0x101"},
		"the second write":                 {nitrotpmtest.NVWrite, nitrotpmtest.Failure{After: 1, Response: nitrotpmtest.RCNVRange}, 64, 1, "TPM2_NV_Write failed with response code 0x146"},
		"writing, device error":            {nitrotpmtest.NVWrite, nitrotpmtest.Failure{Err: failure}, 0, 1, "send TPM2_NV_Write: input/output error"},
		"the vendor command":               {nitrotpmtest.NSMRequest, nitrotpmtest.Failure{Response: nitrotpmtest.RCFailure}, 0, 1, "the NitroTPM attestation command failed with response code 0x101"},
		"the vendor command, unknown":      {nitrotpmtest.NSMRequest, nitrotpmtest.Failure{Response: nitrotpmtest.RCCommandCode}, 0, 1, "TPM_RC_COMMAND_CODE: the TPM does not know the command"},
		"the vendor command, device error": {nitrotpmtest.NSMRequest, nitrotpmtest.Failure{Err: failure}, 0, 1, "send the NitroTPM attestation command: input/output error"},
		"the first read":                   {nitrotpmtest.NVRead, nitrotpmtest.Failure{Response: nitrotpmtest.RCFailure}, 0, 1, "TPM2_NV_Read failed with response code 0x101"},
		"the third read":                   {nitrotpmtest.NVRead, nitrotpmtest.Failure{After: 2, Response: nitrotpmtest.RCFailure}, 0, 1, "TPM2_NV_Read failed with response code 0x101"},
		"reading, device error":            {nitrotpmtest.NVRead, nitrotpmtest.Failure{After: 1, Err: failure}, 0, 1, "send TPM2_NV_Read: input/output error"},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.NVBufferMax = item.chunk
		tpm.Defined = []uint32{0x01000001}
		tpm.Fail = map[uint32]nitrotpmtest.Failure{item.code: item.failure}
		report, endorsements, err := newCollector(tpm).Collect(context.Background(), nitrotest.Binding(t, otherRequest))
		if err == nil || report != nil || endorsements != nil || !strings.Contains(err.Error(), item.want) || !strings.HasPrefix(err.Error(), "request NitroTPM attestation document: ") {
			t.Fatalf("%s: Collect = %x, %v, want %q", name, report, err, item.want)
		}
		if created := tpm.Created(); len(created) != item.created || tpm.Count(nitrotpmtest.NVUndefineSpace) != item.created {
			t.Fatalf("%s: %d NV indexes defined, %d undefined", name, len(created), tpm.Count(nitrotpmtest.NVUndefineSpace))
		}
		// The index of another owner is all that the TPM holds.
		if !reflect.DeepEqual(tpm.Indexes(), []uint32{0x01000001}) {
			t.Fatalf("%s: NV indexes left: %#x", name, tpm.Indexes())
		}
		settled(t, tpm)
	}

	// An index that cannot be removed is reported with its handle, also
	// when the document was read.
	for name, failure := range map[string]nitrotpmtest.Failure{
		"a response code": {Response: nitrotpmtest.RCFailure},
		"a device error":  {Err: failure},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		fixture.TPM.Fail = map[uint32]nitrotpmtest.Failure{nitrotpmtest.NVUndefineSpace: failure}
		report, _, err := newCollector(fixture.TPM).Collect(context.Background(), nitrotest.Binding(t, otherRequest))
		if err == nil || report != nil || !strings.Contains(err.Error(), "NV index 0x01000000 stays in the TPM until it is undefined (tpm2_nvundefine 0x01000000): ") {
			t.Fatalf("%s: Collect = %x, %v", name, report, err)
		}
		if !reflect.DeepEqual(fixture.TPM.Leaked(), []uint32{0x01000000}) || len(fixture.TPM.Violations()) != 0 {
			t.Fatalf("%s: leaked %#x, violations %v", name, fixture.TPM.Leaked(), fixture.TPM.Violations())
		}
	}
	// Both failures are reported when the exchange and the removal fail.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	fixture.TPM.Fail = map[uint32]nitrotpmtest.Failure{
		nitrotpmtest.NSMRequest:      {Response: nitrotpmtest.RCFailure},
		nitrotpmtest.NVUndefineSpace: {Response: nitrotpmtest.RCFailure},
	}
	_, _, err := newCollector(fixture.TPM).Collect(context.Background(), [64]byte{})
	if err == nil || !strings.Contains(err.Error(), "the NitroTPM attestation command failed") || !strings.Contains(err.Error(), "stays in the TPM") {
		t.Fatalf("Collect error = %v", err)
	}
}

func TestCollectorSubmitsACommandAgainWhileTheTPMIsBusy(t *testing.T) {
	busy := []uint32{nitrotpmtest.RCRetry, nitrotpmtest.RCTesting, nitrotpmtest.RCYielded, nitrotpmtest.RCRetry}
	for _, code := range []uint32{nitrotpmtest.GetCapability, nitrotpmtest.NVDefineSpace, nitrotpmtest.NVWrite, nitrotpmtest.NSMRequest, nitrotpmtest.NVRead, nitrotpmtest.NVUndefineSpace} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.NVBufferMax = 2048
		tpm.Busy = map[uint32][]uint32{code: busy}
		report, _, err := newCollector(tpm).Collect(context.Background(), nitrotest.Binding(t, otherRequest))
		if err != nil {
			t.Fatalf("command %#x busy four times: %v", code, err)
		}
		collected(t, fixture, otherRequest, report)
		settled(t, tpm)
		if len(tpm.Requests()) != 1 || len(tpm.Created()) != 1 {
			t.Fatalf("command %#x: %d requests, %d NV indexes", code, len(tpm.Requests()), len(tpm.Created()))
		}
		var submissions int
		for _, command := range tpm.Commands() {
			if command.Code == code && command.Response != 0 {
				submissions++
			}
		}
		if submissions != 4 {
			t.Fatalf("command %#x was answered as busy %d times", code, submissions)
		}
	}

	// The fifth answer is final.
	for _, code := range []uint32{nitrotpmtest.NVWrite, nitrotpmtest.NSMRequest, nitrotpmtest.NVRead} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.Busy = map[uint32][]uint32{code: append([]uint32{nitrotpmtest.RCYielded}, busy...)}
		_, _, err := newCollector(tpm).Collect(context.Background(), nitrotest.Binding(t, otherRequest))
		if err == nil || !strings.Contains(err.Error(), "failed with response code 0x922 (TPM_RC_RETRY: the TPM is busy)") {
			t.Fatalf("command %#x busy five times: %v", code, err)
		}
		if tpm.Count(code) != 5 {
			t.Fatalf("command %#x was submitted %d times", code, tpm.Count(code))
		}
		settled(t, tpm)
	}
	// A response code that is not one of the three is not tried again.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	fixture.TPM.Busy = map[uint32][]uint32{nitrotpmtest.NSMRequest: {0x921}}
	if _, _, err := newCollector(fixture.TPM).Collect(context.Background(), [64]byte{}); err == nil || fixture.TPM.Count(nitrotpmtest.NSMRequest) != 1 {
		t.Fatalf("Collect error = %v after %d submissions", err, fixture.TPM.Count(nitrotpmtest.NSMRequest))
	}
	settled(t, fixture.TPM)
}

func TestCollectorTakesTheFirstFreeNVIndex(t *testing.T) {
	for name, item := range map[string]struct {
		defined []uint32
		races   int
		page    int
		created uint32
		left    []uint32
	}{
		"indexes of other owners":     {[]uint32{0x01000000, 0x01000001, 0x01000003, 0x01500000}, 0, 0, 0x01000002, []uint32{0x01000000, 0x01000001, 0x01000003, 0x01500000}},
		"the same, listed in pages":   {[]uint32{0x01000000, 0x01000001, 0x01000003, 0x01500000}, 0, 1, 0x01000002, []uint32{0x01000000, 0x01000001, 0x01000003, 0x01500000}},
		"a later index only":          {[]uint32{0x01800000}, 0, 0, 0x01000000, []uint32{0x01800000}},
		"another process is faster":   {nil, 2, 0, 0x01000002, []uint32{0x01000000, 0x01000001}},
		"faster, among other indexes": {[]uint32{0x01000001, 0x01000002}, 2, 2, 0x01000004, []uint32{0x01000000, 0x01000001, 0x01000002, 0x01000003}},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.Defined, tpm.Races, tpm.Page = item.defined, item.races, item.page
		report, _, err := newCollector(tpm).Collect(context.Background(), nitrotest.Binding(t, otherRequest))
		if err != nil {
			t.Fatalf("%s: Collect: %v", name, err)
		}
		collected(t, fixture, otherRequest, report)
		if !reflect.DeepEqual(tpm.Created(), []uint32{item.created}) || !reflect.DeepEqual(tpm.Indexes(), item.left) {
			t.Fatalf("%s: defined %#x, left %#x", name, tpm.Created(), tpm.Indexes())
		}
		if tpm.Count(nitrotpmtest.NVDefineSpace) != item.races+1 || tpm.Count(nitrotpmtest.NVUndefineSpace) != 1 {
			t.Fatalf("%s: %d definitions, %d removals", name, tpm.Count(nitrotpmtest.NVDefineSpace), tpm.Count(nitrotpmtest.NVUndefineSpace))
		}
		settled(t, tpm)
	}

	// A TPM in which every index is taken first.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	fixture.TPM.Races = 1000
	_, _, err := newCollector(fixture.TPM).Collect(context.Background(), [64]byte{})
	if err == nil || !strings.Contains(err.Error(), "no NV index could be reserved in 64 attempts") {
		t.Fatalf("Collect error = %v", err)
	}
	if len(fixture.TPM.Created()) != 0 || fixture.TPM.Count(nitrotpmtest.NVUndefineSpace) != 0 || fixture.TPM.Count(nitrotpmtest.NVDefineSpace) != 64 {
		t.Fatalf("defined %#x after %d attempts", fixture.TPM.Created(), fixture.TPM.Count(nitrotpmtest.NVDefineSpace))
	}
	settled(t, fixture.TPM)
}

func TestCollectorSendsTheVendorCommandPastAnOldResourceManager(t *testing.T) {
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	tpm := fixture.TPM
	tpm.KernelRejectsVendorCommand = true
	collector := newCollector(tpm)
	if available, detail := collector.Available(); !available {
		t.Fatalf("Available = %v, %q", available, detail)
	}
	if opened, _ := tpm.Opened(nitrotpmtest.DirectDevice); opened != 0 {
		t.Fatalf("Available opened %s", nitrotpmtest.DirectDevice)
	}
	report, _, err := collector.Collect(context.Background(), nitrotest.Binding(t, otherRequest))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	collected(t, fixture, otherRequest, report)
	settled(t, tpm)
	var vendor []nitrotpmtest.Command
	for _, command := range tpm.Commands() {
		switch {
		case command.Code == nitrotpmtest.NSMRequest:
			vendor = append(vendor, command)
		case command.Device != nitrotpmtest.ResourceManagerDevice:
			t.Fatalf("command %#x was sent to %s", command.Code, command.Device)
		}
	}
	if len(vendor) != 2 || vendor[0].Device != nitrotpmtest.ResourceManagerDevice || vendor[0].Response != nitrotpmtest.RCUnsupported ||
		vendor[1].Device != nitrotpmtest.DirectDevice || vendor[1].Response != 0 || !bytes.Equal(vendor[0].Raw, vendor[1].Raw) {
		t.Fatalf("vendor commands = %#v", vendor)
	}
	if opened, _ := tpm.Opened(nitrotpmtest.DirectDevice); opened != 1 {
		t.Fatalf("%s was opened %d times", nitrotpmtest.DirectDevice, opened)
	}

	// The device without the resource manager is missing, or in use.
	for name, failure := range map[string]error{
		"missing": fs.ErrNotExist,
		"in use":  errors.New("device or resource busy"),
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.KernelRejectsVendorCommand = true
		tpm.Unavailable = map[string]error{nitrotpmtest.DirectDevice: failure}
		_, _, err := newCollector(tpm).Collect(context.Background(), [64]byte{})
		if err == nil || !strings.Contains(err.Error(), "the kernel does not pass the command to the TPM") || !strings.Contains(err.Error(), "open /dev/tpm0 to send it without the resource manager") {
			t.Fatalf("%s: Collect error = %v", name, err)
		}
		if len(tpm.Created()) != 1 {
			t.Fatalf("%s: %d NV indexes defined", name, len(tpm.Created()))
		}
		settled(t, tpm)
	}
	// The vendor command fails on the device without the resource manager.
	failing := nitrotpmtest.New(t, nitrotpmtest.Options{})
	failing.TPM.KernelRejectsVendorCommand = true
	failing.TPM.Busy = map[uint32][]uint32{nitrotpmtest.NSMRequest: {nitrotpmtest.RCUnsupported, nitrotpmtest.RCFailure}}
	if _, _, err := newCollector(failing.TPM).Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "the NitroTPM attestation command failed with response code 0x101") {
		t.Fatalf("Collect error = %v", err)
	}
	settled(t, failing.TPM)

	// A machine without a resource manager: every command goes to the
	// device, which is opened once.
	direct := nitrotpmtest.New(t, nitrotpmtest.Options{})
	direct.TPM.Unavailable = map[string]error{nitrotpmtest.ResourceManagerDevice: fs.ErrNotExist}
	collector = newCollector(direct.TPM)
	if available, detail := collector.Available(); !available || detail != "NitroTPM with attestation is available at /dev/tpm0" {
		t.Fatalf("Available = %v, %q", available, detail)
	}
	report, _, err = collector.Collect(context.Background(), nitrotest.Binding(t, otherRequest))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	collected(t, direct, otherRequest, report)
	settled(t, direct.TPM)
	for _, command := range direct.TPM.Commands() {
		if command.Device != nitrotpmtest.DirectDevice {
			t.Fatalf("command %#x was sent to %s", command.Code, command.Device)
		}
	}
	if opened, _ := direct.TPM.Opened(nitrotpmtest.DirectDevice); opened != 2 {
		t.Fatalf("%s was opened %d times", nitrotpmtest.DirectDevice, opened)
	}
}

func TestCollectorRemovesTheBufferWhenTheContextEnds(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	if _, _, err := newCollector(fixture.TPM).Collect(cancelled, [64]byte{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect with a cancelled context: %v", err)
	}
	if opened, _ := fixture.TPM.Opened(nitrotpmtest.ResourceManagerDevice); opened != 0 || len(fixture.TPM.Commands()) != 0 {
		t.Fatalf("a cancelled collection opened the device %d times", opened)
	}

	for name, item := range map[string]struct {
		code    uint32
		chunk   int
		created int
		// never is the command that follows, which is not sent.
		never uint32
	}{
		"while the capabilities are read":      {nitrotpmtest.GetCapability, 64, 0, nitrotpmtest.NVDefineSpace},
		"while the index is defined":           {nitrotpmtest.NVDefineSpace, 64, 1, nitrotpmtest.NVWrite},
		"while the request is written":         {nitrotpmtest.NVWrite, 64, 1, nitrotpmtest.NSMRequest},
		"while its only chunk is written":      {nitrotpmtest.NVWrite, 1024, 1, nitrotpmtest.NSMRequest},
		"while the document is issued":         {nitrotpmtest.NSMRequest, 64, 1, nitrotpmtest.NVRead},
		"while the response is read":           {nitrotpmtest.NVRead, 64, 1, 0},
		"while the response is read in chunks": {nitrotpmtest.NVRead, 2048, 1, 0},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		tpm.NVBufferMax = item.chunk
		ctx, cancel := context.WithCancel(context.Background())
		tpm.OnCommand = func(device string, code uint32) {
			if code == item.code {
				cancel()
			}
		}
		report, _, err := newCollector(tpm).Collect(ctx, nitrotest.Binding(t, otherRequest))
		cancel()
		if !errors.Is(err, context.Canceled) || report != nil {
			t.Fatalf("%s: Collect = %x, %v", name, report, err)
		}
		if len(tpm.Created()) != item.created || tpm.Count(nitrotpmtest.NVUndefineSpace) != item.created || len(tpm.Indexes()) != 0 {
			t.Fatalf("%s: %d NV indexes defined, %d undefined", name, len(tpm.Created()), tpm.Count(nitrotpmtest.NVUndefineSpace))
		}
		// The command that was under way is the last of its kind.
		if item.code != nitrotpmtest.GetCapability && tpm.Count(item.code) != 1 {
			t.Fatalf("%s: command %#x was sent %d times", name, item.code, tpm.Count(item.code))
		}
		if item.never != 0 && tpm.Count(item.never) != 0 {
			t.Fatalf("%s: command %#x was sent after the context ended", name, item.never)
		}
		settled(t, tpm)
	}

	// A context that ends while the index is removed changes nothing.
	fixture = nitrotpmtest.New(t, nitrotpmtest.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture.TPM.OnCommand = func(device string, code uint32) {
		if code == nitrotpmtest.NVUndefineSpace {
			cancel()
		}
	}
	report, _, err := newCollector(fixture.TPM).Collect(ctx, nitrotest.Binding(t, otherRequest))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	collected(t, fixture, otherRequest, report)
	settled(t, fixture.TPM)
}

func TestCollectorRejectsAResponseThatIsNoDocument(t *testing.T) {
	binding := nitrotest.Binding(t, otherRequest)
	response := func(document []byte) []byte {
		return nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(document)})})
	}
	for name, item := range map[string]struct {
		change func(tpm *nitrotpmtest.TPM)
		want   string
	}{
		"an error of the NSM": {func(tpm *nitrotpmtest.TPM) {
			tpm.Buffer = nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Error"), Value: nitrotest.Text("InputTooLarge")})
		}, "the NSM answered an attestation request with the error InputTooLarge"},
		"the request left as it was": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = nitro.AttestationRequest(binding) },
			"the attestation response of the NSM has no document"},
		"a buffer of zeros": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = make([]byte, 5184) },
			"the response of the NSM must be a map"},
		"no CBOR": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = bytes.Repeat([]byte{0xff}, 5184) },
			"the response of the NSM is not CBOR"},
		"an empty document": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = response(nil) },
			"the NSM returned an empty attestation document"},
		"a document larger than the buffer": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = response(make([]byte, 6000)) },
			"the response does not end within the 5184 bytes of the attestation buffer"},
		"a document that ends with the buffer, cut by a byte": {func(tpm *nitrotpmtest.TPM) { tpm.Buffer = response(make([]byte, 5184-26+1)) },
			"the response does not end within the 5184 bytes of the attestation buffer"},
		"a read that returns more than asked": {func(tpm *nitrotpmtest.TPM) { tpm.ReadExtra = 1 },
			"TPM2_NV_Read: the TPM returned 1025 bytes for a read of 1024"},
		"a read response that is cut off": {func(tpm *nitrotpmtest.TPM) {
			tpm.Mangle = func(code uint32, response []byte) []byte {
				if code == nitrotpmtest.NVRead {
					return response[:8]
				}
				return response
			}
		}, "TPM2_NV_Read: a response of 8 bytes is shorter than the header of a TPM response"},
		"a read response of another size": {func(tpm *nitrotpmtest.TPM) {
			tpm.Mangle = func(code uint32, response []byte) []byte {
				if code == nitrotpmtest.NVRead {
					return response[:len(response)-100]
				}
				return response
			}
		}, "TPM2_NV_Read: the response states 1045 bytes and has 945"},
		"a read response without its data": {func(tpm *nitrotpmtest.TPM) {
			tpm.Mangle = func(code uint32, response []byte) []byte {
				if code == nitrotpmtest.NVRead {
					cut := append([]byte(nil), response[:500]...)
					binary.BigEndian.PutUint32(cut[2:], 500)
					return cut
				}
				return response
			}
		}, "TPM2_NV_Read: the response states 1026 bytes of parameters and has 486"},
		"a read response with another tag": {func(tpm *nitrotpmtest.TPM) {
			tpm.Mangle = func(code uint32, response []byte) []byte {
				if code == nitrotpmtest.NVRead {
					changed := append([]byte(nil), response...)
					changed[1] = 0x01
					return changed
				}
				return response
			}
		}, "TPM2_NV_Read: the response has tag 0x8001, the command has 0x8002"},
		"an empty read": {func(tpm *nitrotpmtest.TPM) {
			tpm.Mangle = func(code uint32, response []byte) []byte {
				if code == nitrotpmtest.NVRead {
					// No parameters but an empty buffer, and the session.
					return []byte{0x80, 0x02, 0, 0, 0, 21, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0}
				}
				return response
			}
		}, "TPM2_NV_Read: the TPM returned nothing for a read of 1024 bytes"},
	} {
		fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
		tpm := fixture.TPM
		item.change(tpm)
		report, _, err := newCollector(tpm).Collect(context.Background(), binding)
		if err == nil || report != nil || !strings.Contains(err.Error(), item.want) {
			t.Fatalf("%s: Collect = %x, %v, want %q", name, report, err, item.want)
		}
		if len(tpm.Created()) != 1 {
			t.Fatalf("%s: %d NV indexes defined", name, len(tpm.Created()))
		}
		settled(t, tpm)
	}

	// A document that fills the buffer to its last byte is read.
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	document := bytes.Repeat([]byte{0x5a}, 5184-26)
	fixture.TPM.Buffer = response(document)
	report, _, err := newCollector(fixture.TPM).Collect(context.Background(), binding)
	if err != nil || !bytes.Equal(report, document) {
		t.Fatalf("document of %d bytes: %d bytes, %v", len(document), len(report), err)
	}
	settled(t, fixture.TPM)
}
