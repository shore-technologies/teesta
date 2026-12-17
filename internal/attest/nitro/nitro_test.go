package nitro

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/nitro/nitrotest"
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
		if earlier.Status == attest.StatusFail {
			t.Fatalf("link %s failed before %s: %#v", earlier.Name, link, claims.Links)
		}
	}
	if len(claims.Measurements) != 0 {
		t.Fatalf("measurements of rejected evidence = %#v", claims.Measurements)
	}
}

// withReport returns the evidence of a fixture with another document.
func withReport(fixture nitrotest.Fixture, report []byte) attest.Evidence {
	evidence := fixture.Evidence
	evidence.Report = report
	return evidence
}

// reissued returns the evidence of a fixture with its document changed and
// signed again by the certificate of the fixture.
func reissued(t *testing.T, fixture nitrotest.Fixture, change func(document *nitrotest.Document)) attest.Evidence {
	t.Helper()
	document := fixture.Document
	change(&document)
	return withReport(fixture, nitrotest.Sign(t, fixture.Chain.LeafKey, document.Payload()))
}

func readHex(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := hex.DecodeString(strings.Join(strings.Fields(string(data)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestAppraiseDocumentUnderTheEmulationRoot(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil {
		t.Fatalf("Appraise: %v (%#v)", err, claims.Links)
	}
	if claims.Rooted != attest.RootedEmulation || claims.KeyType != "AWS Nitro Enclaves" || claims.Debug {
		t.Fatalf("claims = %#v", claims)
	}
	if !reflect.DeepEqual(claims.Measurements, fixture.PCRs) || len(claims.Measurements) != 16 {
		t.Fatalf("measurements = %#v, want %#v", claims.Measurements, fixture.PCRs)
	}
	if claims.Measurements["PCR0"] != strings.Repeat("a0", 48) || claims.Measurements["PCR8"] != strings.Repeat("a8", 48) || claims.Measurements["PCR15"] != strings.Repeat("00", 48) {
		t.Fatalf("measurements = %#v", claims.Measurements)
	}
	if names := linkNames(claims); !reflect.DeepEqual(names, allLinks) {
		t.Fatalf("links = %v", names)
	}
	for _, link := range claims.Links {
		if link.Status != attest.StatusPass {
			t.Errorf("link %s = %q (%s)", link.Name, link.Status, link.Detail)
		}
	}
	if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, "test-only emulation root, which is not the AWS Nitro root") || !strings.Contains(detail, "the 4 certificates of its CA bundle") || !strings.Contains(detail, "the time of the document") {
		t.Fatalf("vendor-chain detail = %q", detail)
	}
	if detail := linkDetail(claims, "report-signature"); !strings.Contains(detail, "ES384") {
		t.Fatalf("report-signature detail = %q", detail)
	}
	if detail := linkDetail(claims, "appraisal-policy"); !strings.Contains(detail, "does not run in debug mode") {
		t.Fatalf("appraisal-policy detail = %q", detail)
	}
	want := map[string]string{
		"module-id": nitrotest.ModuleID,
		"digest":    "SHA384",
		"timestamp": fixture.Document.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
	}
	if !reflect.DeepEqual(claims.TCB, want) {
		t.Fatalf("TCB = %#v, want %#v", claims.TCB, want)
	}
	// The root, the three intermediates and the certificate of the document.
	if len(claims.Chain) != 5 || claims.Chain[0].Fingerprint != fingerprint(fixture.Chain.Root) || claims.Chain[4].Fingerprint != fingerprint(fixture.Chain.Leaf) {
		t.Fatalf("chain = %#v", claims.Chain)
	}
	if claims.Chain[1].Subject != fixture.Chain.Intermediates[0].Subject.String() || claims.Chain[3].Subject != fixture.Chain.Intermediates[2].Subject.String() {
		t.Fatalf("chain = %#v", claims.Chain)
	}

	// AWS documents the message with the COSE_Sign1 tag; the NSM leaves it out.
	tagged := withReport(fixture, append([]byte{0xd2}, fixture.Evidence.Report...))
	if claims, err := appraise(tagged, attest.Options{EmulationRoot: fixture.Root}); err != nil || !reflect.DeepEqual(claims.Measurements, fixture.PCRs) {
		t.Fatalf("tagged message: %v (%#v)", err, claims.Links)
	}
	// A chain without intermediates.
	direct := nitrotest.New(t, nitrotest.Options{Chain: nitrotest.NewChain(t, nitrotest.ChainOptions{Intermediates: -1})})
	if claims, err := appraise(direct.Evidence, attest.Options{EmulationRoot: direct.Root}); err != nil || len(claims.Chain) != 2 {
		t.Fatalf("chain without intermediates: %v (%#v)", err, claims.Links)
	}
}

func TestAppraiserNamesItsRegisters(t *testing.T) {
	appraiser := NewAppraiser()
	if appraiser.TEE() != "nitro" || !reflect.DeepEqual(appraiser.Registers(), []string{"PCR0", "PCR1", "PCR2", "PCR8"}) {
		t.Fatalf("TEE %q, registers %v", appraiser.TEE(), appraiser.Registers())
	}
}

func TestPinnedRootIsTheOneThatAWSPublishes(t *testing.T) {
	// "Verifying the root of trust" and "Validate a NitroTPM Attestation
	// Document" state this fingerprint of the root certificate.
	const published = "64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B"
	if want := strings.ToLower(strings.ReplaceAll(published, ":", "")); RootFingerprint != want {
		t.Fatalf("RootFingerprint = %s, want %s", RootFingerprint, want)
	}
	roots, err := pinnedRoots()
	if err != nil {
		t.Fatal(err)
	}
	root := roots[0]
	if fingerprint(root) != RootFingerprint || root.Subject.CommonName != "aws.nitro-enclaves" || !root.IsCA {
		t.Fatalf("pinned root = %s (%s)", root.Subject, fingerprint(root))
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		t.Fatalf("pinned root is not self-signed: %v", err)
	}
	if root.NotBefore.Year() != 2019 || root.NotAfter.Year() != 2049 {
		t.Fatalf("pinned root is valid from %s to %s", root.NotBefore, root.NotAfter)
	}
	// The file as it was downloaded.
	downloaded, err := os.ReadFile(filepath.Join("testdata", "aws-nitro-enclaves-root-g1.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(downloaded)
	if block == nil || !bytes.Equal(block.Bytes, root.Raw) {
		t.Fatal("the pinned root differs from testdata/aws-nitro-enclaves-root-g1.pem")
	}
}

func TestPinnedRootRejectsATestChain(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	for name, options := range map[string]attest.Options{
		"no option":           {},
		"unsigned is allowed": {AllowUnsigned: true, AllowDebug: true},
	} {
		claims, err := appraise(fixture.Evidence, options)
		expectFailure(t, claims, err, "vendor-chain")
		if claims.Rooted != attest.RootedUnsigned || len(claims.Chain) != 0 {
			t.Fatalf("%s: claims = %#v", name, claims)
		}
		if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, "AWS Nitro root pinned in this binary") || !strings.Contains(detail, "is not the trusted root") || !strings.Contains(detail, RootFingerprint) {
			t.Fatalf("%s: vendor-chain detail = %q", name, detail)
		}
	}
}

func TestAppraiseRejectsAnotherRoot(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	other := nitrotest.NewChain(t, nitrotest.ChainOptions{})
	publicKey, err := x509.MarshalPKIXPublicKey(&fixture.Chain.RootKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// A root with the name and the key of the trusted one, issued again.
	reissuedRoot := *fixture.Chain.Root
	reissuedRoot.SerialNumber = big.NewInt(7)
	second, err := x509.CreateCertificate(strings.NewReader(strings.Repeat("r", 512)), &reissuedRoot, &reissuedRoot, &fixture.Chain.RootKey.PublicKey, fixture.Chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string][]byte{
		"root of another chain":         other.RootPEM(),
		"an intermediate as the root":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Chain.Intermediates[0].Raw}),
		"the certificate of a document": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Chain.Leaf.Raw}),
		"the same key in another root":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second}),
		"not PEM":                       []byte("not a certificate"),
		"a public key":                  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}),
		"a damaged certificate":         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Chain.Root.Raw[:100]}),
		"data after the certificate":    append(fixture.Chain.RootPEM(), "trailing"...),
	} {
		claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: root})
		if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusFail {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "vendor-chain")
		if claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s: rooted = %q", name, claims.Rooted)
		}
	}
	// Several roots may be given; the chain needs one of them.
	both := append(other.RootPEM(), fixture.Root...)
	if claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: both}); err != nil || claims.Rooted != attest.RootedEmulation {
		t.Fatalf("two roots: %v (%#v)", err, claims.Links)
	}
}

func TestAppraiseRequiresTheCABundleInTheDocumentedOrder(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	other := nitrotest.NewChain(t, nitrotest.ChainOptions{})
	bundle := fixture.Chain.Bundle()
	root, first, second, third := bundle[0], bundle[1], bundle[2], bundle[3]
	for name, item := range map[string]struct {
		bundle [][]byte
		link   string
	}{
		"without the root":            {[][]byte{first, second, third}, "vendor-chain"},
		"root last":                   {[][]byte{first, second, third, root}, "vendor-chain"},
		"reversed":                    {[][]byte{third, second, first, root}, "vendor-chain"},
		"intermediates swapped":       {[][]byte{root, second, first, third}, "vendor-chain"},
		"last intermediates swapped":  {[][]byte{root, first, third, second}, "vendor-chain"},
		"without an intermediate":     {[][]byte{root, first, third}, "vendor-chain"},
		"without the last one":        {[][]byte{root, first, second}, "vendor-chain"},
		"root only":                   {[][]byte{root}, "vendor-chain"},
		"an intermediate twice":       {[][]byte{root, first, second, second, third}, "vendor-chain"},
		"the root twice":              {[][]byte{root, root, first, second, third}, "vendor-chain"},
		"a certificate too many":      {[][]byte{root, first, second, third, other.Intermediates[0].Raw}, "vendor-chain"},
		"bundle of another chain":     {other.Bundle(), "vendor-chain"},
		"an entry that is not X.509":  {[][]byte{root, first, []byte("certificate"), third}, "vendor-chain"},
		"the certificate in the list": {[][]byte{root, first, second, third, fixture.Chain.Leaf.Raw}, "vendor-chain"},
		"empty":                       {[][]byte{}, "report-format"},
		"an empty entry":              {[][]byte{root, first, {}, third}, "report-format"},
		"an entry of 1025 bytes":      {[][]byte{root, first, second, third, make([]byte, 1025)}, "report-format"},
	} {
		evidence := reissued(t, fixture, func(document *nitrotest.Document) { document.CABundle = item.bundle })
		claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true})
		if err == nil || linkStatus(claims, item.link) != attest.StatusFail {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, item.link)
		if claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s: rooted = %q", name, claims.Rooted)
		}
	}
	missing := reissued(t, fixture, func(document *nitrotest.Document) {
		document.Replace = map[string]nitrotest.Item{"cabundle": nil}
	})
	claims, err := appraise(missing, attest.Options{EmulationRoot: fixture.Root})
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `mandatory field "cabundle" is missing`) {
		t.Fatalf("error = %v", err)
	}
}

func TestAppraiseChecksTheCertificatesAtTheTimeOfTheDocument(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	chain := nitrotest.NewChain(t, nitrotest.ChainOptions{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)})
	for name, item := range map[string]struct {
		timestamp time.Time
		now       time.Time
		passes    bool
	}{
		"document within the certificate":             {now.Add(-90 * time.Minute), time.Time{}, true},
		"document at the first second":                {now.Add(-2 * time.Hour), time.Time{}, true},
		"document at the last second":                 {now.Add(-time.Hour), time.Time{}, true},
		"document after the certificate expired":      {now.Add(-time.Hour + time.Second), time.Time{}, false},
		"document before the certificate was valid":   {now.Add(-2*time.Hour - time.Second), time.Time{}, false},
		"document of today under an expired one":      {now, time.Time{}, false},
		"valid document, caller's time after expiry":  {now.Add(-90 * time.Minute), now, false},
		"valid document, caller's time before":        {now.Add(-90 * time.Minute), now.Add(-3 * time.Hour), false},
		"valid document, caller's time within":        {now.Add(-90 * time.Minute), now.Add(-100 * time.Minute), true},
		"expired at its own time, caller's within":    {now, now.Add(-90 * time.Minute), true},
		"caller's time after the intermediates ended": {now.Add(-90 * time.Minute), now.Add(48 * time.Hour), false},
		"caller's time after the root ended":          {now.Add(-90 * time.Minute), now.AddDate(31, 0, 0), false},
	} {
		fixture := nitrotest.New(t, nitrotest.Options{Chain: chain, Timestamp: item.timestamp})
		claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, Now: item.now})
		if item.passes {
			if err != nil || claims.Rooted != attest.RootedEmulation || len(claims.Measurements) != 16 {
				t.Fatalf("%s: %v (%#v)", name, err, claims.Links)
			}
			moment := "the time of the document"
			if !item.now.IsZero() {
				moment = "the time given by the caller"
			}
			if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, moment) {
				t.Fatalf("%s: vendor-chain detail = %q", name, detail)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: accepted (%#v)", name, claims.Links)
		}
		expectFailure(t, claims, err, "vendor-chain")
		if !strings.Contains(err.Error(), "expired or is not yet valid") || claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("%s: error = %v, rooted %q", name, err, claims.Rooted)
		}
	}
}

func TestAppraiseChecksTheCertificateOfTheDocument(t *testing.T) {
	template := func(change func(template *x509.Certificate)) *nitrotest.Chain {
		return nitrotest.NewChain(t, nitrotest.ChainOptions{Leaf: change})
	}
	for name, chain := range map[string]*nitrotest.Chain{
		"no key usage":              template(func(template *x509.Certificate) { template.KeyUsage = 0 }),
		"key usage without signing": template(func(template *x509.Certificate) { template.KeyUsage = x509.KeyUsageKeyEncipherment }),
		"a CA certificate": template(func(template *x509.Certificate) {
			template.IsCA = true
			template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
		}),
		"an unknown critical extension": template(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 55555, 1}, Critical: true, Value: []byte{0x05, 0x00}}}
		}),
	} {
		fixture := nitrotest.New(t, nitrotest.Options{Chain: chain})
		claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root})
		if err == nil {
			t.Fatalf("%s: accepted (%#v)", name, claims.Links)
		}
		expectFailure(t, claims, err, "vendor-chain")
	}

	// A certificate that the certificate of a document issued: its issuer
	// is not a CA.
	fixture := nitrotest.New(t, nitrotest.Options{})
	key := nitrotest.GenerateKey(t)
	child := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "issued by the certificate of a document"},
		NotBefore:             fixture.Chain.Leaf.NotBefore,
		NotAfter:              fixture.Chain.Leaf.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(strings.NewReader(strings.Repeat("c", 512)), child, fixture.Chain.Leaf, &key.PublicKey, fixture.Chain.LeafKey)
	if err != nil {
		t.Fatal(err)
	}
	document := fixture.Document
	document.Certificate = der
	document.CABundle = append(fixture.Chain.Bundle(), fixture.Chain.Leaf.Raw)
	claims, err := appraise(withReport(fixture, nitrotest.Sign(t, key, document.Payload())), attest.Options{EmulationRoot: fixture.Root})
	expectFailure(t, claims, err, "vendor-chain")

	// An intermediate whose path length does not allow the ones below it.
	deep := nitrotest.NewChain(t, nitrotest.ChainOptions{Intermediates: 3})
	extraKey := nitrotest.GenerateKey(t)
	extra := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "below the path length"},
		NotBefore:             deep.Leaf.NotBefore,
		NotAfter:              deep.Leaf.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	extraDER, err := x509.CreateCertificate(strings.NewReader(strings.Repeat("d", 512)), extra, deep.Intermediates[2], &extraKey.PublicKey, deep.IssuerKey)
	if err != nil {
		t.Fatal(err)
	}
	extraCertificate, err := x509.ParseCertificate(extraDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := nitrotest.GenerateKey(t)
	leaf := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "document below the path length"},
		NotBefore:             deep.Leaf.NotBefore,
		NotAfter:              deep.Leaf.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(strings.NewReader(strings.Repeat("e", 512)), leaf, extraCertificate, &leafKey.PublicKey, extraKey)
	if err != nil {
		t.Fatal(err)
	}
	longer := nitrotest.New(t, nitrotest.Options{Chain: deep})
	document = longer.Document
	document.Certificate = leafDER
	document.CABundle = append(deep.Bundle(), extraDER)
	claims, err = appraise(withReport(longer, nitrotest.Sign(t, leafKey, document.Payload())), attest.Options{EmulationRoot: longer.Root})
	expectFailure(t, claims, err, "vendor-chain")
	if !strings.Contains(err.Error(), "too many intermediates") {
		t.Fatalf("error = %v", err)
	}
}

func TestAppraiseRejectsADocumentThatItsCertificateDidNotSign(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true}
	payload := fixture.Document.Payload()
	parts, err := decodeArray(fixture.Evidence.Report)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := decodeBytes(parts[3])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fixture.Evidence.Report, nitrotest.Message(nitrotest.ProtectedES384, payload, signature)) {
		t.Fatal("the fixture document is not [protected, {}, payload, signature]")
	}
	flipped := func(data []byte, index int) []byte {
		changed := append([]byte(nil), data...)
		changed[index] ^= 0x01
		return changed
	}
	otherPayload := fixture.Document
	otherPayload.PCRs = nitrotest.EnclavePCRs()
	otherPayload.PCRs[0] = bytes.Repeat([]byte{0xee}, 48)
	otherKey := nitrotest.GenerateKey(t)
	for name, report := range map[string][]byte{
		"another PCR0 under the signature":     nitrotest.Message(nitrotest.ProtectedES384, otherPayload.Payload(), signature),
		"signed by another key":                nitrotest.Sign(t, otherKey, payload),
		"signed by the root key":               nitrotest.Sign(t, fixture.Chain.RootKey, payload),
		"signed by the key of an intermediate": nitrotest.Sign(t, fixture.Chain.IssuerKey, payload),
		"first signature byte changed":         nitrotest.Message(nitrotest.ProtectedES384, payload, flipped(signature, 0)),
		"last signature byte changed":          nitrotest.Message(nitrotest.ProtectedES384, payload, flipped(signature, 95)),
		"signature of zeros":                   nitrotest.Message(nitrotest.ProtectedES384, payload, make([]byte, 96)),
		"signature of 64 zero bytes":           nitrotest.Message(nitrotest.ProtectedES384, payload, make([]byte, 64)),
		"empty signature":                      nitrotest.Message(nitrotest.ProtectedES384, payload, nil),
		"signature cut short":                  nitrotest.Message(nitrotest.ProtectedES384, payload, signature[:95]),
		"signature with a byte more":           nitrotest.Message(nitrotest.ProtectedES384, payload, append(append([]byte(nil), signature...), 0)),
		"r and s swapped":                      nitrotest.Message(nitrotest.ProtectedES384, payload, append(append([]byte(nil), signature[48:]...), signature[:48]...)),
		"signed over another protected header": nitrotest.Message(nitrotest.ProtectedES384, payload, nitrotest.Signature(t, fixture.Chain.LeafKey, []byte{0xa1, 0x01, 0x26}, payload)),
		"signed with external data":            nitrotest.Message(nitrotest.ProtectedES384, payload, nitrotest.Signature(t, fixture.Chain.LeafKey, nitrotest.ProtectedES384, append([]byte{0}, payload...))),
	} {
		claims, err := appraise(withReport(fixture, report), options)
		if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusPass {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "report-signature")
		if claims.Rooted != attest.RootedUnsigned || len(claims.Chain) != 0 {
			t.Fatalf("%s: claims = %#v", name, claims)
		}
	}
	// The signature that the fixture helper makes by hand is the one that
	// go-cose makes.
	byHand := nitrotest.Message(nitrotest.ProtectedES384, payload, nitrotest.Signature(t, fixture.Chain.LeafKey, nitrotest.ProtectedES384, payload))
	if claims, err := appraise(withReport(fixture, byHand), options); err != nil {
		t.Fatalf("signature by hand: %v (%#v)", err, claims.Links)
	}

	// A certificate with a key that ES384 does not use: a P-256 key, with a
	// signature that verifies under it.
	small, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weak := nitrotest.NewChain(t, nitrotest.ChainOptions{LeafKey: small})
	document := fixture.Document
	document.Certificate, document.CABundle = weak.Leaf.Raw, weak.Bundle()
	weakPayload := document.Payload()
	report := nitrotest.Message(nitrotest.ProtectedES384, weakPayload, nitrotest.Signature(t, small, nitrotest.ProtectedES384, weakPayload))
	claims, err := appraise(withReport(fixture, report), attest.Options{EmulationRoot: weak.RootPEM()})
	expectFailure(t, claims, err, "report-signature")
	if !strings.Contains(err.Error(), "does not hold an ECDSA P-384 key") {
		t.Fatalf("error = %v", err)
	}
}

func TestAppraiseRejectsOtherCOSEHeaders(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	payload := fixture.Document.Payload()
	sign := func(protected []byte) []byte {
		return nitrotest.Signature(t, fixture.Chain.LeafKey, protected, payload)
	}
	message := func(protected []byte) []byte {
		return nitrotest.Message(protected, payload, sign(protected))
	}
	array := func(items ...nitrotest.Item) []byte {
		return nitrotest.Array(items...)
	}
	signature := sign(nitrotest.ProtectedES384)
	for name, report := range map[string][]byte{
		"ES256":                         message([]byte{0xa1, 0x01, 0x26}),
		"ES512":                         message([]byte{0xa1, 0x01, 0x38, 0x23}),
		"algorithm -1 with a signature": message(nitrotest.ProtectedEmulator),
		"algorithm as text":             message(nitrotest.Map(nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Text("ES384")})),
		"no algorithm":                  message(nitrotest.Map()),
		"another header only":           message(nitrotest.Map(nitrotest.Pair{Key: nitrotest.Uint(4), Value: nitrotest.Bytes([]byte("kid"))})),
		"a header besides the algorithm": message(nitrotest.Map(
			nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Int(-35)},
			nitrotest.Pair{Key: nitrotest.Uint(4), Value: nitrotest.Bytes([]byte("kid"))})),
		"algorithm stated twice": message(nitrotest.Map(
			nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Int(-35)},
			nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Int(-35)})),
		"text label":                   message(nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("alg"), Value: nitrotest.Int(-35)})),
		"empty protected header":       message(nil),
		"protected header as a map":    array(nitrotest.Map(nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Int(-35)}), nitrotest.Map(), nitrotest.Bytes(payload), nitrotest.Bytes(signature)),
		"unprotected header with data": array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(nitrotest.Pair{Key: nitrotest.Uint(4), Value: nitrotest.Bytes([]byte("kid"))}), nitrotest.Bytes(payload), nitrotest.Bytes(signature)),
		"unprotected header as bytes":  array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Bytes(nil), nitrotest.Bytes(payload), nitrotest.Bytes(signature)),
		"unprotected header as array":  array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Array(), nitrotest.Bytes(payload), nitrotest.Bytes(signature)),
		"three parts":                  array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(), nitrotest.Bytes(payload)),
		"five parts":                   array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(), nitrotest.Bytes(payload), nitrotest.Bytes(signature), nitrotest.Bytes(nil)),
		"payload as a map":             array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(), payload, nitrotest.Bytes(signature)),
		"null payload":                 array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(), nitrotest.Null, nitrotest.Bytes(signature)),
		"empty payload":                nitrotest.Message(nitrotest.ProtectedES384, nil, signature),
		"signature as text":            array(nitrotest.Bytes(nitrotest.ProtectedES384), nitrotest.Map(), nitrotest.Bytes(payload), nitrotest.Text("signature")),
		"tag 19":                       append([]byte{0xd3}, fixture.Evidence.Report...),
		"tag 18 twice":                 append([]byte{0xd2, 0xd2}, fixture.Evidence.Report...),
		"tag 18 in two bytes":          append([]byte{0xd8, 0x12}, fixture.Evidence.Report...),
		"a byte after the message":     append(append([]byte(nil), fixture.Evidence.Report...), 0x00),
		"the message twice":            append(append([]byte(nil), fixture.Evidence.Report...), fixture.Evidence.Report...),
		"the message in a byte string": nitrotest.Bytes(fixture.Evidence.Report),
		"the payload alone":            payload,
		"only the tag":                 {0xd2},
	} {
		claims, err := appraise(withReport(fixture, report), attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true})
		if err == nil || linkStatus(claims, "report-format") != attest.StatusFail {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "report-format")
	}
}

func TestAppraiseChecksTheSyntaxOfTheFields(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	pcrs := func(pairs ...nitrotest.Pair) nitrotest.Item {
		return nitrotest.Map(pairs...)
	}
	register := nitrotest.Bytes(bytes.Repeat([]byte{0x11}, 48))
	many := make([]nitrotest.Pair, 0, 33)
	for index := uint64(0); index < 33; index++ {
		many = append(many, nitrotest.Pair{Key: nitrotest.Uint(index % 32), Value: register})
	}
	replace := func(name string, item nitrotest.Item) func(document *nitrotest.Document) {
		return func(document *nitrotest.Document) { document.Replace = map[string]nitrotest.Item{name: item} }
	}
	extra := func(name string, item nitrotest.Item) func(document *nitrotest.Document) {
		return func(document *nitrotest.Document) {
			document.Extra = []nitrotest.Field{{Name: name, Value: item}}
		}
	}
	for name, item := range map[string]struct {
		change func(document *nitrotest.Document)
		want   string
	}{
		"no module_id":                  {replace("module_id", nil), `mandatory field "module_id" is missing`},
		"no digest":                     {replace("digest", nil), `mandatory field "digest" is missing`},
		"no timestamp":                  {replace("timestamp", nil), `mandatory field "timestamp" is missing`},
		"no pcrs":                       {replace("pcrs", nil), `mandatory field "pcrs" is missing`},
		"no certificate":                {replace("certificate", nil), `mandatory field "certificate" is missing`},
		"null module_id":                {replace("module_id", nitrotest.Null), "module_id must be a text string, got null"},
		"null digest":                   {replace("digest", nitrotest.Null), "digest must be a text string, got null"},
		"null timestamp":                {replace("timestamp", nitrotest.Null), "timestamp must be an unsigned integer, got null"},
		"null pcrs":                     {replace("pcrs", nitrotest.Null), "pcrs must be a map, got null"},
		"null certificate":              {replace("certificate", nitrotest.Null), "certificate must be a byte string, got null"},
		"null cabundle":                 {replace("cabundle", nitrotest.Null), "cabundle must be an array, got null"},
		"empty module_id":               {replace("module_id", nitrotest.Text("")), "module_id is empty"},
		"module_id as bytes":            {replace("module_id", nitrotest.Bytes([]byte("i-1"))), "module_id must be a text string"},
		"digest SHA256":                 {replace("digest", nitrotest.Text("SHA256")), `digest "SHA256" is not SHA384`},
		"digest SHA512":                 {replace("digest", nitrotest.Text("SHA512")), `digest "SHA512" is not SHA384`},
		"digest in lower case":          {replace("digest", nitrotest.Text("sha384")), `digest "sha384" is not SHA384`},
		"digest as a number":            {replace("digest", nitrotest.Uint(384)), "digest must be a text string"},
		"timestamp zero":                {replace("timestamp", nitrotest.Uint(0)), "timestamp 0 is not a time"},
		"negative timestamp":            {replace("timestamp", nitrotest.Int(-1)), "timestamp must be an unsigned integer"},
		"timestamp as text":             {replace("timestamp", nitrotest.Text("now")), "timestamp must be an unsigned integer"},
		"timestamp beyond any date":     {replace("timestamp", nitrotest.Uint(1<<62)), "is not a time"},
		"pcrs as an array":              {replace("pcrs", nitrotest.Array(register)), "pcrs must be a map"},
		"no register":                   {replace("pcrs", pcrs()), "pcrs must hold between 1 and 32 registers, got 0"},
		"register 32":                   {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(32), Value: register})), "pcrs has a register 32"},
		"register -1":                   {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Int(-1), Value: register})), "pcrs has a register -1"},
		"register named by text":        {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Text("0"), Value: register})), "pcrs"},
		"a register twice":              {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(0), Value: register}, nitrotest.Pair{Key: nitrotest.Uint(0), Value: register})), "pcrs"},
		"33 registers":                  {replace("pcrs", pcrs(many...)), "pcrs"},
		"a register of 32 bytes":        {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(0), Value: nitrotest.Bytes(make([]byte, 32))})), "PCR0 is 32 bytes; a SHA384 register is 48"},
		"a register of 64 bytes":        {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Bytes(make([]byte, 64))})), "PCR1 is 64 bytes; a SHA384 register is 48"},
		"an empty register":             {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(2), Value: nitrotest.Bytes(nil)})), "PCR2 is 0 bytes"},
		"a register as text":            {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(3), Value: nitrotest.Text(strings.Repeat("0", 48))})), "PCR3 must be a byte string"},
		"a null register":               {replace("pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(4), Value: nitrotest.Null})), "PCR4 must be a byte string, got null"},
		"empty certificate":             {replace("certificate", nitrotest.Bytes(nil)), "certificate must be between 1 and 1024 bytes, got 0"},
		"certificate of 1025 bytes":     {replace("certificate", nitrotest.Bytes(make([]byte, 1025))), "certificate must be between 1 and 1024 bytes, got 1025"},
		"certificate as text":           {replace("certificate", nitrotest.Text("certificate")), "certificate must be a byte string"},
		"cabundle as bytes":             {replace("cabundle", nitrotest.Bytes(fixture.Chain.Root.Raw)), "cabundle must be an array"},
		"cabundle entry as text":        {replace("cabundle", nitrotest.Array(nitrotest.Text("root"))), "cabundle entry 0 must be a byte string"},
		"null cabundle entry":           {replace("cabundle", nitrotest.Array(nitrotest.Null)), "cabundle entry 0 must be a byte string, got null"},
		"empty public_key":              {replace("public_key", nitrotest.Bytes(nil)), "public_key must be between 1 and 1024 bytes, got 0"},
		"public_key of 1025 bytes":      {replace("public_key", nitrotest.Bytes(make([]byte, 1025))), "public_key must be between 1 and 1024 bytes, got 1025"},
		"public_key as text":            {replace("public_key", nitrotest.Text("key")), "public_key must be a byte string"},
		"user_data of 1025 bytes":       {replace("user_data", nitrotest.Bytes(make([]byte, 1025))), "user_data must be between 0 and 1024 bytes, got 1025"},
		"user_data as a map":            {replace("user_data", nitrotest.Map()), "user_data must be a byte string"},
		"nonce of 1025 bytes":           {replace("nonce", nitrotest.Bytes(make([]byte, 1025))), "nonce must be between 0 and 1024 bytes, got 1025"},
		"nonce as a number":             {replace("nonce", nitrotest.Uint(7)), "nonce must be a byte string"},
		"an unknown field":              {extra("pcr_policy", nitrotest.Uint(1)), `unexpected field "pcr_policy"`},
		"a field twice":                 {extra("digest", nitrotest.Text("SHA384")), "attestation document"},
		"the PCRs of NitroTPM":          {extra("nitrotpm_pcrs", pcrs(nitrotest.Pair{Key: nitrotest.Uint(0), Value: register})), `field "nitrotpm_pcrs" makes this a document of NitroTPM (nitrotpm evidence)`},
		"a field named by a number":     {func(document *nitrotest.Document) { document.PCRField = "" }, "attestation document"},
		"only the PCRs of NitroTPM":     {func(document *nitrotest.Document) { document.PCRField = nitrotest.NitroTPMPCRField }, `field "nitrotpm_pcrs" makes this a document of NitroTPM (nitrotpm evidence)`},
		"a tagged timestamp":            {replace("timestamp", append(nitrotest.Item{0xc1}, nitrotest.Uint(1700000000)...)), "attestation document"},
		"a float timestamp":             {replace("timestamp", nitrotest.Item{0xfb, 0x41, 0xd9, 0x54, 0xfc, 0x40, 0x00, 0x00, 0x00}), "timestamp must be an unsigned integer"},
		"an indefinite byte string":     {replace("module_id", nitrotest.Item{0x7f, 0x61, 0x69, 0xff}), "attestation document"},
		"an indefinite array":           {replace("cabundle", append(append(nitrotest.Item{0x9f}, nitrotest.Bytes(fixture.Chain.Root.Raw)...), 0xff)), "attestation document"},
		"a module_id that is not UTF-8": {replace("module_id", nitrotest.Item{0x62, 0xff, 0xfe}), "attestation document"},
	} {
		evidence := reissued(t, fixture, item.change)
		claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true})
		if err == nil || linkStatus(claims, "report-format") != attest.StatusFail {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "report-format")
		if !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}

	// What the syntax allows: optional fields that are null or left out,
	// user_data and nonce of 1024 bytes, and a single register.
	for name, change := range map[string]func(document *nitrotest.Document){
		"null user_data":          func(document *nitrotest.Document) {},
		"no user_data field":      replace("user_data", nil),
		"empty user_data":         func(document *nitrotest.Document) { document.UserData = []byte{} },
		"user_data of 1024 bytes": func(document *nitrotest.Document) { document.UserData = make([]byte, 1024) },
	} {
		claims, err := appraise(reissued(t, fixture, change), attest.Options{EmulationRoot: fixture.Root})
		if err != nil || len(claims.Measurements) != 16 {
			t.Fatalf("%s: %v (%#v)", name, err, claims.Links)
		}
	}
	// A payload that is not a map of fields.
	for name, payload := range map[string][]byte{
		"an array":        nitrotest.Array(nitrotest.Text("module_id")),
		"a text":          nitrotest.Text("attestation"),
		"not CBOR":        []byte("\xff\xff\xff"),
		"two maps":        append(fixture.Document.Payload(), fixture.Document.Payload()...),
		"a map cut off":   fixture.Document.Payload()[:100],
		"numbered fields": nitrotest.Map(nitrotest.Pair{Key: nitrotest.Uint(1), Value: nitrotest.Text("module")}),
	} {
		claims, err := appraise(withReport(fixture, nitrotest.Sign(t, fixture.Chain.LeafKey, payload)), attest.Options{EmulationRoot: fixture.Root})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		expectFailure(t, claims, err, "report-format")
	}
}

func TestAppraiseRejectsDamagedAndForeignInput(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true}
	for name, report := range map[string][]byte{
		"empty":             {},
		"text":              []byte("this is not an attestation document"),
		"JSON":              []byte(`{"module_id":"i-1"}`),
		"zeros":             make([]byte, 4096),
		"0xff":              bytes.Repeat([]byte{0xff}, 4096),
		"a CBOR number":     {0x18, 0x2a},
		"an empty array":    {0x80},
		"a long array head": {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a long bytes head": {0x84, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"nested arrays":     bytes.Repeat([]byte{0x81}, 1000),
		"nested tags":       bytes.Repeat([]byte{0xd2}, 1000),
		"more than 64 KiB":  make([]byte, 1<<16+1),
		"an SEV-SNP report": make([]byte, 1184),
	} {
		claims, err := appraise(withReport(fixture, report), options)
		if err == nil || linkStatus(claims, "report-format") != attest.StatusFail {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "report-format")
	}

	other := fixture.Evidence
	other.TEE = "sev-snp"
	claims, err := appraise(other, options)
	expectFailure(t, claims, err, "report-format")
	if !strings.Contains(err.Error(), `received "sev-snp" evidence`) {
		t.Fatalf("error = %v", err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	claims, err = NewAppraiser().Appraise(cancelled, fixture.Evidence, options)
	if !errors.Is(err, context.Canceled) || len(claims.Measurements) != 0 || len(claims.Links) != 0 {
		t.Fatalf("cancelled context: err %v, claims %#v", err, claims)
	}
}

// Every truncation of a document fails as a format error, and none makes
// the CBOR library panic past the appraiser.
func TestAppraiseRejectsEveryTruncation(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true}
	unsigned := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	for name, report := range map[string][]byte{
		"signed":   fixture.Evidence.Report,
		"tagged":   append([]byte{0xd2}, fixture.Evidence.Report...),
		"unsigned": unsigned.Evidence.Report,
	} {
		for length := 0; length < len(report); length++ {
			claims, err := appraise(withReport(fixture, report[:length]), options)
			if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
				t.Fatalf("%s cut to %d of %d bytes: err %v, claims %#v", name, length, len(report), err, claims)
			}
			if linkStatus(claims, "report-format") != attest.StatusFail || len(claims.Links) != 1 {
				t.Fatalf("%s cut to %d of %d bytes: links %#v", name, length, len(report), claims.Links)
			}
		}
	}
}

// One changed bit anywhere in a signed document makes it fail: every byte of
// it is covered by the signature, by a certificate signature, or fixed by
// the format. The options that accept weaker evidence do not help it.
func TestAppraiseRejectsEveryChangedByte(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root, AllowUnsigned: true, AllowDebug: true}
	if _, err := appraise(fixture.Evidence, options); err != nil {
		t.Fatal(err)
	}
	report := fixture.Evidence.Report
	failed := map[string]int{}
	for index := range report {
		changed := append([]byte(nil), report...)
		changed[index] ^= 1 << (index % 8)
		claims, err := appraise(withReport(fixture, changed), options)
		if err == nil || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
			t.Fatalf("byte %d of %d changed from %02x to %02x: err %v, claims %#v", index, len(report), report[index], changed[index], err, claims)
		}
		names := linkNames(claims)
		last := names[len(names)-1]
		if linkStatus(claims, last) != attest.StatusFail {
			t.Fatalf("byte %d changed: links %#v", index, claims.Links)
		}
		failed[last]++
	}
	// The three places where a change can be caught are all reached, and
	// nothing gets as far as the claims of the document.
	if failed["report-format"] == 0 || failed["vendor-chain"] == 0 || failed["report-signature"] == 0 || len(failed) != 3 {
		t.Fatalf("failures by link = %v", failed)
	}
	t.Logf("%d bytes; failures by link: %v", len(report), failed)
}

// An unsigned document proves nothing, so a changed byte may still pass; it
// never becomes rooted, and the appraiser never panics.
func TestAppraiseNeverRootsAChangedUnsignedDocument(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	options := attest.Options{AllowUnsigned: true, AllowDebug: true}
	report := fixture.Evidence.Report
	passed := 0
	for index := range report {
		for bit := 0; bit < 8; bit++ {
			changed := append([]byte(nil), report...)
			changed[index] ^= 1 << bit
			claims, err := appraise(withReport(fixture, changed), options)
			if claims.Rooted != attest.RootedUnsigned || len(claims.Chain) != 0 {
				t.Fatalf("byte %d bit %d: claims = %#v", index, bit, claims)
			}
			if err != nil && len(claims.Measurements) != 0 {
				t.Fatalf("byte %d bit %d: measurements of rejected evidence", index, bit)
			}
			if err == nil {
				passed++
				if linkStatus(claims, "vendor-chain") != attest.StatusNotChecked || linkStatus(claims, "report-signature") != attest.StatusNotChecked {
					t.Fatalf("byte %d bit %d: links %#v", index, bit, claims.Links)
				}
			}
			// Without the option none of them passes.
			if claims, err := appraise(withReport(fixture, changed), attest.Options{AllowDebug: true}); err == nil {
				t.Fatalf("byte %d bit %d: accepted without AllowUnsigned: %#v", index, bit, claims.Links)
			}
		}
	}
	if passed == 0 {
		t.Fatal("no changed unsigned document passed: the sweep does not reach the unsigned path")
	}
}

func TestAppraiseChecksFreshness(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	options := attest.Options{EmulationRoot: fixture.Root}
	evidenceWith := func(change func(evidence *attest.Evidence)) attest.Evidence {
		evidence := fixture.Evidence
		change(&evidence)
		return evidence
	}
	for name, evidence := range map[string]attest.Evidence{
		"another nonce":    evidenceWith(func(evidence *attest.Evidence) { evidence.Nonce = bytes.Repeat([]byte{0x6f}, 32) }),
		"a longer nonce":   evidenceWith(func(evidence *attest.Evidence) { evidence.Nonce = bytes.Repeat([]byte{0x6e}, 33) }),
		"another key hash": evidenceWith(func(evidence *attest.Evidence) { evidence.KeyHash = bytes.Repeat([]byte{0x4c}, 32) }),
		"no key hash":      evidenceWith(func(evidence *attest.Evidence) { evidence.KeyHash = nil }),
		"other user data":  evidenceWith(func(evidence *attest.Evidence) { evidence.UserData = []byte("other") }),
		"no user data":     evidenceWith(func(evidence *attest.Evidence) { evidence.UserData = nil }),
		"a key hash of the wrong size": evidenceWith(func(evidence *attest.Evidence) {
			evidence.KeyHash = []byte{1, 2, 3}
		}),
	} {
		claims, err := appraise(evidence, options)
		if err == nil || linkStatus(claims, "report-signature") != attest.StatusPass {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "freshness")
	}

	binding := nitrotest.Binding(t, fixture.Request)
	for name, item := range map[string]struct {
		change func(document *nitrotest.Document)
		want   string
	}{
		"document without public_key": {func(document *nitrotest.Document) { document.PublicKey = nil }, "public_key of the document is not the key hash"},
		"document without nonce":      {func(document *nitrotest.Document) { document.Nonce = nil }, "nonce of the document does not bind"},
		"empty nonce":                 {func(document *nitrotest.Document) { document.Nonce = []byte{} }, "nonce of the document does not bind"},
		"the halves swapped": {func(document *nitrotest.Document) {
			document.PublicKey, document.Nonce = document.Nonce, document.PublicKey
		}, "public_key of the document is not the key hash"},
		"the binding in public_key": {func(document *nitrotest.Document) { document.PublicKey, document.Nonce = binding[:], nil }, "public_key of the document is not the key hash"},
		"the binding in nonce":      {func(document *nitrotest.Document) { document.Nonce = binding[:] }, "nonce of the document does not bind"},
		"the binding in user_data": {func(document *nitrotest.Document) {
			document.PublicKey, document.Nonce, document.UserData = nil, nil, binding[:]
		}, "public_key of the document is not the key hash"},
		"the nonce of the request itself": {func(document *nitrotest.Document) { document.Nonce = fixture.Request.Nonce }, "nonce of the document does not bind"},
		"a key hash cut short":            {func(document *nitrotest.Document) { document.PublicKey = binding[:31] }, "public_key of the document is not the key hash"},
		"a nonce with a byte more":        {func(document *nitrotest.Document) { document.Nonce = append(append([]byte(nil), binding[32:]...), 0) }, "nonce of the document does not bind"},
	} {
		claims, err := appraise(reissued(t, fixture, item.change), options)
		if err == nil || linkStatus(claims, "report-signature") != attest.StatusPass {
			t.Fatalf("%s: err %v, links %#v", name, err, claims.Links)
		}
		expectFailure(t, claims, err, "freshness")
		if !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v", name, err)
		}
	}

	// user_data in the document is allowed and binds nothing: the evidence
	// passes whatever it holds.
	for _, userData := range [][]byte{[]byte("whatever"), {}, fixture.Request.UserData} {
		claims, err := appraise(reissued(t, fixture, func(document *nitrotest.Document) { document.UserData = userData }), options)
		if err != nil {
			t.Fatalf("user_data %q: %v", userData, err)
		}
		if detail := linkDetail(claims, "freshness"); !strings.Contains(detail, "user_data in the document bind nothing") {
			t.Fatalf("freshness detail = %q", detail)
		}
	}
	// Evidence that binds no key hash expects 32 zero bytes in public_key.
	plain := nitrotest.New(t, nitrotest.Options{Request: attest.Request{Nonce: bytes.Repeat([]byte{0x01}, 16)}})
	if !bytes.Equal(plain.Document.PublicKey, make([]byte, 32)) {
		t.Fatalf("public_key = %x", plain.Document.PublicKey)
	}
	if _, err := appraise(plain.Evidence, attest.Options{EmulationRoot: plain.Root}); err != nil {
		t.Fatal(err)
	}
}

func TestAppraiseAppliesTheDebugPolicy(t *testing.T) {
	debug := nitrotest.New(t, nitrotest.Options{Debug: true})
	claims, err := appraise(debug.Evidence, attest.Options{EmulationRoot: debug.Root})
	expectFailure(t, claims, err, "appraisal-policy")
	if !claims.Debug || claims.Rooted != attest.RootedEmulation || !strings.Contains(err.Error(), "PCR0, PCR1, PCR2 are all zero: the enclave runs in debug mode") {
		t.Fatalf("debug without AllowDebug: %v, claims %#v", err, claims)
	}
	if claims.TCB["module-id"] != nitrotest.ModuleID {
		t.Fatalf("TCB = %#v", claims.TCB)
	}

	claims, err = appraise(debug.Evidence, attest.Options{EmulationRoot: debug.Root, AllowDebug: true})
	if err != nil || !claims.Debug || claims.Rooted != attest.RootedEmulation {
		t.Fatalf("debug with AllowDebug: %v, claims %#v", err, claims)
	}
	if claims.Measurements["PCR0"] != strings.Repeat("00", 48) || claims.Measurements["PCR3"] != strings.Repeat("a3", 48) || len(claims.Measurements) != 16 {
		t.Fatalf("measurements = %#v", claims.Measurements)
	}
	if detail := linkDetail(claims, "appraisal-policy"); !strings.Contains(detail, "debug mode, which was allowed by the caller") {
		t.Fatalf("appraisal-policy detail = %q", detail)
	}

	// One zero register among the three is debug mode as well.
	for index := 0; index < 3; index++ {
		partial := nitrotest.New(t, nitrotest.Options{PCRs: map[int][]byte{index: make([]byte, 48)}})
		claims, err := appraise(partial.Evidence, attest.Options{EmulationRoot: partial.Root})
		expectFailure(t, claims, err, "appraisal-policy")
		if !claims.Debug {
			t.Fatalf("PCR%d zero: claims = %#v", index, claims)
		}
		if claims, err := appraise(partial.Evidence, attest.Options{EmulationRoot: partial.Root, AllowDebug: true}); err != nil || !claims.Debug {
			t.Fatalf("PCR%d zero with AllowDebug: %v", index, err)
		}
	}
	// Other registers are zero in every enclave.
	normal := nitrotest.New(t, nitrotest.Options{PCRs: map[int][]byte{3: make([]byte, 48), 4: make([]byte, 48), 8: make([]byte, 48)}})
	if claims, err := appraise(normal.Evidence, attest.Options{EmulationRoot: normal.Root}); err != nil || claims.Debug {
		t.Fatalf("PCR3, PCR4 and PCR8 zero: %v, debug %v", err, claims.Debug)
	}

	// A document that leaves out one of the three cannot be told apart.
	fixture := nitrotest.New(t, nitrotest.Options{})
	for _, options := range []attest.Options{{EmulationRoot: fixture.Root}, {EmulationRoot: fixture.Root, AllowDebug: true}} {
		evidence := reissued(t, fixture, func(document *nitrotest.Document) {
			document.PCRs = nitrotest.EnclavePCRs()
			delete(document.PCRs, 1)
		})
		claims, err := appraise(evidence, options)
		expectFailure(t, claims, err, "appraisal-policy")
		if !strings.Contains(err.Error(), "does not report PCR1") {
			t.Fatalf("error = %v", err)
		}
	}
}

func TestAppraiseCannotHonourAMinimumTCB(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	claims, err := appraise(fixture.Evidence, attest.Options{EmulationRoot: fixture.Root, MinimumTCB: "0x0000000000000001"})
	expectFailure(t, claims, err, "appraisal-policy")
	if !strings.Contains(err.Error(), "--min-tcb") || !strings.Contains(err.Error(), "Nitro Enclaves") || claims.Rooted != attest.RootedEmulation {
		t.Fatalf("error = %v, rooted %q", err, claims.Rooted)
	}
}

// What counts as the unsigned document of the emulator, and what does not.
func TestAppraiseAcceptsOnlyTheUnsignedDocumentOfTheEmulator(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	signed := nitrotest.New(t, nitrotest.Options{})

	// QEMU's document, byte for byte: algorithm -1, 64 zero bytes as the
	// certificate, as the one CA bundle entry and as the signature.
	zero := make([]byte, 64)
	template := fixture.Document
	template.Certificate, template.CABundle = zero, [][]byte{zero}
	if want := nitrotest.Message([]byte{0xa1, 0x01, 0x20}, template.Payload(), zero); !bytes.Equal(fixture.Evidence.Report, want) {
		t.Fatal("the unsigned fixture is not the document of the emulator")
	}

	claims, err := appraise(fixture.Evidence, attest.Options{})
	expectFailure(t, claims, err, "vendor-chain")
	if !strings.Contains(err.Error(), "the document is not signed") || !strings.Contains(err.Error(), "--allow-unsigned") || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("without AllowUnsigned: %v", err)
	}
	// A root does not make it signed.
	claims, err = appraise(fixture.Evidence, attest.Options{EmulationRoot: signed.Root})
	expectFailure(t, claims, err, "vendor-chain")

	for name, options := range map[string]attest.Options{
		"allowed":                    {AllowUnsigned: true},
		"allowed, with a root given": {AllowUnsigned: true, EmulationRoot: signed.Root},
		"allowed, with a time given": {AllowUnsigned: true, Now: time.Now().AddDate(40, 0, 0)},
	} {
		claims, err := appraise(fixture.Evidence, options)
		if err != nil {
			t.Fatalf("%s: %v (%#v)", name, err, claims.Links)
		}
		if claims.Rooted != attest.RootedUnsigned || len(claims.Chain) != 0 || claims.Debug || claims.KeyType != "AWS Nitro Enclaves" {
			t.Fatalf("%s: claims = %#v", name, claims)
		}
		if names := linkNames(claims); !reflect.DeepEqual(names, allLinks) {
			t.Fatalf("%s: links = %v", name, names)
		}
		if linkStatus(claims, "vendor-chain") != attest.StatusNotChecked || linkStatus(claims, "report-signature") != attest.StatusNotChecked ||
			linkStatus(claims, "freshness") != attest.StatusPass || linkStatus(claims, "appraisal-policy") != attest.StatusPass {
			t.Fatalf("%s: links = %#v", name, claims.Links)
		}
		for _, link := range []string{"vendor-chain", "report-signature"} {
			if detail := linkDetail(claims, link); !strings.Contains(detail, "the document is not signed") {
				t.Fatalf("%s: %s detail = %q", name, link, detail)
			}
		}
		if !reflect.DeepEqual(claims.Measurements, fixture.PCRs) {
			t.Fatalf("%s: measurements = %#v", name, claims.Measurements)
		}
	}

	// Format, freshness and policy are still checked.
	other := fixture.Evidence
	other.Nonce = bytes.Repeat([]byte{0x70}, 32)
	claims, err = appraise(other, attest.Options{AllowUnsigned: true})
	expectFailure(t, claims, err, "freshness")
	debug := nitrotest.New(t, nitrotest.Options{Unsigned: true, Debug: true})
	claims, err = appraise(debug.Evidence, attest.Options{AllowUnsigned: true})
	expectFailure(t, claims, err, "appraisal-policy")
	if claims, err := appraise(debug.Evidence, attest.Options{AllowUnsigned: true, AllowDebug: true}); err != nil || !claims.Debug || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("unsigned debug document: %v", err)
	}
	claims, err = appraise(fixture.Evidence, attest.Options{AllowUnsigned: true, MinimumTCB: "1"})
	expectFailure(t, claims, err, "appraisal-policy")
	badDigest := fixture.Document
	badDigest.Digest = "SHA256"
	claims, err = appraise(withReport(fixture, badDigest.Emulator()), attest.Options{AllowUnsigned: true})
	expectFailure(t, claims, err, "report-format")

	// Everything else claims a signature or a chain, and AllowUnsigned does
	// not excuse it.
	payload := template.Payload()
	signedPayload := signed.Document.Payload()
	parts, err := decodeArray(signed.Evidence.Report)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := decodeBytes(parts[3])
	if err != nil {
		t.Fatal(err)
	}
	with := func(change func(document *nitrotest.Document)) []byte {
		document := template
		change(&document)
		return document.Payload()
	}
	for name, item := range map[string]struct {
		report []byte
		link   string
	}{
		"ES384 stated over the unsigned payload":       {nitrotest.Message(nitrotest.ProtectedES384, payload, zero), "vendor-chain"},
		"ES384 with a signature of 96 zero bytes":      {nitrotest.Message(nitrotest.ProtectedES384, payload, make([]byte, 96)), "vendor-chain"},
		"algorithm -1, signature of 96 zero bytes":     {nitrotest.Message(nitrotest.ProtectedEmulator, payload, make([]byte, 96)), "report-format"},
		"algorithm -1, signature of 63 zero bytes":     {nitrotest.Message(nitrotest.ProtectedEmulator, payload, make([]byte, 63)), "report-format"},
		"algorithm -1, empty signature":                {nitrotest.Message(nitrotest.ProtectedEmulator, payload, nil), "report-format"},
		"algorithm -1, signature with one bit set":     {nitrotest.Message(nitrotest.ProtectedEmulator, payload, append(make([]byte, 63), 1)), "report-format"},
		"algorithm -1 with a real signature":           {nitrotest.Message(nitrotest.ProtectedEmulator, payload, signature), "report-format"},
		"algorithm -2":                                 {nitrotest.Message([]byte{0xa1, 0x01, 0x21}, payload, zero), "report-format"},
		"algorithm 0":                                  {nitrotest.Message([]byte{0xa1, 0x01, 0x00}, payload, zero), "report-format"},
		"certificate of 63 zero bytes":                 {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.Certificate = make([]byte, 63) }), zero), "report-format"},
		"certificate with one bit set":                 {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.Certificate = append(make([]byte, 63), 1) }), zero), "report-format"},
		"two zero entries in the CA bundle":            {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.CABundle = [][]byte{zero, zero} }), zero), "report-format"},
		"CA bundle entry of 65 zero bytes":             {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.CABundle = [][]byte{make([]byte, 65)} }), zero), "report-format"},
		"a real CA bundle under a zero certificate":    {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.CABundle = signed.Chain.Bundle() }), zero), "report-format"},
		"a real certificate over a zero CA bundle":     {nitrotest.Message(nitrotest.ProtectedEmulator, with(func(document *nitrotest.Document) { document.Certificate = signed.Chain.Leaf.Raw }), zero), "report-format"},
		"a signed document with algorithm -1":          {nitrotest.Message(nitrotest.ProtectedEmulator, signedPayload, signature), "report-format"},
		"a signed document with algorithm -1, no sig":  {nitrotest.Message(nitrotest.ProtectedEmulator, signedPayload, zero), "report-format"},
		"a signed document with a zero signature":      {nitrotest.Message(nitrotest.ProtectedES384, signedPayload, make([]byte, 96)), "report-signature"},
		"a signed document with 64 zero bytes for one": {nitrotest.Message(nitrotest.ProtectedES384, signedPayload, zero), "report-signature"},
		"a signed document without a signature":        {nitrotest.Message(nitrotest.ProtectedES384, signedPayload, nil), "report-signature"},
	} {
		evidence := withReport(signed, item.report)
		for _, options := range []attest.Options{
			{AllowUnsigned: true, AllowDebug: true, EmulationRoot: signed.Root},
			{AllowUnsigned: true, AllowDebug: true},
		} {
			claims, err := appraise(evidence, options)
			if err == nil {
				t.Fatalf("%s: accepted with links %#v", name, claims.Links)
			}
			if claims.Rooted != attest.RootedUnsigned || len(claims.Measurements) != 0 {
				t.Fatalf("%s: claims = %#v", name, claims)
			}
			if len(options.EmulationRoot) != 0 {
				expectFailure(t, claims, err, item.link)
			}
		}
	}
}

// The documents of real enclaves in testdata verify under the pinned root.
// They bind the values of whoever requested them, so appraisal ends at the
// freshness link.
func TestAppraiseDocumentsOfRealEnclavesUnderThePinnedRoot(t *testing.T) {
	for name, item := range map[string]struct {
		file      string
		timestamp time.Time
		module    string
		debug     bool
		pcr0      string
	}{
		"enclave": {
			file:      "enclave-attestation-document.hex",
			timestamp: time.Date(2022, 10, 13, 8, 58, 2, 136e6, time.UTC),
			module:    "i-020b6af9246d90e92-enc0183d09086c24190",
			pcr0:      "f4d48b81a460c991",
		},
		"enclave in debug mode": {
			file:      "enclave-attestation-document-debug.hex",
			timestamp: time.Date(2022, 10, 12, 13, 50, 6, 81e6, time.UTC),
			module:    "i-03ad7cdb817437eeb-enc0183cc7569b3f6e1",
			debug:     true,
			pcr0:      "0000000000000000",
		},
	} {
		report := readHex(t, item.file)
		document, err := parse(report, "pcrs")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if document.moduleID != item.module || !document.timestamp.Equal(item.timestamp) || document.digest != "SHA384" {
			t.Fatalf("%s: module %q at %s", name, document.moduleID, document.timestamp)
		}
		if len(document.pcrs) != 16 || !strings.HasPrefix(hex.EncodeToString(document.pcrs[0]), item.pcr0) || document.unsigned() {
			t.Fatalf("%s: PCRs = %x", name, document.pcrs)
		}
		if len(document.bundle) != 4 || document.algorithm != -35 || len(document.signature) != 96 {
			t.Fatalf("%s: %d bundle entries, algorithm %d", name, len(document.bundle), document.algorithm)
		}
		roots, err := pinnedRoots()
		if err != nil {
			t.Fatal(err)
		}
		chain, err := document.chain(roots, document.timestamp)
		if err != nil {
			t.Fatalf("%s: chain: %v", name, err)
		}
		if err := document.verify(chain[0]); err != nil {
			t.Fatalf("%s: signature: %v", name, err)
		}
		leaf := chain[0]
		if document.timestamp.Before(leaf.NotBefore) || document.timestamp.After(leaf.NotAfter) || leaf.NotAfter.Sub(leaf.NotBefore) > 4*time.Hour {
			t.Fatalf("%s: certificate of the document is valid from %s to %s", name, leaf.NotBefore, leaf.NotAfter)
		}

		evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: TEE, Nonce: bytes.Repeat([]byte{1}, 32), Report: report}
		for moment, options := range map[string]attest.Options{
			"the time of the document":     {},
			"the time given by the caller": {Now: leaf.NotBefore.Add(time.Hour)},
		} {
			options.AllowDebug = true
			claims, err := appraise(evidence, options)
			if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusPass || linkStatus(claims, "report-signature") != attest.StatusPass {
				t.Fatalf("%s at %s: err %v, links %#v", name, moment, err, claims.Links)
			}
			expectFailure(t, claims, err, "freshness")
			if claims.Rooted != attest.RootedHardware || len(claims.Chain) != 5 || claims.Chain[0].Fingerprint != RootFingerprint {
				t.Fatalf("%s at %s: rooted %q, chain %#v", name, moment, claims.Rooted, claims.Chain)
			}
			if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, "AWS Nitro root pinned in this binary") || !strings.Contains(detail, moment) {
				t.Fatalf("%s at %s: vendor-chain detail = %q", name, moment, detail)
			}
		}

		// Outside the three hours of its certificate, under another root, or
		// with a byte changed, the document does not verify.
		for reason, options := range map[string]attest.Options{
			"a second after the certificate expired": {Now: leaf.NotAfter.Add(time.Second)},
			"a second before it was valid":           {Now: leaf.NotBefore.Add(-time.Second)},
			"today":                                  {Now: time.Now()},
			"a test root":                            {EmulationRoot: nitrotest.NewChain(t, nitrotest.ChainOptions{}).RootPEM()},
		} {
			options.AllowUnsigned, options.AllowDebug = true, true
			claims, err := appraise(evidence, options)
			if err == nil {
				t.Fatalf("%s, %s: accepted", name, reason)
			}
			expectFailure(t, claims, err, "vendor-chain")
			if claims.Rooted != attest.RootedUnsigned {
				t.Fatalf("%s, %s: rooted %q", name, reason, claims.Rooted)
			}
		}
		for _, index := range []int{20, 100, 700, len(report) - 2000, len(report) - 150, len(report) - 1} {
			changed := append([]byte(nil), report...)
			changed[index] ^= 0x04
			claims, err := appraise(attest.Evidence{Version: attest.EvidenceVersion, TEE: TEE, Nonce: bytes.Repeat([]byte{1}, 32), Report: changed},
				attest.Options{AllowUnsigned: true, AllowDebug: true})
			if err == nil || claims.Rooted != attest.RootedUnsigned || linkStatus(claims, "freshness") != "" {
				t.Fatalf("%s with byte %d changed: err %v, links %#v", name, index, err, claims.Links)
			}
		}

		zero := bytes.Equal(document.pcrs[0], make([]byte, 48)) && bytes.Equal(document.pcrs[1], make([]byte, 48)) && bytes.Equal(document.pcrs[2], make([]byte, 48))
		if zero != item.debug {
			t.Fatalf("%s: PCR0 to PCR2 zero = %v", name, zero)
		}
	}
}

func TestVerifyAndInspectThroughTheRegistry(t *testing.T) {
	register(t)
	fixture := nitrotest.New(t, nitrotest.Options{})
	computed := func(value string) attest.Measurement {
		return attest.Measurement{Status: "computed", Algorithm: "sha384", Value: value, Method: "nitro-cli build-enclave"}
	}
	expected := attest.MeasurementFile{
		Target: "nitro",
		Family: "nitro",
		Measurements: map[string]attest.Measurement{
			"PCR0":           computed(fixture.PCRs["PCR0"]),
			"PCR1":           computed(strings.ToUpper(fixture.PCRs["PCR1"])),
			"PCR2":           computed(fixture.PCRs["PCR2"]),
			"PCR8":           {Status: "not-computed", Reason: "the EIF is not signed"},
			"ENCLAVE_SHA256": {Status: "computed", Algorithm: "sha256", Value: strings.Repeat("ab", 32)},
		},
	}
	options := attest.Options{EmulationRoot: fixture.Root}
	nonce := fixture.Request.Nonce

	verdict := attest.Verify(context.Background(), fixture.Evidence, expected, nonce, options)
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.TEE != "nitro" || verdict.Scope != attest.ScopeImage {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	if link := verdictLink(verdict, "measurements"); link.Status != attest.StatusPass || !strings.Contains(link.Detail, "3 of 5 measurements compared, all match") {
		t.Fatalf("measurements link = %#v", link)
	}
	statuses := map[string]string{}
	for _, measurement := range verdict.Measurements {
		statuses[measurement.Name] = measurement.Status
	}
	if want := map[string]string{"PCR0": "match", "PCR1": "match", "PCR2": "match", "PCR8": "not-compared", "ENCLAVE_SHA256": "not-compared"}; !reflect.DeepEqual(statuses, want) {
		t.Fatalf("measurement statuses = %v", statuses)
	}
	if !strings.Contains(verdict.Text(), "NOT rooted in hardware: emulation") || verdict.KeyType != "AWS Nitro Enclaves" || len(verdict.Chain) != 5 {
		t.Fatalf("verdict = %s", verdict.Text())
	}

	// PCR8 of a signed image is compared when the verifier supplies it.
	withReference := options
	withReference.References = map[string]string{"PCR8": fixture.PCRs["PCR8"]}
	if verdict := attest.Verify(context.Background(), fixture.Evidence, expected, nonce, withReference); !verdict.Passed() || !strings.Contains(verdictLink(verdict, "measurements").Detail, "4 of 5") {
		t.Fatalf("verdict with a PCR8 reference = %s", verdict.Text())
	}
	withReference.References = map[string]string{"PCR8": strings.Repeat("00", 48)}
	if verdict := attest.Verify(context.Background(), fixture.Evidence, expected, nonce, withReference); verdict.Passed() || verdictLink(verdict, "measurements").Detail != "PCR8: mismatch" {
		t.Fatalf("verdict with a wrong PCR8 reference = %s", verdict.Text())
	}

	// A register of another image.
	for _, name := range []string{"PCR0", "PCR1", "PCR2"} {
		other := attest.MeasurementFile{Target: "nitro", Family: "nitro", Measurements: map[string]attest.Measurement{}}
		for key, value := range expected.Measurements {
			other.Measurements[key] = value
		}
		other.Measurements[name] = computed(strings.Repeat("5a", 48))
		verdict := attest.Verify(context.Background(), fixture.Evidence, other, nonce, options)
		if verdict.Passed() || verdictLink(verdict, "measurements").Status != attest.StatusFail || verdictLink(verdict, "measurements").Detail != name+": mismatch" {
			t.Fatalf("%s of another image: %s", name, verdict.Text())
		}
	}

	// Without the test root the chain does not reach the pinned one.
	verdict = attest.Verify(context.Background(), fixture.Evidence, expected, nonce, attest.Options{})
	if verdict.Passed() || verdictLink(verdict, "vendor-chain").Status != attest.StatusFail || verdict.Rooted != attest.RootedUnsigned || len(verdict.Measurements) != 0 {
		t.Fatalf("verdict under the pinned root = %s", verdict.Text())
	}
	// Another nonce, and evidence of an image of another family.
	if verdict := attest.Verify(context.Background(), fixture.Evidence, expected, bytes.Repeat([]byte{9}, 32), options); verdict.Passed() || verdictLink(verdict, "freshness").Status != attest.StatusFail {
		t.Fatalf("verdict for another nonce = %s", verdict.Text())
	}
	foreign := expected
	foreign.Family, foreign.Target = "sev", "sev-snp"
	if verdict := attest.Verify(context.Background(), fixture.Evidence, foreign, nonce, options); verdict.Passed() || !strings.Contains(verdictLink(verdict, "evidence-format").Detail, "expects sev-snp evidence, got nitro") {
		t.Fatalf("verdict for another family = %s", verdict.Text())
	}
	// Debug mode: the registers are zero and match nothing.
	debug := nitrotest.New(t, nitrotest.Options{Debug: true})
	if verdict := attest.Verify(context.Background(), debug.Evidence, expected, nonce, attest.Options{EmulationRoot: debug.Root}); verdict.Passed() || verdictLink(verdict, "appraisal-policy").Status != attest.StatusFail || !verdict.Debug {
		t.Fatalf("verdict of a debug enclave = %s", verdict.Text())
	}
	if verdict := attest.Verify(context.Background(), debug.Evidence, expected, nonce, attest.Options{EmulationRoot: debug.Root, AllowDebug: true}); verdict.Passed() || verdictLink(verdict, "measurements").Detail != "PCR0: mismatch" {
		t.Fatalf("verdict of an allowed debug enclave = %s", verdict.Text())
	}

	// Inspect lists every register that the document reports.
	inspected := attest.Inspect(context.Background(), fixture.Evidence, nonce, options)
	if !inspected.Passed() || inspected.Scope != attest.ScopePlatform || len(inspected.Measurements) != 16 {
		t.Fatalf("inspection = %s", inspected.Text())
	}
	for _, measurement := range inspected.Measurements {
		if measurement.Status != "not-compared" || measurement.Reported != fixture.PCRs[measurement.Name] || measurement.Detail != "no image was given" {
			t.Fatalf("inspected measurement = %#v", measurement)
		}
	}
	if inspected := attest.Inspect(context.Background(), fixture.Evidence, nil, options); !inspected.Passed() || verdictLink(inspected, "freshness").Status != attest.StatusNotChecked {
		t.Fatalf("inspection without a nonce = %s", inspected.Text())
	}

	// The unsigned document of the emulator: compared, and rooted in nothing.
	unsigned := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	verdict = attest.Verify(context.Background(), unsigned.Evidence, expected, nonce, attest.Options{})
	if verdict.Passed() || verdictLink(verdict, "vendor-chain").Status != attest.StatusFail {
		t.Fatalf("verdict of an unsigned document = %s", verdict.Text())
	}
	verdict = attest.Verify(context.Background(), unsigned.Evidence, expected, nonce, attest.Options{AllowUnsigned: true})
	if !verdict.Passed() || verdict.Rooted != attest.RootedUnsigned || len(verdict.DependsOn) != 0 || len(verdict.Chain) != 0 {
		t.Fatalf("verdict of an allowed unsigned document = %s", verdict.Text())
	}
	if verdictLink(verdict, "vendor-chain").Status != attest.StatusNotChecked || verdictLink(verdict, "report-signature").Status != attest.StatusNotChecked {
		t.Fatalf("links = %#v", verdict.Links)
	}
	if !strings.Contains(verdict.Text(), "NOT rooted in hardware: no trusted signature") {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	unsignedOther := attest.MeasurementFile{Target: "nitro-emu", Family: "nitro", Measurements: map[string]attest.Measurement{"PCR0": computed(strings.Repeat("5a", 48))}}
	if verdict := attest.Verify(context.Background(), unsigned.Evidence, unsignedOther, nonce, attest.Options{AllowUnsigned: true}); verdict.Passed() {
		t.Fatalf("unsigned document of another image = %s", verdict.Text())
	}
}

func TestAttestationRequestAndResponse(t *testing.T) {
	var binding [64]byte
	for index := range binding {
		binding[index] = byte(index)
	}
	// {"Attestation": {"user_data": null, "nonce": h'20..3f', "public_key": h'00..1f'}}
	want := "a1" + "6b" + hex.EncodeToString([]byte("Attestation")) + "a3" +
		"69" + hex.EncodeToString([]byte("user_data")) + "f6" +
		"65" + hex.EncodeToString([]byte("nonce")) + "5820" + hex.EncodeToString(binding[32:]) +
		"6a" + hex.EncodeToString([]byte("public_key")) + "5820" + hex.EncodeToString(binding[:32])
	if got := hex.EncodeToString(AttestationRequest(binding)); got != want {
		t.Fatalf("request = %s, want %s", got, want)
	}
	if len(AttestationRequest(binding)) > RequestMaxSize {
		t.Fatal("request exceeds the size that the NSM takes")
	}

	document := []byte("document")
	response := nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(document)})})
	if got, err := AttestationResponse(response); err != nil || !bytes.Equal(got, document) {
		t.Fatalf("response: %q, %v", got, err)
	}
	// The buffer of a NitroTPM holds more than the response.
	if got, err := AttestationResponse(append(append([]byte(nil), response...), bytes.Repeat([]byte{0xff}, 100)...)); err != nil || !bytes.Equal(got, document) {
		t.Fatalf("response with data after it: %q, %v", got, err)
	}
	for length := 0; length < len(response); length++ {
		if _, err := AttestationResponse(response[:length]); !errors.Is(err, ErrIncompleteResponse) {
			t.Fatalf("response cut to %d bytes: %v", length, err)
		}
	}
	for name, item := range map[string]struct {
		response []byte
		want     string
	}{
		"an error of the NSM": {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Error"), Value: nitrotest.Text("InputTooLarge")}), "the error InputTooLarge"},
		"another response":    {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("GetRandom"), Value: nitrotest.Map()}), `a "GetRandom" response`},
		"an empty map":        {nitrotest.Map(), "an empty response"},
		"no document":         {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map()}), "has no document"},
		"document as text":    {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Text("document")})}), "has no document"},
		"an empty document":   {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(nil)})}), "empty attestation document"},
		"a text":              {nitrotest.Text("Attestation"), "must be a map"},
		"not CBOR":            {[]byte{0xff, 0x00}, "is not CBOR"},
		"zeros":               {make([]byte, 16), "must be a map"},
	} {
		if _, err := AttestationResponse(item.response); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}
}

func TestCollectorIsUnavailableWithoutANitroSecureModule(t *testing.T) {
	failing := &Collector{open: func() (Device, error) { return nil, errors.New("/dev/nsm does not exist") }}
	if available, detail := failing.Available(); available || detail != "no Nitro Secure Module: /dev/nsm does not exist" {
		t.Fatalf("Available = %v, %q", available, detail)
	}
	if _, _, err := failing.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "open Nitro Secure Module: /dev/nsm does not exist") {
		t.Fatalf("Collect error = %v", err)
	}
	for name, collector := range map[string]*Collector{
		"no factory": {},
		"no device":  {open: func() (Device, error) { return nil, nil }},
	} {
		if available, detail := collector.Available(); available || !strings.Contains(detail, "NSM device is not configured") {
			t.Fatalf("%s: Available = %v, %q", name, available, detail)
		}
		if _, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil {
			t.Fatalf("%s: Collect succeeded", name)
		}
	}

	for name, item := range map[string]struct {
		device *nitrotest.NSM
		want   string
	}{
		"the exchange fails": {&nitrotest.NSM{Failure: errors.New("inappropriate ioctl for device")}, "/dev/nsm is not a usable Nitro Secure Module: inappropriate ioctl for device"},
	} {
		if available, detail := NewCollectorWithDevice(item.device).Available(); available || detail != item.want {
			t.Fatalf("%s: Available = %v, %q", name, available, detail)
		}
		if item.device.Closed() != 1 {
			t.Fatalf("%s: device closed %d times", name, item.device.Closed())
		}
	}
	for name, item := range map[string]struct {
		response []byte
		want     string
	}{
		"an error answer":  {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Error"), Value: nitrotest.Text("InvalidOperation")}), "/dev/nsm is not a Nitro Secure Module: the device answered a DescribeNSM request with the error InvalidOperation"},
		"an empty answer":  {nil, "/dev/nsm is not a Nitro Secure Module: the response of the NSM is incomplete"},
		"zeros":            {make([]byte, 0x3000), "/dev/nsm is not a Nitro Secure Module: the response of the NSM must be a map, got an integer"},
		"no module ID":     {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("DescribeNSM"), Value: nitrotest.Map()}), "the DescribeNSM response has no module ID"},
		"another response": {nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map()}), `answered a DescribeNSM request with a "Attestation" response`},
	} {
		device := &fixedDevice{response: item.response}
		if available, detail := NewCollectorWithDevice(device).Available(); available || !strings.Contains(detail, item.want) {
			t.Fatalf("%s: Available = %v, %q", name, available, detail)
		}
		// Only the request that changes nothing was sent.
		if len(device.requests) != 1 || string(device.requests[0]) != "\x6bDescribeNSM" || device.closed != 1 {
			t.Fatalf("%s: requests %x, closed %d", name, device.requests, device.closed)
		}
	}

	// This machine is not an enclave.
	if _, err := os.Stat(devicePath); errors.Is(err, os.ErrNotExist) {
		available, detail := NewCollector().Available()
		if available || !strings.HasPrefix(detail, "no Nitro Secure Module: ") {
			t.Fatalf("Available on this machine = %v, %q", available, detail)
		}
		if _, _, err := NewCollector().Collect(context.Background(), [64]byte{}); err == nil {
			t.Fatal("Collect succeeded on this machine")
		}
	}
}

// fixedDevice answers every request with the same bytes.
type fixedDevice struct {
	response []byte
	requests [][]byte
	closed   int
}

func (device *fixedDevice) Exchange(request []byte) ([]byte, error) {
	device.requests = append(device.requests, append([]byte(nil), request...))
	return device.response, nil
}

func (device *fixedDevice) Close() error {
	device.closed++
	return nil
}

func TestCollectorRequestsADocumentThatTheAppraiserAccepts(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	collector := NewCollectorWithDevice(fixture.Device)
	if collector.TEE() != "nitro" {
		t.Fatalf("TEE = %q", collector.TEE())
	}
	if available, detail := collector.Available(); !available || detail != "Nitro Secure Module "+nitrotest.ModuleID+" is available" {
		t.Fatalf("Available = %v, %q", available, detail)
	}

	request := attest.Request{Nonce: bytes.Repeat([]byte{0x33}, 24), KeyHash: bytes.Repeat([]byte{0x44}, 32), UserData: []byte("collected")}
	evidence, err := attest.CollectEvidence(context.Background(), collector, request)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.TEE != "nitro" || len(evidence.Endorsements) != 0 || !bytes.Equal(evidence.Nonce, request.Nonce) {
		t.Fatalf("evidence = %#v", evidence)
	}

	// The device saw the DescribeNSM request of Available and one
	// attestation request with the two halves of the binding.
	binding := nitrotest.Binding(t, request)
	wantAttestation := "a16b4174746573746174696f6e" + "a3" + "69757365725f64617461f6" +
		"656e6f6e6365" + "5820" + hex.EncodeToString(binding[32:]) +
		"6a7075626c69635f6b6579" + "5820" + hex.EncodeToString(binding[:32])
	requests := fixture.Device.Requests()
	if len(requests) != 2 || hex.EncodeToString(requests[0]) != "6b44657363726962654e534d" || hex.EncodeToString(requests[1]) != wantAttestation {
		t.Fatalf("requests = %x", requests)
	}
	if fixture.Device.Closed() != 2 {
		t.Fatalf("device closed %d times", fixture.Device.Closed())
	}

	claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root})
	if err != nil || claims.Rooted != attest.RootedEmulation || !reflect.DeepEqual(claims.Measurements, fixture.PCRs) {
		t.Fatalf("collected evidence: %v (%#v)", err, claims.Links)
	}
	// It answers this request only.
	other := evidence
	other.Nonce = bytes.Repeat([]byte{0x34}, 24)
	claims, err = appraise(other, attest.Options{EmulationRoot: fixture.Root})
	expectFailure(t, claims, err, "freshness")

	// In QEMU's nitro-enclave machine the same exchange yields a document
	// that is not signed.
	emulated := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	evidence, err = attest.CollectEvidence(context.Background(), NewCollectorWithDevice(emulated.Device), request)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = appraise(evidence, attest.Options{})
	expectFailure(t, claims, err, "vendor-chain")
	claims, err = appraise(evidence, attest.Options{AllowUnsigned: true})
	if err != nil || claims.Rooted != attest.RootedUnsigned || !reflect.DeepEqual(claims.Measurements, emulated.PCRs) {
		t.Fatalf("evidence of the emulator: %v (%#v)", err, claims.Links)
	}
}

func TestCollectorReportsFailuresOfTheDevice(t *testing.T) {
	fixture := nitrotest.New(t, nitrotest.Options{})
	binding := nitrotest.Binding(t, fixture.Request)

	fixture.Device.Failure = errors.New("connection timed out")
	if _, _, err := NewCollectorWithDevice(fixture.Device).Collect(context.Background(), binding); err == nil || err.Error() != "request Nitro attestation document: connection timed out" {
		t.Fatalf("device failure: %v", err)
	}
	if fixture.Device.Closed() != 1 {
		t.Fatalf("device closed %d times", fixture.Device.Closed())
	}
	fixture.Device.Failure = nil

	fixture.Device.ErrorCode = "InputTooLarge"
	if _, _, err := NewCollectorWithDevice(fixture.Device).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), "the NSM answered an attestation request with the error InputTooLarge") {
		t.Fatalf("NSM error: %v", err)
	}
	fixture.Device.ErrorCode = ""

	for name, response := range map[string][]byte{
		"nothing":           nil,
		"zeros":             make([]byte, 0x3000),
		"a cut-off answer":  nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(make([]byte, 64))})})[:40],
		"an empty document": nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("Attestation"), Value: nitrotest.Map(nitrotest.Pair{Key: nitrotest.Text("document"), Value: nitrotest.Bytes(nil)})}),
	} {
		report, endorsements, err := NewCollectorWithDevice(&fixedDevice{response: response}).Collect(context.Background(), binding)
		if err == nil || report != nil || endorsements != nil || !strings.HasPrefix(err.Error(), "request Nitro attestation document: ") {
			t.Fatalf("%s: report %x, err %v", name, report, err)
		}
	}

	// A context that has ended sends nothing.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	before := len(fixture.Device.Requests())
	if _, _, err := NewCollectorWithDevice(fixture.Device).Collect(cancelled, binding); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
	if len(fixture.Device.Requests()) != before {
		t.Fatal("a request was sent after the context ended")
	}

	// A context that ends while the module is busy ends the collection.
	fixture.Device.Hold = make(chan struct{})
	waiting, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := NewCollectorWithDevice(fixture.Device).Collect(waiting, binding)
		done <- err
	}()
	for len(fixture.Device.Requests()) == before {
		time.Sleep(time.Millisecond)
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("context ended during the exchange: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Collect did not return when its context ended")
	}
	close(fixture.Device.Hold)
}
