package cca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/cca/ccatest"
	"github.com/veraison/ccatoken"
	"github.com/veraison/ccatoken/encoding"
	"github.com/veraison/ccatoken/platform"
	"github.com/veraison/ccatoken/realm"
	cose "github.com/veraison/go-cose"
)

var fixtureRIM = bytes.Repeat([]byte{0xc4}, 32)

// realmProfiles are the profiles of a realm token that the appraiser takes.
var realmProfiles = map[string]string{
	"realm profile 1.0.0": ccatest.RealmProfileV1,
	"realm profile 2.0.0": ccatest.RealmProfileV2,
}

func forEachRealmProfile(t *testing.T, test func(t *testing.T, profile string)) {
	t.Helper()
	for name, profile := range realmProfiles {
		t.Run(name, func(t *testing.T) { test(t, profile) })
	}
}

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

func TestAppraiseTokenUnderTheSuppliedPlatformKey(t *testing.T) {
	fixture := ccatest.New(t, ccatest.Options{})
	claims, err := NewAppraiser().Appraise(context.Background(), fixture.Evidence, attest.Options{EmulationRoot: fixture.PlatformKey})
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if claims.Rooted != attest.RootedEmulation || claims.KeyType != "platform key" || claims.Debug {
		t.Fatalf("claims = %#v", claims)
	}
	if claims.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) || len(claims.Measurements) != 1 {
		t.Fatalf("measurements = %#v", claims.Measurements)
	}
	if names := linkNames(claims); !reflect.DeepEqual(names, []string{"vendor-chain", "report-signature", "freshness", "appraisal-policy"}) {
		t.Fatalf("links = %v", names)
	}
	for _, link := range claims.Links {
		if link.Status != attest.StatusPass {
			t.Errorf("link %s = %q (%s)", link.Name, link.Status, link.Detail)
		}
	}
	if detail := linkDetail(claims, "vendor-chain"); !strings.Contains(detail, "ECDSA P-384 public key") || !strings.Contains(detail, "the caller supplied") || !strings.Contains(detail, "not an Arm vendor root") {
		t.Fatalf("vendor-chain detail = %q", detail)
	}
	if detail := linkDetail(claims, "report-signature"); !strings.Contains(detail, "realm attestation key") || !strings.Contains(detail, "sha-256 hash of that key") {
		t.Fatalf("report-signature detail = %q", detail)
	}
	want := map[string]string{
		"lifecycle":            "secured (0x3000)",
		"platform-profile":     "tag:arm.com,2023:cca_platform#1.0.0",
		"implementation-id":    strings.Repeat("1d", 32),
		"instance-id":          "01" + strings.Repeat("2e", 32),
		"realm-hash-algorithm": "sha-256",
	}
	if !reflect.DeepEqual(claims.TCB, want) {
		t.Fatalf("TCB = %#v", claims.TCB)
	}
	if len(claims.Chain) != 0 {
		t.Fatalf("chain = %#v", claims.Chain)
	}
	if registers := NewAppraiser().Registers(); !reflect.DeepEqual(registers, []string{"RIM"}) || NewAppraiser().TEE() != "cca" {
		t.Fatalf("registers = %v", registers)
	}
}

func TestAppraiseARealmTokenOfProfile2(t *testing.T) {
	fixture := ccatest.New(t, ccatest.Options{RealmProfile: ccatest.RealmProfileV2})
	options := attest.Options{EmulationRoot: fixture.PlatformKey}
	claims, err := NewAppraiser().Appraise(context.Background(), fixture.Evidence, options)
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if claims.Rooted != attest.RootedEmulation || claims.KeyType != "platform key" || claims.Debug {
		t.Fatalf("claims = %#v", claims)
	}
	if claims.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) || len(claims.Measurements) != 1 {
		t.Fatalf("measurements = %#v", claims.Measurements)
	}
	if names := linkNames(claims); !reflect.DeepEqual(names, []string{"vendor-chain", "report-signature", "freshness", "appraisal-policy"}) {
		t.Fatalf("links = %v", names)
	}
	for _, link := range claims.Links {
		if link.Status != attest.StatusPass {
			t.Errorf("link %s = %q (%s)", link.Name, link.Status, link.Detail)
		}
	}
	want := map[string]string{
		"lifecycle":            "secured (0x3000)",
		"platform-profile":     "tag:arm.com,2023:cca_platform#1.0.0",
		"implementation-id":    strings.Repeat("1d", 32),
		"instance-id":          "01" + strings.Repeat("2e", 32),
		"realm-hash-algorithm": "sha-256",
		"realm-instance-id":    "01" + strings.Repeat("1e", 32),
		"realm-mec-policy":     "shared",
	}
	if !reflect.DeepEqual(claims.TCB, want) {
		t.Fatalf("TCB = %#v", claims.TCB)
	}
	if !bytes.Equal(fixture.Token.RealmInstanceID, append([]byte{0x01}, bytes.Repeat([]byte{0x1e}, 32)...)) {
		t.Fatalf("fixture realm instance ID = %x", fixture.Token.RealmInstanceID)
	}

	token := fixture.Token
	token.PrivateMEC = true
	token.RealmInstanceID = append([]byte{0x01}, bytes.Repeat([]byte{0x77}, 32)...)
	evidence := fixture.Evidence
	evidence.Report = token.Sign(t)
	claims, err = NewAppraiser().Appraise(context.Background(), evidence, options)
	if err != nil || claims.TCB["realm-mec-policy"] != "private" || claims.TCB["realm-instance-id"] != "01"+strings.Repeat("77", 32) {
		t.Fatalf("a realm with a private MEC: %#v, %v", claims, err)
	}

	collected, err := attest.CollectEvidence(context.Background(), NewCollectorWithProvider(fixture.Provider), fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = NewAppraiser().Appraise(context.Background(), collected, options)
	if err != nil || claims.Measurements["RIM"] != hex.EncodeToString(fixture.RIM) {
		t.Fatalf("collected evidence does not appraise: %#v, %v", claims, err)
	}
}

// The library also decodes the platform profile 2.0.0. The claims it adds
// are not appraised, as the software components of profile 1.0.0 are not:
// the policy on the lifecycle state is the same.
func TestAppraiseAPlatformTokenOfProfile2(t *testing.T) {
	forEachRealmProfile(t, func(t *testing.T, profile string) {
		fixture := ccatest.New(t, ccatest.Options{RealmProfile: profile})
		options := attest.Options{EmulationRoot: fixture.PlatformKey}
		token := fixture.Token
		token.PlatformProfile = platform.ProfileNameV2
		evidence := fixture.Evidence
		evidence.Report = token.Sign(t)
		claims, err := NewAppraiser().Appraise(context.Background(), evidence, options)
		if err != nil || claims.Rooted != attest.RootedEmulation || claims.Debug || claims.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) {
			t.Fatalf("claims = %#v, %v", claims, err)
		}
		if claims.TCB["platform-profile"] != "tag:arm.com,2024:cca_platform#2.0.0" || claims.TCB["lifecycle"] != "secured (0x3000)" {
			t.Fatalf("TCB = %#v", claims.TCB)
		}

		token.Lifecycle = ccatest.LifecycleDebug
		evidence.Report = token.Sign(t)
		claims, err = NewAppraiser().Appraise(context.Background(), evidence, options)
		if err == nil || !claims.Debug || linkStatus(claims, "appraisal-policy") != attest.StatusFail || len(claims.Measurements) != 0 {
			t.Fatalf("debug token passed: %#v, %v", claims, err)
		}
		token.PlatformKey = ccatest.GenerateKey(t)
		evidence.Report = token.Sign(t)
		claims, err = NewAppraiser().Appraise(context.Background(), evidence, options)
		if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusFail || claims.Rooted != attest.RootedUnsigned || len(claims.Measurements) != 0 {
			t.Fatalf("a platform token signed by another key passed: %#v, %v", claims, err)
		}
	})
}

func TestAppraiseTakesThePlatformKeyOfACertificate(t *testing.T) {
	fixture := ccatest.New(t, ccatest.Options{RIM: bytes.Repeat([]byte{0x17}, 48)})
	claims, err := NewAppraiser().Appraise(context.Background(), fixture.Evidence, attest.Options{EmulationRoot: fixture.PlatformCertificate})
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if claims.Rooted != attest.RootedEmulation || claims.Measurements["RIM"] != strings.Repeat("17", 48) {
		t.Fatalf("claims = %#v", claims)
	}
	if len(claims.Chain) != 1 || !strings.Contains(claims.Chain[0].Subject, "CN=CCA platform test key") || len(claims.Chain[0].Fingerprint) != 64 {
		t.Fatalf("chain = %#v", claims.Chain)
	}
}

func TestAppraiseRejectsBrokenEvidence(t *testing.T) {
	forEachRealmProfile(t, rejectsBrokenEvidence)
}

func rejectsBrokenEvidence(t *testing.T, profile string) {
	fixture := ccatest.New(t, ccatest.Options{RealmProfile: profile})
	evidence, key := fixture.Evidence, fixture.PlatformKey
	withReport := func(report []byte) attest.Evidence {
		changed := evidence
		changed.Report = report
		return changed
	}
	withToken := func(change func(*ccatest.Token)) attest.Evidence {
		token := fixture.Token
		change(&token)
		return withReport(token.Sign(t))
	}

	replayed := evidence
	replayed.Nonce = bytes.Repeat([]byte{0x01}, 32)
	otherKeyHash := evidence
	otherKeyHash.KeyHash = bytes.Repeat([]byte{0x02}, attest.KeyHashSize)
	noKeyHash := evidence
	noKeyHash.KeyHash = nil
	otherUserData := evidence
	otherUserData.UserData = []byte("another payload")
	otherTEE := evidence
	otherTEE.TEE = "sev-snp"

	other := ccatest.GenerateKey(t)
	privateKey, err := x509.MarshalECPrivateKey(fixture.Token.PlatformKey)
	if err != nil {
		t.Fatal(err)
	}

	for name, item := range map[string]struct {
		evidence attest.Evidence
		options  attest.Options
		link     string
		rooted   string
		detail   string
	}{
		"no platform key":           {evidence, attest.Options{}, "vendor-chain", attest.RootedUnsigned, "--emulation-root FILE"},
		"wrong platform key":        {evidence, attest.Options{EmulationRoot: ccatest.PublicKeyPEM(t, &other.PublicKey)}, "vendor-chain", attest.RootedUnsigned, "not signed by the supplied platform key"},
		"certificate of wrong key":  {evidence, attest.Options{EmulationRoot: ccatest.CertificatePEM(t, other)}, "vendor-chain", attest.RootedUnsigned, "not signed by the supplied platform key"},
		"key of another kind":       {evidence, attest.Options{EmulationRoot: ccatest.PublicKeyPEM(t, &p256Key(t).PublicKey)}, "vendor-chain", attest.RootedUnsigned, "not signed by the supplied platform key"},
		"key not PEM":               {evidence, attest.Options{EmulationRoot: []byte("not a key")}, "vendor-chain", attest.RootedUnsigned, "got no PEM block"},
		"PEM of garbage":            {evidence, attest.Options{EmulationRoot: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("garbage")})}, "vendor-chain", attest.RootedUnsigned, "parse platform public key"},
		"certificate of garbage":    {evidence, attest.Options{EmulationRoot: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")})}, "vendor-chain", attest.RootedUnsigned, "parse platform key certificate"},
		"private key":               {evidence, attest.Options{EmulationRoot: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey})}, "vendor-chain", attest.RootedUnsigned, "got a EC PRIVATE KEY block"},
		"two keys":                  {evidence, attest.Options{EmulationRoot: append(append([]byte(nil), key...), ccatest.PublicKeyPEM(t, &other.PublicKey)...)}, "vendor-chain", attest.RootedUnsigned, "got 2 blocks"},
		"replayed nonce":            {replayed, attest.Options{EmulationRoot: key}, "freshness", attest.RootedEmulation, ""},
		"other key hash":            {otherKeyHash, attest.Options{EmulationRoot: key}, "freshness", attest.RootedEmulation, ""},
		"dropped key hash":          {noKeyHash, attest.Options{EmulationRoot: key}, "freshness", attest.RootedEmulation, ""},
		"other user data":           {otherUserData, attest.Options{EmulationRoot: key}, "freshness", attest.RootedEmulation, ""},
		"truncated token":           {withReport(evidence.Report[:100]), attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, "parse CCA token"},
		"token without realm token": {withReport(evidence.Report[:len(evidence.Report)/2]), attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, "parse CCA token"},
		"not CBOR":                  {withReport([]byte("not a token")), attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, "parse CCA token"},
		"another CBOR value":        {withReport([]byte{0xd9, 0x03, 0x8b, 0xa0}), attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, "parse CCA token"},
		"other TEE":                 {otherTEE, attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, `received "sev-snp" evidence`},
		"minimum TCB":               {evidence, attest.Options{EmulationRoot: key, MinimumTCB: "0x0a04000000000302"}, "appraisal-policy", attest.RootedEmulation, "cannot be checked for Arm CCA"},
		"realm token signed by another key": {
			withToken(func(token *ccatest.Token) { token.RealmSigner = other }),
			attest.Options{EmulationRoot: key}, "report-signature", attest.RootedUnsigned, "unable to verify realm token",
		},
		"realm key not bound into the platform token": {
			withToken(func(token *ccatest.Token) { token.RealmKey, token.BoundKey = other, &fixture.Token.RealmKey.PublicKey }),
			attest.Options{EmulationRoot: key}, "report-signature", attest.RootedUnsigned, "platform nonce does not match RAK hash",
		},
		"platform token signed by another key": {
			withToken(func(token *ccatest.Token) { token.PlatformKey = other }),
			attest.Options{EmulationRoot: key}, "vendor-chain", attest.RootedUnsigned, "not signed by the supplied platform key",
		},
		"unsupported realm profile": {
			withToken(func(token *ccatest.Token) { token.RealmProfile = "tag:arm.com,2099:realm#9.0.0" }),
			attest.Options{EmulationRoot: key}, "report-format", attest.RootedUnsigned, `unknown profile: "tag:arm.com,2099:realm#9.0.0"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := NewAppraiser().Appraise(context.Background(), item.evidence, item.options)
			if err == nil {
				t.Fatalf("evidence passed: %#v", claims)
			}
			if linkStatus(claims, item.link) != attest.StatusFail {
				t.Fatalf("link %s did not fail: %#v (%v)", item.link, claims.Links, err)
			}
			if last := claims.Links[len(claims.Links)-1]; last.Name != item.link {
				t.Fatalf("appraisal went on after the failed link %s: %#v", item.link, claims.Links)
			}
			if !strings.Contains(linkDetail(claims, item.link), item.detail) {
				t.Fatalf("detail of %s = %q, want %q in it", item.link, linkDetail(claims, item.link), item.detail)
			}
			if claims.Rooted != item.rooted {
				t.Fatalf("rooted = %q, want %q", claims.Rooted, item.rooted)
			}
			if len(claims.Measurements) != 0 {
				t.Fatalf("measurements were reported for rejected evidence: %#v", claims.Measurements)
			}
		})
	}

	claims, err := NewAppraiser().Appraise(context.Background(), withToken(func(token *ccatest.Token) { token.RealmSigner = other }), attest.Options{EmulationRoot: key})
	if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusPass {
		t.Fatalf("the platform token of a forged realm token: %#v, %v", claims.Links, err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	claims, err = NewAppraiser().Appraise(cancelled, evidence, attest.Options{EmulationRoot: key})
	if !errors.Is(err, context.Canceled) || len(claims.Measurements) != 0 || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("Appraise with a cancelled context = %#v, %v", claims, err)
	}
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signedTokens returns where the signed platform and realm tokens lie in the
// collection that the library encodes: tag 907 of a map of two entries, each
// an array of a content type and the token as a byte string.
func signedTokens(t *testing.T, report []byte) (platformToken, realmToken [2]int) {
	t.Helper()
	position := 4
	next := func(key uint16) [2]int {
		header := []byte{0x19, byte(key >> 8), byte(key), 0x82, 0x19, 0x01, 0x07, 0x59}
		if !bytes.HasPrefix(report[position:], header) {
			t.Fatalf("unexpected collection encoding at %d: %x", position, report[position:position+len(header)])
		}
		start := position + len(header) + 2
		end := start + int(binary.BigEndian.Uint16(report[start-2:]))
		position = end
		return [2]int{start, end}
	}
	platformToken, realmToken = next(44234), next(44241)
	if !bytes.HasPrefix(report, []byte{0xd9, 0x03, 0x8b, 0xa2}) || position != len(report) {
		t.Fatalf("unexpected collection encoding: %x", report[:4])
	}
	return platformToken, realmToken
}

func TestAppraiseRejectsAModifiedToken(t *testing.T) {
	forEachRealmProfile(t, rejectsAModifiedToken)
}

func rejectsAModifiedToken(t *testing.T, profile string) {
	fixture := ccatest.New(t, ccatest.Options{RealmProfile: profile})
	options := attest.Options{EmulationRoot: fixture.PlatformKey}
	genuine, err := NewAppraiser().Appraise(context.Background(), fixture.Evidence, options)
	if err != nil {
		t.Fatal(err)
	}
	report := fixture.Evidence.Report
	platformToken, realmToken := signedTokens(t, report)
	modified := func(index int) (attest.Claims, error) {
		evidence := fixture.Evidence
		evidence.Report = append([]byte(nil), report...)
		evidence.Report[index] ^= 0x01
		return NewAppraiser().Appraise(context.Background(), evidence, options)
	}

	measurement := bytes.Index(report, fixtureRIM)
	if measurement < realmToken[0] || measurement >= realmToken[1] {
		t.Fatalf("the measurement is at %d, outside the realm token %v", measurement, realmToken)
	}
	claims, err := modified(measurement)
	if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusPass || linkStatus(claims, "report-signature") != attest.StatusFail || len(claims.Measurements) != 0 {
		t.Fatalf("a modified measurement: %#v, %v", claims, err)
	}
	implementation := bytes.Index(report, bytes.Repeat([]byte{0x1d}, 32))
	if implementation < platformToken[0] || implementation >= platformToken[1] {
		t.Fatalf("the implementation ID is at %d, outside the platform token %v", implementation, platformToken)
	}
	claims, err = modified(implementation)
	if err == nil || linkStatus(claims, "vendor-chain") != attest.StatusFail || claims.Rooted != attest.RootedUnsigned || len(claims.Measurements) != 0 {
		t.Fatalf("a modified implementation ID: %#v, %v", claims, err)
	}

	// Every byte of the two signed tokens is covered by a signature. The
	// collection around them is not signed and states nothing: a change
	// there either breaks the encoding or changes no claim.
	for index := range report {
		claims, err := modified(index)
		signed := (index >= platformToken[0] && index < platformToken[1]) || (index >= realmToken[0] && index < realmToken[1])
		switch {
		case err != nil && len(claims.Measurements) != 0:
			t.Fatalf("byte %d: measurements were reported for rejected evidence", index)
		case err == nil && signed:
			t.Fatalf("byte %d of a signed token was modified and the evidence passed", index)
		case err == nil && !reflect.DeepEqual(claims, genuine):
			t.Fatalf("byte %d was modified and the claims changed: %#v", index, claims)
		}
	}
	for length := range report {
		evidence := fixture.Evidence
		evidence.Report = report[:length]
		if length == 0 {
			evidence.Report = []byte{}
		}
		if claims, err := NewAppraiser().Appraise(context.Background(), evidence, options); err == nil || linkStatus(claims, "report-format") != attest.StatusFail {
			t.Fatalf("a token truncated to %d bytes: %#v, %v", length, claims.Links, err)
		}
	}
}

func TestAppraiseRejectsAPlatformThatIsNotSecuredUnlessAllowed(t *testing.T) {
	forEachRealmProfile(t, rejectsAPlatformThatIsNotSecuredUnlessAllowed)
}

func rejectsAPlatformThatIsNotSecuredUnlessAllowed(t *testing.T, profile string) {
	fixture := ccatest.New(t, ccatest.Options{Debug: true, RealmProfile: profile})
	evidence, key := fixture.Evidence, fixture.PlatformKey
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: key})
	if err == nil || !claims.Debug || linkStatus(claims, "appraisal-policy") != attest.StatusFail || len(claims.Measurements) != 0 {
		t.Fatalf("debug token passed: %#v, %v", claims, err)
	}
	if detail := linkDetail(claims, "appraisal-policy"); !strings.Contains(detail, "non-cca-platform-rot-debug (0x4000), not secured") {
		t.Fatalf("appraisal-policy detail = %q", detail)
	}
	claims, err = NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: key, AllowDebug: true})
	if err != nil || !claims.Debug || claims.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) || claims.TCB["lifecycle"] != "non-cca-platform-rot-debug (0x4000)" {
		t.Fatalf("allowed debug token: %#v, %v", claims, err)
	}
	if detail := linkDetail(claims, "appraisal-policy"); !strings.Contains(detail, "allowed by the caller") {
		t.Fatalf("appraisal-policy detail = %q", detail)
	}
	claims, err = NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: key, AllowDebug: true, MinimumTCB: "1"})
	if err == nil || linkStatus(claims, "appraisal-policy") != attest.StatusFail || len(claims.Measurements) != 0 {
		t.Fatalf("a minimum TCB was accepted: %#v, %v", claims, err)
	}

	for state, lifecycle := range map[string]uint16{
		"unknown":                            0x0000,
		"assembly-and-test":                  0x1000,
		"cca-platform-rot-provisioning":      0x2000,
		"recoverable-cca-platform-rot-debug": 0x5000,
		"decommissioned":                     0x6000,
	} {
		token := fixture.Token
		token.Lifecycle = lifecycle
		evidence.Report = token.Sign(t)
		claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: key})
		if err == nil || !claims.Debug || linkStatus(claims, "appraisal-policy") != attest.StatusFail || len(claims.Measurements) != 0 {
			t.Errorf("a token of a platform in state %s passed: %#v, %v", state, claims, err)
		}
		if !strings.Contains(linkDetail(claims, "appraisal-policy"), state) {
			t.Errorf("state %s: detail = %q", state, linkDetail(claims, "appraisal-policy"))
		}
	}
	token := fixture.Token
	token.Lifecycle = 0x30ff
	evidence.Report = token.Sign(t)
	if claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: key}); err != nil || claims.Debug || claims.TCB["lifecycle"] != "secured (0x30ff)" {
		t.Fatalf("a secured platform with an implementation-defined state: %#v, %v", claims, err)
	}
}

func TestVerifyAndInspectThroughTheRegistry(t *testing.T) {
	forEachRealmProfile(t, verifyAndInspectThroughTheRegistry)
}

func verifyAndInspectThroughTheRegistry(t *testing.T, profile string) {
	register(t)
	fixture := ccatest.New(t, ccatest.Options{RealmProfile: profile})
	evidence := fixture.Evidence
	options := attest.Options{EmulationRoot: fixture.PlatformKey}
	expected := attest.MeasurementFile{Target: "cca-emu", Family: "cca", Measurements: map[string]attest.Measurement{
		"RIM":                 {Status: "not-computed", Reason: "the realm initial measurement depends on what kvmtool generates at launch"},
		"realm_kernel_sha256": {Status: "computed", Algorithm: "sha256", Value: strings.Repeat("ab", 32)},
	}}

	verdict := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if verdict.Passed() || !strings.Contains(verdict.Text(), "measurements: fail (no measurements were compared)") {
		t.Fatalf("evidence passed without a reference for RIM:\n%s", verdict.Text())
	}
	if !strings.Contains(verdict.Text(), "measurement RIM: not-compared") || verdict.Rooted != attest.RootedEmulation {
		t.Fatalf("verdict text:\n%s", verdict.Text())
	}

	options.References = map[string]string{"RIM": strings.ToUpper(hex.EncodeToString(fixture.RIM))}
	verdict = attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "platform key" || verdict.Debug {
		t.Fatalf("verdict:\n%s", verdict.Text())
	}
	for _, line := range []string{
		"measurement RIM: match",
		"measurement realm_kernel_sha256: not-compared",
		"measurements: pass (1 of 2 measurements compared, all match)",
		"tcb lifecycle: secured (0x3000)",
		"runtime: pass (NOT rooted in hardware: emulation)",
	} {
		if !strings.Contains(verdict.Text(), line) {
			t.Fatalf("verdict text lacks %q:\n%s", line, verdict.Text())
		}
	}
	if stated := strings.Contains(verdict.Text(), "tcb realm-mec-policy: shared\n"); stated != (profile == ccatest.RealmProfileV2) {
		t.Fatalf("MEC policy of a token of %s:\n%s", profile, verdict.Text())
	}

	options.KeyHash = evidence.KeyHash
	if bound := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options); !bound.Passed() || !strings.Contains(bound.Text(), "key-binding: pass") {
		t.Fatalf("evidence with the expected key hash:\n%s", bound.Text())
	}
	options.KeyHash = bytes.Repeat([]byte{0x02}, attest.KeyHashSize)
	if bound := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options); bound.Passed() {
		t.Fatalf("evidence passed for another key hash:\n%s", bound.Text())
	}
	options.KeyHash = nil

	options.References = map[string]string{"RIM": strings.Repeat("00", 32)}
	verdict = attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if verdict.Passed() || !strings.Contains(verdict.Text(), "measurements: fail (RIM: mismatch)") || !strings.Contains(verdict.Text(), "measurement RIM: mismatch") {
		t.Fatalf("evidence passed for another reference:\n%s", verdict.Text())
	}

	options.References = map[string]string{"RIM": hex.EncodeToString(fixture.RIM)}
	if other := attest.Verify(context.Background(), evidence, expected, bytes.Repeat([]byte{9}, 32), options); other.Passed() {
		t.Fatalf("evidence passed for another nonce:\n%s", other.Text())
	}
	unrooted := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, attest.Options{References: options.References})
	if unrooted.Passed() || unrooted.Rooted != attest.RootedUnsigned || len(unrooted.Measurements) != 0 || !strings.Contains(unrooted.Text(), "--emulation-root FILE") {
		t.Fatalf("evidence passed without a platform key:\n%s", unrooted.Text())
	}
	tcb := options
	tcb.MinimumTCB = "0x0a04000000000302"
	if minimum := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, tcb); minimum.Passed() || !strings.Contains(minimum.Text(), "appraisal-policy: fail") {
		t.Fatalf("evidence passed with a minimum TCB:\n%s", minimum.Text())
	}
	sev := expected
	sev.Family = "sev"
	if other := attest.Verify(context.Background(), evidence, sev, evidence.Nonce, options); other.Passed() {
		t.Fatalf("CCA evidence passed for an SEV target:\n%s", other.Text())
	}

	inspected := attest.Inspect(context.Background(), evidence, evidence.Nonce, attest.Options{EmulationRoot: fixture.PlatformKey})
	if !inspected.Passed() || inspected.Rooted != attest.RootedEmulation || len(inspected.Measurements) != 1 {
		t.Fatalf("inspect:\n%s", inspected.Text())
	}
	if measurement := inspected.Measurements[0]; measurement.Name != "RIM" || measurement.Status != "not-compared" || measurement.Reported != hex.EncodeToString(fixture.RIM) {
		t.Fatalf("inspected measurement = %#v", measurement)
	}
	if !strings.Contains(inspected.Text(), "platform: pass (NOT rooted in hardware: emulation); image: not checked") {
		t.Fatalf("inspect text:\n%s", inspected.Text())
	}
	if attest.Inspect(context.Background(), evidence, bytes.Repeat([]byte{9}, 32), attest.Options{EmulationRoot: fixture.PlatformKey}).Passed() {
		t.Fatal("inspect passed with another nonce")
	}
	if unrooted := attest.Inspect(context.Background(), evidence, evidence.Nonce, attest.Options{}); unrooted.Passed() || unrooted.Rooted != attest.RootedUnsigned || len(unrooted.Measurements) != 0 {
		t.Fatalf("inspect passed without a platform key:\n%s", unrooted.Text())
	}
}

func readHexFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := hex.DecodeString(strings.Join(strings.Fields(string(data)), ""))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return decoded
}

func sign1(t *testing.T, payload []byte, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	signer, err := cose.NewSigner(cose.AlgorithmES384, key)
	if err != nil {
		t.Fatal(err)
	}
	message := cose.NewSign1Message()
	message.Payload = payload
	message.Headers.Protected.SetAlgorithm(cose.AlgorithmES384)
	if err := message.Sign(rand.Reader, []byte(""), signer); err != nil {
		t.Fatal(err)
	}
	signed, err := message.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func collection(t *testing.T, platformToken, realmToken []byte) []byte {
	t.Helper()
	mode, err := encoding.InitCBOREncMode(encoding.CBORTagEntry{Type: ccatoken.CBORCMWCollection{}, Tag: 907})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := mode.Marshal(&ccatoken.CBORCMWCollection{
		PlatformTokenColl: ccatoken.CMWCollectionEntry{Coaptype: 263, TokenStr: &platformToken},
		RealmTokenColl:    ccatoken.CMWCollectionEntry{Coaptype: 263, TokenStr: &realmToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The cca-emu target runs on QEMU, where TF-A has no hardware root of trust:
// it hands the RMM one fixed platform token, signed with a published test
// key, and one fixed realm attestation key (see testdata/README.md). The
// tests below wrap that platform token with realm tokens signed here with
// that realm attestation key, as the RMM of the emulated platform does.
type emulatedPlatform struct {
	platformToken []byte
	// platformKey is the published public key as PEM.
	platformKey []byte
	realmKey    *ecdsa.PrivateKey
	// evidence lacks the report, whose realm challenge is to be binding.
	evidence attest.Evidence
	binding  [64]byte
}

func newEmulatedPlatform(t *testing.T) emulatedPlatform {
	t.Helper()
	platformKey, err := os.ReadFile(filepath.Join("testdata", "tfm-cca-platform.pub"))
	if err != nil {
		t.Fatal(err)
	}
	realmKey, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), readHexFile(t, "tfa-qemu-realm-attestation-key.hex"))
	if err != nil {
		t.Fatal(err)
	}
	evidence := attest.Evidence{
		Version:  attest.EvidenceVersion,
		TEE:      TEE,
		Nonce:    bytes.Repeat([]byte{0x6e}, 32),
		UserData: []byte("emulated platform"),
	}
	binding, err := evidence.Binding()
	if err != nil {
		t.Fatal(err)
	}
	return emulatedPlatform{
		platformToken: readHexFile(t, "tfa-qemu-platform-token.hex"),
		platformKey:   platformKey,
		realmKey:      realmKey,
		evidence:      evidence,
		binding:       binding,
	}
}

// withRealmClaims returns the evidence with a token of the fixed platform
// token and a realm token of the encoded claims, signed by the key.
func (emulated emulatedPlatform) withRealmClaims(t *testing.T, payload []byte, key *ecdsa.PrivateKey) attest.Evidence {
	t.Helper()
	evidence := emulated.evidence
	evidence.Report = collection(t, emulated.platformToken, sign1(t, payload, key))
	return evidence
}

func TestAppraiseTokensOfTheEmulatedPlatform(t *testing.T) {
	emulated := newEmulatedPlatform(t)
	options := attest.Options{EmulationRoot: emulated.platformKey}

	payload, err := realm.EncodeClaimsToCBOR(ccatest.RealmClaims(t, emulated.binding[:], fixtureRIM, &emulated.realmKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	evidence := emulated.withRealmClaims(t, payload, emulated.realmKey)
	appraised, err := NewAppraiser().Appraise(context.Background(), evidence, options)
	if err != nil {
		t.Fatalf("Appraise: %v (%#v)", err, appraised.Links)
	}
	if appraised.Rooted != attest.RootedEmulation || appraised.Debug || appraised.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) {
		t.Fatalf("claims = %#v", appraised)
	}
	want := map[string]string{
		"lifecycle":            "secured (0x3003)",
		"platform-profile":     "tag:arm.com,2023:cca_platform#1.0.0",
		"implementation-id":    "7f454c4602010100000000000000000003003e00010000005058000000000000",
		"instance-id":          "0107060504030201000f0e0d0c0b0a090817161514131211101f1e1d1c1b1a1918",
		"realm-hash-algorithm": "sha-256",
	}
	if !reflect.DeepEqual(appraised.TCB, want) {
		t.Fatalf("TCB = %#v", appraised.TCB)
	}

	fixture := ccatest.New(t, ccatest.Options{})
	if appraised, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: fixture.PlatformKey}); err == nil || linkStatus(appraised, "vendor-chain") != attest.StatusFail {
		t.Fatalf("the sample platform token passed under another key: %#v, %v", appraised.Links, err)
	}
	stranger := ccatest.GenerateKey(t)
	payload, err = realm.EncodeClaimsToCBOR(ccatest.RealmClaims(t, emulated.binding[:], fixtureRIM, &stranger.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	forged := emulated.withRealmClaims(t, payload, stranger)
	if appraised, err := NewAppraiser().Appraise(context.Background(), forged, options); err == nil || linkStatus(appraised, "report-signature") != attest.StatusFail || len(appraised.Measurements) != 0 {
		t.Fatalf("a realm token of a key that the sample platform token does not bind: %#v, %v", appraised.Links, err)
	}
}

// rmmRealmClaims are the claims of a realm token as the TF-RMM that the cca
// family pins writes them (attest_app_realm_token_create in
// app/attestation/el0_app/src/attestation_token.c): the realm profile 2.0.0,
// in the order of that function, which is not the order of the library's
// encoder.
type rmmRealmClaims struct {
	challenge []byte
	// instanceID is left out when nil. The RMM states 0x01, the UEID type
	// "random", and 32 random bytes that it draws when the realm is created.
	instanceID []byte
	publicKey  []byte
	// mecPolicy is left out when negative. The RMM states 0 for a shared
	// and 1 for a private memory encryption context.
	mecPolicy   int
	profile     string
	measurement []byte
}

func cborHead(major byte, value uint64) []byte {
	switch {
	case value < 24:
		return []byte{major<<5 | byte(value)}
	case value <= 0xff:
		return []byte{major<<5 | 24, byte(value)}
	case value <= 0xffff:
		return []byte{major<<5 | 25, byte(value >> 8), byte(value)}
	}
	return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(value))
}

func (claims rmmRealmClaims) encode() []byte {
	byteString := func(value []byte) []byte { return append(cborHead(2, uint64(len(value))), value...) }
	textString := func(value string) []byte { return append(cborHead(3, uint64(len(value))), value...) }
	var entries []byte
	count := uint64(0)
	add := func(label uint64, value []byte) {
		entries = append(append(entries, cborHead(0, label)...), value...)
		count++
	}
	add(10, byteString(claims.challenge))
	if claims.instanceID != nil {
		add(256, byteString(claims.instanceID))
	}
	add(44235, byteString(bytes.Repeat([]byte{0x50}, 64)))
	add(44237, byteString(claims.publicKey))
	add(44236, textString("sha-256"))
	add(44240, textString("sha-256"))
	if claims.mecPolicy >= 0 {
		add(44243, cborHead(0, uint64(claims.mecPolicy)))
	}
	add(265, textString(claims.profile))
	add(44238, byteString(claims.measurement))
	extensible := cborHead(4, realm.LenRealmExtendedMeas)
	for range realm.LenRealmExtendedMeas {
		extensible = append(extensible, byteString(make([]byte, len(claims.measurement)))...)
	}
	add(44239, extensible)
	return append(cborHead(5, count), entries...)
}

// The only CCA token that a TEESTA image produces today: the fixed platform
// token of TF-A on QEMU and a realm token of profile 2.0.0 from the pinned
// TF-RMM, signed with the fixed realm attestation key.
func TestAppraiseATokenLikeThatOfThePinnedRMM(t *testing.T) {
	register(t)
	emulated := newEmulatedPlatform(t)
	options := attest.Options{EmulationRoot: emulated.platformKey}
	instance := append([]byte{0x01}, bytes.Repeat([]byte{0x1e}, 32)...)
	genuine := rmmRealmClaims{
		challenge:   emulated.binding[:],
		instanceID:  instance,
		publicKey:   ccatest.COSEKey(t, &emulated.realmKey.PublicKey),
		mecPolicy:   0,
		profile:     "tag:arm.com,2024:realm#2.0.0",
		measurement: fixtureRIM,
	}
	evidence := emulated.withRealmClaims(t, genuine.encode(), emulated.realmKey)

	appraised, err := NewAppraiser().Appraise(context.Background(), evidence, options)
	if err != nil {
		t.Fatalf("Appraise: %v (%#v)", err, appraised.Links)
	}
	if appraised.Rooted != attest.RootedEmulation || appraised.Debug || appraised.KeyType != "platform key" {
		t.Fatalf("claims = %#v", appraised)
	}
	if appraised.Measurements["RIM"] != hex.EncodeToString(fixtureRIM) || len(appraised.Measurements) != 1 {
		t.Fatalf("measurements = %#v", appraised.Measurements)
	}
	if names := linkNames(appraised); !reflect.DeepEqual(names, []string{"vendor-chain", "report-signature", "freshness", "appraisal-policy"}) {
		t.Fatalf("links = %v", names)
	}
	for _, link := range appraised.Links {
		if link.Status != attest.StatusPass {
			t.Errorf("link %s = %q (%s)", link.Name, link.Status, link.Detail)
		}
	}
	want := map[string]string{
		"lifecycle":            "secured (0x3003)",
		"platform-profile":     "tag:arm.com,2023:cca_platform#1.0.0",
		"implementation-id":    "7f454c4602010100000000000000000003003e00010000005058000000000000",
		"instance-id":          "0107060504030201000f0e0d0c0b0a090817161514131211101f1e1d1c1b1a1918",
		"realm-hash-algorithm": "sha-256",
		"realm-instance-id":    "01" + strings.Repeat("1e", 32),
		"realm-mec-policy":     "shared",
	}
	if !reflect.DeepEqual(appraised.TCB, want) {
		t.Fatalf("TCB = %#v", appraised.TCB)
	}

	// The library reads the same claims from that encoding and writes them
	// in another order, in which they appraise alike.
	decoded, err := realm.DecodeAndValidateClaimsFromCBOR(genuine.encode())
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := realm.EncodeClaimsToCBOR(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(reencoded) != len(genuine.encode()) || bytes.Equal(reencoded, genuine.encode()) {
		t.Fatalf("the claims in the order of the RMM and of the library: %x, %x", genuine.encode(), reencoded)
	}
	if again, err := NewAppraiser().Appraise(context.Background(), emulated.withRealmClaims(t, reencoded, emulated.realmKey), options); err != nil || !reflect.DeepEqual(again.TCB, want) || !reflect.DeepEqual(again.Measurements, appraised.Measurements) {
		t.Fatalf("the claims in the order of the library: %#v, %v", again, err)
	}

	expected := attest.MeasurementFile{Target: "cca-emu", Family: "cca", Measurements: map[string]attest.Measurement{
		"RIM":                 {Status: "not-computed", Reason: "the realm initial measurement depends on what kvmtool generates at launch"},
		"realm_kernel_sha256": {Status: "computed", Algorithm: "sha256", Value: strings.Repeat("ab", 32)},
	}}
	verdict := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if verdict.Passed() || !strings.Contains(verdict.Text(), "measurements: fail (no measurements were compared)") || verdict.Rooted != attest.RootedEmulation {
		t.Fatalf("evidence passed without a reference for RIM:\n%s", verdict.Text())
	}
	options.References = map[string]string{"RIM": hex.EncodeToString(fixtureRIM)}
	verdict = attest.Verify(context.Background(), evidence, expected, evidence.Nonce, options)
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "platform key" || verdict.Debug {
		t.Fatalf("verdict:\n%s", verdict.Text())
	}
	for _, line := range []string{
		"measurement RIM: match",
		"measurements: pass (1 of 2 measurements compared, all match)",
		"tcb lifecycle: secured (0x3003)",
		"tcb realm-instance-id: 01" + strings.Repeat("1e", 32),
		"tcb realm-mec-policy: shared",
		"runtime: pass (NOT rooted in hardware: emulation)",
	} {
		if !strings.Contains(verdict.Text(), line) {
			t.Fatalf("verdict text lacks %q:\n%s", line, verdict.Text())
		}
	}
	if other := attest.Verify(context.Background(), evidence, expected, bytes.Repeat([]byte{9}, 32), options); other.Passed() {
		t.Fatalf("evidence passed for another nonce:\n%s", other.Text())
	}
	mismatch := options
	mismatch.References = map[string]string{"RIM": strings.Repeat("00", 32)}
	if other := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, mismatch); other.Passed() || !strings.Contains(other.Text(), "measurements: fail (RIM: mismatch)") {
		t.Fatalf("evidence passed for another reference:\n%s", other.Text())
	}
	if unrooted := attest.Verify(context.Background(), evidence, expected, evidence.Nonce, attest.Options{References: options.References}); unrooted.Passed() || unrooted.Rooted != attest.RootedUnsigned || len(unrooted.Measurements) != 0 {
		t.Fatalf("evidence passed without a platform key:\n%s", unrooted.Text())
	}
	inspected := attest.Inspect(context.Background(), evidence, evidence.Nonce, attest.Options{EmulationRoot: emulated.platformKey})
	if !inspected.Passed() || inspected.Rooted != attest.RootedEmulation || len(inspected.Measurements) != 1 || inspected.Measurements[0].Reported != hex.EncodeToString(fixtureRIM) {
		t.Fatalf("inspect:\n%s", inspected.Text())
	}
	options.References = nil

	private := genuine
	private.mecPolicy = 1
	if appraised, err := NewAppraiser().Appraise(context.Background(), emulated.withRealmClaims(t, private.encode(), emulated.realmKey), options); err != nil || appraised.TCB["realm-mec-policy"] != "private" {
		t.Fatalf("a realm with a private MEC: %#v, %v", appraised, err)
	}

	// The library takes a realm token of profile 2.0.0 only with a valid
	// realm instance ID and MEC policy, and with the realm attestation key
	// as a COSE_Key, not as the curve point of a token without a profile.
	curvePoint, err := emulated.realmKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]struct {
		change func(*rmmRealmClaims)
		detail string
	}{
		"no realm instance ID":          {func(claims *rmmRealmClaims) { claims.instanceID = nil }, "validating realm instance ID claim: missing mandatory claim"},
		"short realm instance ID":       {func(claims *rmmRealmClaims) { claims.instanceID = instance[:32] }, "validating realm instance ID claim"},
		"realm instance ID not random":  {func(claims *rmmRealmClaims) { claims.instanceID = append([]byte{0x02}, instance[1:]...) }, "validating realm instance ID claim"},
		"no MEC policy":                 {func(claims *rmmRealmClaims) { claims.mecPolicy = -1 }, "validating realm MEC policy claim: missing mandatory claim"},
		"MEC policy 2":                  {func(claims *rmmRealmClaims) { claims.mecPolicy = 2 }, "validating realm MEC policy claim"},
		"MEC policy 256":                {func(claims *rmmRealmClaims) { claims.mecPolicy = 256 }, "parse CCA token"},
		"unknown realm profile":         {func(claims *rmmRealmClaims) { claims.profile = "tag:arm.com,2099:realm#9.0.0" }, `unknown profile: "tag:arm.com,2099:realm#9.0.0"`},
		"realm key as a curve point":    {func(claims *rmmRealmClaims) { claims.publicKey = curvePoint }, "validating realm public key claim"},
		"challenge of 32 bytes":         {func(claims *rmmRealmClaims) { claims.challenge = claims.challenge[:32] }, "validating realm challenge claim"},
		"realm initial measurement cut": {func(claims *rmmRealmClaims) { claims.measurement = claims.measurement[:20] }, "validating realm initial measurements claim"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := genuine
			item.change(&changed)
			appraised, err := NewAppraiser().Appraise(context.Background(), emulated.withRealmClaims(t, changed.encode(), emulated.realmKey), options)
			if err == nil || linkStatus(appraised, "report-format") != attest.StatusFail || len(appraised.Links) != 1 {
				t.Fatalf("the token passed the format check: %#v, %v", appraised.Links, err)
			}
			if !strings.Contains(linkDetail(appraised, "report-format"), item.detail) {
				t.Fatalf("report-format detail = %q, want %q in it", linkDetail(appraised, "report-format"), item.detail)
			}
			if len(appraised.Measurements) != 0 || appraised.Rooted != attest.RootedUnsigned {
				t.Fatalf("claims of a rejected token: %#v", appraised)
			}
		})
	}

	stranger := ccatest.GenerateKey(t)
	signedByStranger := emulated.withRealmClaims(t, genuine.encode(), stranger)
	if appraised, err := NewAppraiser().Appraise(context.Background(), signedByStranger, options); err == nil || linkStatus(appraised, "vendor-chain") != attest.StatusPass || linkStatus(appraised, "report-signature") != attest.StatusFail || len(appraised.Measurements) != 0 {
		t.Fatalf("a realm token signed by another key: %#v, %v", appraised.Links, err)
	}
	unbound := genuine
	unbound.publicKey = ccatest.COSEKey(t, &stranger.PublicKey)
	ofStranger := emulated.withRealmClaims(t, unbound.encode(), stranger)
	if appraised, err := NewAppraiser().Appraise(context.Background(), ofStranger, options); err == nil || linkStatus(appraised, "report-signature") != attest.StatusFail || !strings.Contains(linkDetail(appraised, "report-signature"), "platform nonce does not match RAK hash") || len(appraised.Measurements) != 0 {
		t.Fatalf("a realm token of a key that the sample platform token does not bind: %#v, %v", appraised.Links, err)
	}
	replayed := evidence
	replayed.Nonce = bytes.Repeat([]byte{0x01}, 32)
	if appraised, err := NewAppraiser().Appraise(context.Background(), replayed, options); err == nil || linkStatus(appraised, "freshness") != attest.StatusFail || len(appraised.Measurements) != 0 {
		t.Fatalf("a token for another nonce: %#v, %v", appraised.Links, err)
	}
	if appraised, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{}); err == nil || linkStatus(appraised, "vendor-chain") != attest.StatusFail || len(appraised.Measurements) != 0 {
		t.Fatalf("a token without a platform key: %#v, %v", appraised.Links, err)
	}
}

// A token of an older TF-RMM for the same emulated platform, in the format
// without profile claims in the realm token: the signatures and the binding
// of the realm attestation key verify; the challenge is not ours.
func TestAppraiseATokenInTheFormatWithoutARealmProfile(t *testing.T) {
	platformKey, err := os.ReadFile(filepath.Join("testdata", "tfm-cca-platform.pub"))
	if err != nil {
		t.Fatal(err)
	}
	evidence := attest.Evidence{
		Version: attest.EvidenceVersion,
		TEE:     TEE,
		Nonce:   bytes.Repeat([]byte{0x6e}, 32),
		Report:  readHexFile(t, "tf-rmm-legacy-token.hex"),
	}
	claims, err := NewAppraiser().Appraise(context.Background(), evidence, attest.Options{EmulationRoot: platformKey})
	if err == nil || len(claims.Measurements) != 0 {
		t.Fatalf("a token for another challenge passed: %#v", claims)
	}
	if names := linkNames(claims); !reflect.DeepEqual(names, []string{"vendor-chain", "report-signature", "freshness"}) {
		t.Fatalf("links = %#v", claims.Links)
	}
	if linkStatus(claims, "vendor-chain") != attest.StatusPass || linkStatus(claims, "report-signature") != attest.StatusPass || linkStatus(claims, "freshness") != attest.StatusFail {
		t.Fatalf("links = %#v", claims.Links)
	}
}

func TestCollectorIsUnavailableOutsideARealm(t *testing.T) {
	untouched := func() (ReportProvider, error) {
		t.Error("the TSM report interface was opened")
		return nil, errors.New("opened")
	}
	for name, item := range map[string]struct {
		collector *Collector
		reason    string
	}{
		"not configured":        {&Collector{}, "not configured"},
		"no provider":           {NewCollectorWithProvider(nil), "not configured"},
		"other architecture":    {&Collector{provider: untouched, arch: "amd64"}, "this is amd64"},
		"no configfs TSM":       {&Collector{provider: func() (ReportProvider, error) { return nil, os.ErrNotExist }, arch: realmArch}, "no TSM report interface in configfs: file does not exist"},
		"no TSM provider":       {NewCollectorWithProvider(ccatest.NewTSM("", nil)), "not usable"},
		"SEV-SNP provider":      {NewCollectorWithProvider(ccatest.NewTSM("sev_guest", nil)), `the TSM report provider is "sev_guest", not the Arm CCA guest driver "arm_cca_guest"`},
		"TDX provider":          {NewCollectorWithProvider(ccatest.NewTSM("tdx_guest", nil)), `"tdx_guest"`},
		"provider name differs": {NewCollectorWithProvider(ccatest.NewTSM("arm_cca_guest2", nil)), `"arm_cca_guest2"`},
	} {
		t.Run(name, func(t *testing.T) {
			if available, detail := item.collector.Available(); available || !strings.Contains(detail, item.reason) {
				t.Fatalf("Available() = %t, %q", available, detail)
			}
			if _, _, err := item.collector.Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), item.reason) {
				t.Fatalf("Collect error = %v", err)
			}
		})
	}

	// Another provider is asked for no report, and no entry is left behind.
	other := ccatest.NewTSM("sev_guest", map[[64]byte][]byte{{}: []byte("an SEV-SNP report")})
	collector := NewCollectorWithProvider(other)
	if available, _ := collector.Available(); available {
		t.Fatal("the SEV-SNP provider was taken for the CCA one")
	}
	if report, _, err := collector.Collect(context.Background(), [64]byte{}); err == nil || report != nil {
		t.Fatalf("Collect from the SEV-SNP provider = %q, %v", report, err)
	}
	if other.Requests() != 0 || other.Entries() != 0 || other.Created() != 2 {
		t.Fatalf("requests = %d, entries = %d, created = %d", other.Requests(), other.Entries(), other.Created())
	}

	collector = NewCollector()
	if collector.TEE() != TEE {
		t.Fatal("collector TEE name")
	}
	if runtime.GOARCH != realmArch {
		if available, detail := collector.Available(); available || !strings.Contains(detail, "this is "+runtime.GOARCH) {
			t.Fatalf("Available() on %s = %t, %q", runtime.GOARCH, available, detail)
		}
	}
}

func TestCollectorCollectsATokenForTheBinding(t *testing.T) {
	fixture := ccatest.New(t, ccatest.Options{})
	collector := NewCollectorWithProvider(fixture.Provider)
	if available, detail := collector.Available(); !available {
		t.Fatalf("Available() = false, %q", detail)
	}
	if fixture.Provider.Requests() != 0 || fixture.Provider.Entries() != 0 {
		t.Fatalf("Available() requested %d tokens and left %d entries", fixture.Provider.Requests(), fixture.Provider.Entries())
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := collector.Collect(cancelled, [64]byte{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect with a cancelled context = %v", err)
	}
	if fixture.Provider.Created() != 1 {
		t.Fatal("Collect with a cancelled context opened the TSM report interface")
	}
	if _, _, err := collector.Collect(context.Background(), [64]byte{1}); err == nil || !strings.Contains(err.Error(), "collect CCA token") {
		t.Fatalf("Collect for an unknown challenge = %v", err)
	}

	collected, err := attest.CollectEvidence(context.Background(), collector, fixture.Request)
	if err != nil {
		t.Fatal(err)
	}
	if collected.TEE != TEE || !bytes.Equal(collected.Report, fixture.Evidence.Report) || len(collected.Endorsements) != 0 {
		t.Fatalf("collected evidence = %#v", collected)
	}
	if fixture.Provider.Requests() != 2 || fixture.Provider.Entries() != 0 {
		t.Fatalf("requests = %d, entries = %d", fixture.Provider.Requests(), fixture.Provider.Entries())
	}
	claims, err := NewAppraiser().Appraise(context.Background(), collected, attest.Options{EmulationRoot: fixture.PlatformKey})
	if err != nil || claims.Measurements["RIM"] != hex.EncodeToString(fixture.RIM) {
		t.Fatalf("collected evidence does not appraise: %#v, %v", claims, err)
	}

	fixture.Provider.FailReports(errors.New("RMM busy"))
	if _, err := attest.CollectEvidence(context.Background(), collector, fixture.Request); err == nil || !strings.Contains(err.Error(), "collect CCA token") || !strings.Contains(err.Error(), "RMM busy") {
		t.Fatalf("Collect error = %v", err)
	}
	if fixture.Provider.Entries() != 0 {
		t.Fatalf("a failed collection left %d entries", fixture.Provider.Entries())
	}

	empty := ccatest.NewTSM(TSMProvider, map[[64]byte][]byte{{}: {}})
	if _, _, err := NewCollectorWithProvider(empty).Collect(context.Background(), [64]byte{}); err == nil || !strings.Contains(err.Error(), "empty token") {
		t.Fatalf("Collect of an empty token = %v", err)
	}
	if ccatest.TSMProvider != TSMProvider {
		t.Fatalf("fixture provider %q", ccatest.TSMProvider)
	}
}
