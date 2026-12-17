package cca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/veraison/ccatoken"
	"github.com/veraison/ccatoken/platform"
	"github.com/veraison/ccatoken/realm"
	"github.com/veraison/psatoken"
)

type Appraiser struct{}

func NewAppraiser() *Appraiser {
	return &Appraiser{}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// Registers: a CCA realm token states the realm initial measurement.
func (appraiser *Appraiser) Registers() []string {
	return []string{"RIM"}
}

// Appraise checks a CCA attestation token against the platform public key in
// options.EmulationRoot. No Arm vendor root is pinned in the binary: without
// that key the platform token cannot be verified, and with it the evidence
// is never rooted in hardware.
func (appraiser *Appraiser) Appraise(ctx context.Context, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	claims := attest.Claims{
		Measurements: map[string]string{},
		Rooted:       attest.RootedUnsigned,
	}
	fail := func(link string, err error) (attest.Claims, error) {
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: attest.StatusFail, Detail: err.Error()})
		return claims, err
	}
	pass := func(link, detail string) {
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: attest.StatusPass, Detail: detail})
	}
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	if evidence.TEE != TEE {
		return fail("report-format", fmt.Errorf("the CCA appraiser received %q evidence", evidence.TEE))
	}
	token, err := decode(evidence.Report)
	if err != nil {
		return fail("report-format", fmt.Errorf("parse CCA token: %v", err))
	}
	// The library decodes the realm profiles 1.0.0 and 2.0.0. A realm token
	// without a profile is in the format that preceded the profile claim,
	// which the library verifies too.
	if _, err := token.RealmClaims.GetProfile(); err != nil && !errors.Is(err, psatoken.ErrOptionalClaimMissing) {
		return fail("report-format", fmt.Errorf("unsupported CCA realm token profile: %v", err))
	}
	measurement, err := token.RealmClaims.GetInitialMeasurement()
	if err != nil {
		return fail("report-format", fmt.Errorf("parse CCA realm initial measurement: %v", err))
	}
	claims.KeyType = "platform key"

	if len(options.EmulationRoot) == 0 {
		return fail("vendor-chain", errors.New("a platform public key is required to verify a CCA platform token and no Arm vendor root is pinned in this binary; pass the key as a PEM public key or certificate with --emulation-root FILE"))
	}
	key, err := platformKey(options.EmulationRoot)
	if err != nil {
		return fail("vendor-chain", err)
	}
	chainDetail := fmt.Sprintf("the platform token is signed by the %s that the caller supplied; that key is not an Arm vendor root", key.description)
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	if err := verify(token, key.public); err != nil {
		// The library verifies the platform token first, then the realm
		// token and the binding of its key.
		if realmFailure(err) {
			pass("vendor-chain", chainDetail)
			return fail("report-signature", fmt.Errorf("the realm token is not signed by a realm attestation key that the platform token binds: %v", err))
		}
		return fail("vendor-chain", fmt.Errorf("the platform token is not signed by the supplied platform key: %v", err))
	}
	claims.Rooted = attest.RootedEmulation
	if key.certificate != nil {
		claims.Chain = []attest.CertificateInfo{describe(key.certificate)}
	}
	pass("vendor-chain", chainDetail)
	keyHashAlgorithm, err := token.RealmClaims.GetPubKeyHashAlgID()
	if err != nil {
		return fail("report-signature", fmt.Errorf("realm public key hash algorithm: %v", err))
	}
	pass("report-signature", fmt.Sprintf("the realm token is signed by the realm attestation key it carries, and the challenge of the platform token is the %s hash of that key", keyHashAlgorithm))

	binding, err := evidence.Binding()
	if err != nil {
		return fail("freshness", err)
	}
	challenge, err := token.RealmClaims.GetChallenge()
	if err != nil {
		return fail("freshness", fmt.Errorf("realm challenge: %v", err))
	}
	if !bytes.Equal(challenge, binding[:]) {
		return fail("freshness", errors.New("the realm challenge does not bind the key hash, nonce and user data of the evidence"))
	}
	pass("freshness", "the realm challenge binds the key hash, nonce and user data")

	lifecycle, err := token.PlatformClaims.GetSecurityLifeCycle()
	if err != nil {
		return fail("appraisal-policy", fmt.Errorf("platform lifecycle state: %v", err))
	}
	state := platform.LifeCycleToState(lifecycle)
	claims.Debug = state != platform.StateSecured
	claims.TCB = tcbClaims(token, lifecycle)
	if claims.Debug && !options.AllowDebug {
		return fail("appraisal-policy", fmt.Errorf("the platform lifecycle state is %s (0x%04x), not secured", state, lifecycle))
	}
	if options.MinimumTCB != "" {
		return fail("appraisal-policy", errors.New("a minimum TCB (--min-tcb) cannot be checked for Arm CCA: the token states no TCB version to compare it with"))
	}
	detail := fmt.Sprintf("the platform lifecycle state is secured (0x%04x)", lifecycle)
	if claims.Debug {
		detail = fmt.Sprintf("the platform lifecycle state is %s (0x%04x), not secured, and was allowed by the caller", state, lifecycle)
	}
	pass("appraisal-policy", detail)

	claims.Measurements["RIM"] = hex.EncodeToString(measurement)
	return claims, nil
}

// decode parses the token and validates the claims of its two parts. The
// library panics on some truncated input, which is an error here.
func decode(report []byte) (token *ccatoken.Evidence, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			token, err = nil, fmt.Errorf("malformed CBOR (%v)", recovered)
		}
	}()
	return ccatoken.DecodeAndValidateEvidenceFromCBOR(report)
}

// verify checks the signature of the platform token under the key, the
// signature of the realm token under the realm attestation key that it
// carries, and that the challenge of the platform token is the hash of that
// key.
func verify(token *ccatoken.Evidence, key crypto.PublicKey) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("malformed token (%v)", recovered)
		}
	}()
	return token.Verify(key)
}

// realmFailure reports whether the library rejected the realm token or its
// binding to the platform token, which it checks after the signature of the
// platform token. Any other error counts against the platform token.
func realmFailure(err error) bool {
	for _, prefix := range []string{
		"missing CCA realm Token",
		"extracting RAK",
		"extracting realm profile",
		"decoding RAK",
		"unable to verify realm token",
		"binding verification failed",
	} {
		if strings.HasPrefix(err.Error(), prefix) {
			return true
		}
	}
	return false
}

func tcbClaims(token *ccatoken.Evidence, lifecycle uint16) map[string]string {
	tcb := map[string]string{
		"lifecycle": fmt.Sprintf("%s (0x%04x)", platform.LifeCycleToState(lifecycle), lifecycle),
	}
	if profile, err := token.PlatformClaims.GetProfile(); err == nil {
		tcb["platform-profile"] = profile
	}
	if implementation, err := token.PlatformClaims.GetImplID(); err == nil {
		tcb["implementation-id"] = hex.EncodeToString(implementation)
	}
	if instance, err := token.PlatformClaims.GetInstID(); err == nil {
		tcb["instance-id"] = hex.EncodeToString(instance)
	}
	if algorithm, err := token.RealmClaims.GetHashAlgID(); err == nil {
		tcb["realm-hash-algorithm"] = algorithm
	}
	// The realm profile 2.0.0 adds the realm instance ID and the MEC policy,
	// which the library has validated. Both are reported and neither is
	// appraised: there is no reference to compare them with.
	if instance, err := token.RealmClaims.GetInstID(); err == nil {
		tcb["realm-instance-id"] = hex.EncodeToString(instance)
	}
	if policy, err := token.RealmClaims.GetMECPolicy(); err == nil {
		tcb["realm-mec-policy"] = mecPolicy(policy)
	}
	return tcb
}

func mecPolicy(policy realm.MECPolicy) string {
	switch policy {
	case realm.MECPolicyShared:
		return "shared"
	case realm.MECPolicyPrivate:
		return "private"
	}
	return fmt.Sprintf("%d", policy)
}

type suppliedKey struct {
	public      crypto.PublicKey
	description string
	certificate *x509.Certificate
}

// platformKey reads the platform public key from a PEM file that holds one
// PUBLIC KEY block, or one CERTIFICATE block whose public key it is.
func platformKey(data []byte) (suppliedKey, error) {
	const expected = "the platform key must be one PEM block of type PUBLIC KEY or CERTIFICATE"
	var key suppliedKey
	blocks := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		blocks++
		switch block.Type {
		case "PUBLIC KEY":
			public, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return suppliedKey{}, fmt.Errorf("parse platform public key: %v", err)
			}
			key = suppliedKey{public: public}
		case "CERTIFICATE":
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return suppliedKey{}, fmt.Errorf("parse platform key certificate: %v", err)
			}
			key = suppliedKey{public: certificate.PublicKey, certificate: certificate}
		default:
			return suppliedKey{}, fmt.Errorf("%s, got a %s block", expected, block.Type)
		}
	}
	switch {
	case blocks == 0:
		return suppliedKey{}, errors.New(expected + ", got no PEM block")
	case blocks > 1:
		return suppliedKey{}, fmt.Errorf("%s, got %d blocks", expected, blocks)
	}
	encoded, err := x509.MarshalPKIXPublicKey(key.public)
	if err != nil {
		return suppliedKey{}, fmt.Errorf("unsupported platform public key: %v", err)
	}
	fingerprint := sha256.Sum256(encoded)
	key.description = fmt.Sprintf("%s public key (sha256 %s)", keyAlgorithm(key.public), hex.EncodeToString(fingerprint[:]))
	return key, nil
}

func keyAlgorithm(key crypto.PublicKey) string {
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + key.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", key.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", key)
}

func describe(certificate *x509.Certificate) attest.CertificateInfo {
	fingerprint := sha256.Sum256(certificate.Raw)
	return attest.CertificateInfo{
		Subject:     certificate.Subject.String(),
		Fingerprint: hex.EncodeToString(fingerprint[:]),
		NotBefore:   certificate.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    certificate.NotAfter.UTC().Format(time.RFC3339),
	}
}
