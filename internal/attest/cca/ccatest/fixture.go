// Package ccatest builds Arm CCA evidence for tests: tokens signed with
// generated keys through veraison/ccatoken, and a stand-in for the kernel's
// TSM report interface that serves them.
package ccatest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/veraison/ccatoken"
	"github.com/veraison/ccatoken/platform"
	"github.com/veraison/ccatoken/realm"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/psatoken"
)

// TSMProvider is the provider name of the kernel's Arm CCA guest driver.
const TSMProvider = "arm_cca_guest"

// Platform lifecycle states of the fixture tokens.
const (
	LifecycleSecured = 0x3000
	LifecycleDebug   = 0x4000
)

// Realm token profiles of the fixture tokens. RealmProfileV2 is the one that
// the TF-RMM of the cca-emu target states; it adds the realm instance ID and
// the MEC policy to the claims of RealmProfileV1.
const (
	RealmProfileV1 = realm.ProfileName
	RealmProfileV2 = realm.ProfileNameV2
)

type Options struct {
	// Debug states a debug lifecycle state of the platform instead of
	// "secured".
	Debug bool
	// RealmProfile is the profile of the realm token; RealmProfileV1 when
	// empty.
	RealmProfile string
	// RIM is the realm initial measurement; 32 bytes of 0xc4 when empty.
	RIM []byte
	// Request is what the token binds; a fixed request when its nonce is empty.
	Request attest.Request
}

type Fixture struct {
	// Evidence is collected for Request.
	Evidence attest.Evidence
	Request  attest.Request
	RIM      []byte
	// PlatformKey is the public key that verifies the platform token, as a
	// PEM PUBLIC KEY block: the value of attest.Options.EmulationRoot.
	// PlatformCertificate holds the same key in a self-signed certificate.
	PlatformKey         []byte
	PlatformCertificate []byte
	// Provider answers a token request for the binding of Request only.
	Provider *TSM
	// Token is what Evidence.Report was signed from.
	Token Token
}

// New builds a signed CCA token whose realm challenge binds the request.
func New(t testing.TB, options Options) Fixture {
	t.Helper()
	request := options.Request
	if len(request.Nonce) == 0 {
		request = attest.Request{
			Nonce:    bytes.Repeat([]byte{0x6e}, 32),
			KeyHash:  bytes.Repeat([]byte{0x4b}, attest.KeyHashSize),
			UserData: []byte("fixture"),
		}
	}
	measurement := options.RIM
	if len(measurement) == 0 {
		measurement = bytes.Repeat([]byte{0xc4}, 32)
	}
	keyHash, err := attest.NormalizeKeyHash(request.KeyHash)
	if err != nil {
		t.Fatal(err)
	}
	binding := attest.Binding(keyHash, request.Nonce, request.UserData)

	token := Token{
		Challenge:    binding[:],
		RIM:          measurement,
		Lifecycle:    LifecycleSecured,
		PlatformKey:  GenerateKey(t),
		RealmKey:     GenerateKey(t),
		RealmProfile: options.RealmProfile,
	}
	if options.Debug {
		token.Lifecycle = LifecycleDebug
	}
	if token.RealmProfile == RealmProfileV2 {
		token.RealmInstanceID = realmInstanceID()
	}
	signed := token.Sign(t)
	return Fixture{
		Evidence: attest.Evidence{
			Version:  attest.EvidenceVersion,
			TEE:      "cca",
			Nonce:    request.Nonce,
			KeyHash:  request.KeyHash,
			UserData: request.UserData,
			Report:   signed,
		},
		Request:             request,
		RIM:                 measurement,
		PlatformKey:         PublicKeyPEM(t, &token.PlatformKey.PublicKey),
		PlatformCertificate: CertificatePEM(t, token.PlatformKey),
		Provider:            NewTSM(TSMProvider, map[[64]byte][]byte{binding: signed}),
		Token:               token,
	}
}

// Token describes a CCA attestation token to sign. The zero value of an
// optional field gives a token that verifies.
type Token struct {
	// Challenge is the 64-byte realm challenge.
	Challenge []byte
	RIM       []byte
	// Lifecycle is the platform lifecycle state claim.
	Lifecycle uint16
	// PlatformKey signs the platform token.
	PlatformKey *ecdsa.PrivateKey
	// RealmKey is the realm attestation key: its public half is a claim of
	// the realm token, and its hash is the challenge of the platform token.
	RealmKey *ecdsa.PrivateKey
	// RealmSigner signs the realm token instead of RealmKey.
	RealmSigner *ecdsa.PrivateKey
	// BoundKey is hashed into the challenge of the platform token instead
	// of the public half of RealmKey.
	BoundKey *ecdsa.PublicKey
	// RealmProfile is the profile of the realm token; RealmProfileV1 when
	// empty. A profile that the library does not know is stated in a token
	// with the claims of RealmProfileV1.
	RealmProfile string
	// RealmInstanceID and PrivateMEC are the claims that RealmProfileV2
	// adds. The instance ID is 0x01 and 32 bytes of 0x1e when empty; the
	// MEC policy is "shared" unless PrivateMEC is set.
	RealmInstanceID []byte
	PrivateMEC      bool
	// PlatformProfile is the profile of the platform token;
	// platform.ProfileName when empty.
	PlatformProfile string
}

func realmInstanceID() []byte {
	return append([]byte{0x01}, bytes.Repeat([]byte{0x1e}, 32)...)
}

// Sign returns the token as the CBOR collection of the signed platform and
// realm tokens.
func (token Token) Sign(t testing.TB) []byte {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var realmClaims realm.IClaims
	knownProfile := true
	switch token.RealmProfile {
	case "", RealmProfileV1:
		realmClaims = RealmClaims(t, token.Challenge, token.RIM, &token.RealmKey.PublicKey)
	case RealmProfileV2:
		realmClaims = newRealmClaims(t, RealmProfileV2, token.Challenge, token.RIM, &token.RealmKey.PublicKey)
		instance := token.RealmInstanceID
		if len(instance) == 0 {
			instance = realmInstanceID()
		}
		check(realmClaims.SetInstID(instance))
		policy := realm.MECPolicyShared
		if token.PrivateMEC {
			policy = realm.MECPolicyPrivate
		}
		check(realmClaims.SetMECPolicy(policy))
	default:
		realmClaims = RealmClaims(t, token.Challenge, token.RIM, &token.RealmKey.PublicKey)
		check(realmClaims.(*realm.Claims).Profile.Set(token.RealmProfile))
		knownProfile = false
	}

	platformProfile := token.PlatformProfile
	if platformProfile == "" {
		platformProfile = platform.ProfileName
	}
	platformClaims, err := platform.NewClaimsWithProfile(platformProfile)
	check(err)
	if platformProfile == platform.ProfileNameV2 {
		check(platformClaims.SetClientID(1))
	}
	check(platformClaims.SetSecurityLifeCycle(token.Lifecycle))
	check(platformClaims.SetImplID(bytes.Repeat([]byte{0x1d}, 32)))
	check(platformClaims.SetInstID(append([]byte{0x01}, bytes.Repeat([]byte{0x2e}, 32)...)))
	component, signer := bytes.Repeat([]byte{0x3f}, 32), bytes.Repeat([]byte{0x40}, 32)
	check(platformClaims.SetSoftwareComponents([]psatoken.ISwComponent{
		&psatoken.SwComponent{MeasurementValue: &component, SignerID: &signer},
	}))
	check(platformClaims.SetHashAlgID("sha-256"))
	check(platformClaims.SetConfig([]byte{0xcf, 0xcf, 0xcf, 0xcf}))

	// Either call sets the challenge of the platform token to the hash of
	// the realm public key claim. SetClaims validates the claims, which a
	// profile that the library does not know fails.
	var evidence ccatoken.Evidence
	if knownProfile {
		check(evidence.SetClaims(platformClaims, realmClaims))
	} else {
		evidence.SetUnvalidatedClaims(platformClaims, realmClaims)
	}
	if token.BoundKey != nil {
		bound := sha256.Sum256(COSEKey(t, token.BoundKey))
		check(platformClaims.SetNonce(bound[:]))
	}
	realmSigner := token.RealmSigner
	if realmSigner == nil {
		realmSigner = token.RealmKey
	}
	signed, err := evidence.Sign(signer384(t, token.PlatformKey), signer384(t, realmSigner))
	check(err)
	return signed
}

// RealmClaims returns the claims of a realm token of RealmProfileV1 with the
// given challenge, realm initial measurement and realm attestation key. The
// hash algorithm of the measurements and of the key binding is SHA-256.
func RealmClaims(t testing.TB, challenge, measurement []byte, key *ecdsa.PublicKey) realm.IClaims {
	t.Helper()
	return newRealmClaims(t, RealmProfileV1, challenge, measurement, key)
}

// newRealmClaims returns the claims that the realm profiles have in common.
func newRealmClaims(t testing.TB, profile string, challenge, measurement []byte, key *ecdsa.PublicKey) realm.IClaims {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	claims, err := realm.NewClaimsWithProfile(profile)
	check(err)
	check(claims.SetChallenge(challenge))
	check(claims.SetPersonalizationValue(bytes.Repeat([]byte{0x50}, 64)))
	check(claims.SetInitialMeasurement(measurement))
	extensible := make([][]byte, realm.LenRealmExtendedMeas)
	for index := range extensible {
		extensible[index] = make([]byte, len(measurement))
	}
	check(claims.SetExtensibleMeasurements(extensible))
	check(claims.SetHashAlgID("sha-256"))
	check(claims.SetPubKey(COSEKey(t, key)))
	check(claims.SetPubKeyHashAlgID("sha-256"))
	return claims
}

// GenerateKey returns a new ECDSA P-384 key, the kind that signs platform
// and realm tokens.
func GenerateKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signer384(t testing.TB, key *ecdsa.PrivateKey) cose.Signer {
	t.Helper()
	signer, err := cose.NewSigner(cose.AlgorithmES384, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// COSEKey encodes a P-384 public key as the COSE_Key that a realm token
// carries: key type, curve and the two coordinates.
func COSEKey(t testing.TB, key *ecdsa.PublicKey) []byte {
	t.Helper()
	size := (key.Curve.Params().BitSize + 7) / 8
	encoded, err := (&cose.Key{
		Type: cose.KeyTypeEC2,
		Params: map[any]any{
			cose.KeyLabelEC2Curve: cose.CurveP384,
			cose.KeyLabelEC2X:     key.X.FillBytes(make([]byte, size)),
			cose.KeyLabelEC2Y:     key.Y.FillBytes(make([]byte, size)),
		},
	}).MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// PublicKeyPEM encodes a public key as a PEM PUBLIC KEY block.
func PublicKeyPEM(t testing.TB, key crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// CertificatePEM returns a self-signed certificate of the key as a PEM
// CERTIFICATE block.
func CertificatePEM(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "CCA platform test key", Organization: []string{"test only"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
