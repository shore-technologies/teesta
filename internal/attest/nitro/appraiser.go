package nitro

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
)

// Profile describes the attestation documents of one AWS service. Nitro
// Enclaves and NitroTPM (Amazon EC2 instance attestation) issue the same
// document, signed under the same root; they differ in the field that
// carries the PCRs and in what the PCRs mean.
type Profile struct {
	// TEE is the evidence type of the documents.
	TEE string
	// Service is how messages name the service.
	Service string
	// KeyType is what Claims.KeyType says.
	KeyType string
	// PCRField is the field that carries the PCRs.
	PCRField string
	// DebugPCRs are the registers that are all zero in debug mode. A service
	// without a debug mode has none.
	DebugPCRs []int
	// Emulated says that an emulator issues unsigned documents of this
	// service, which attest.Options.AllowUnsigned may accept.
	Emulated bool
}

// profile is the document of a Nitro Enclave. An enclave that runs in debug
// mode reports PCR0, PCR1 and PCR2 as zeros. QEMU's nitro-enclave machine
// emulates the NSM of an enclave and does not sign.
var profile = Profile{
	TEE:       TEE,
	Service:   "Nitro Enclaves",
	KeyType:   "AWS Nitro Enclaves",
	PCRField:  "pcrs",
	DebugPCRs: []int{0, 1, 2},
	Emulated:  true,
}

type Appraiser struct{}

func NewAppraiser() *Appraiser {
	return &Appraiser{}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// Registers: the build records PCR0 to PCR2 of an enclave image, and PCR8
// when the image is signed.
func (appraiser *Appraiser) Registers() []string {
	return []string{"PCR0", "PCR1", "PCR2", "PCR8"}
}

// Appraise checks the attestation document of a Nitro Enclave against the
// AWS root pinned in the binary, or against options.EmulationRoot alone when
// that is set.
func (appraiser *Appraiser) Appraise(ctx context.Context, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	return Appraise(ctx, profile, evidence, options)
}

// Appraise checks an attestation document of the Nitro hypervisor the way
// AWS documents it in "Verifying the root of trust" and in the attestation
// process of aws-nitro-enclaves-nsm-api: the syntax of the fields, the
// certificate chain from the certificate of the document through its CA
// bundle to the root, and the COSE_Sign1 signature. It then checks that the
// document binds the evidence: public_key is the key hash, nonce is the
// SHA-256 of the nonce and the user data.
func Appraise(ctx context.Context, profile Profile, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	claims := attest.Claims{
		Measurements: map[string]string{},
		Rooted:       attest.RootedUnsigned,
	}
	fail := func(link string, err error) (attest.Claims, error) {
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: attest.StatusFail, Detail: err.Error()})
		return claims, err
	}
	record := func(link, status, detail string) {
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: status, Detail: detail})
	}
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	if evidence.TEE != profile.TEE {
		return fail("report-format", fmt.Errorf("the %s appraiser received %q evidence", profile.Service, evidence.TEE))
	}
	document, err := parse(evidence.Report, profile.PCRField)
	if err != nil {
		return fail("report-format", fmt.Errorf("parse %s attestation document: %v", profile.Service, err))
	}
	claims.KeyType = profile.KeyType

	if document.unsigned() {
		const what = "the document is not signed: it states COSE algorithm -1 and an all-zero certificate, CA bundle and signature, as QEMU's emulated NSM issues it"
		if !profile.Emulated {
			return fail("vendor-chain", fmt.Errorf("%s; no emulator issues %s documents", what, profile.Service))
		}
		if !options.AllowUnsigned {
			return fail("vendor-chain", fmt.Errorf("%s; --allow-unsigned accepts it, with a verdict that is rooted in nothing", what))
		}
		record("vendor-chain", attest.StatusNotChecked, what+"; there is no certificate chain")
		record("report-signature", attest.StatusNotChecked, what+"; nothing proves where it comes from")
	} else {
		// A certificate of a document lives for hours, so a document is
		// verified at the time that it states, which its signature covers.
		// A caller that fixes the time asks whether the chain is valid then.
		at, moment := document.timestamp, "the time of the document"
		if !options.Now.IsZero() {
			at, moment = options.Now, "the time given by the caller"
		}
		rooted := attest.RootedHardware
		rootDetail := "AWS Nitro root pinned in this binary"
		roots, err := pinnedRoots()
		if len(options.EmulationRoot) != 0 {
			rooted = attest.RootedEmulation
			rootDetail = "test-only emulation root, which is not the AWS Nitro root"
			roots, err = emulationRoots(options.EmulationRoot)
		}
		if err != nil {
			return fail("vendor-chain", err)
		}
		if err := ctx.Err(); err != nil {
			return claims, err
		}
		chain, err := document.chain(roots, at)
		if err != nil {
			return fail("vendor-chain", fmt.Errorf("certificate chain to the %s: %v", rootDetail, err))
		}
		chainDetail := fmt.Sprintf("the certificate of the document chains through the %d certificates of its CA bundle to the %s; the chain is valid at %s, %s",
			len(chain)-1, rootDetail, at.UTC().Format(time.RFC3339), moment)
		record("vendor-chain", attest.StatusPass, chainDetail)
		if err := document.verify(chain[0]); err != nil {
			return fail("report-signature", fmt.Errorf("the document is not signed by its certificate: %v", err))
		}
		claims.Rooted = rooted
		// The root first, as the other appraisers list a chain.
		for index := len(chain) - 1; index >= 0; index-- {
			claims.Chain = append(claims.Chain, describe(chain[index]))
		}
		record("report-signature", attest.StatusPass, "the COSE_Sign1 signature (ES384) is by the certificate of the document")
	}

	binding, err := evidence.Binding()
	if err != nil {
		return fail("freshness", err)
	}
	if !bytes.Equal(document.publicKey, binding[:attest.KeyHashSize]) {
		return fail("freshness", errors.New("public_key of the document is not the key hash of the evidence"))
	}
	if !bytes.Equal(document.nonce, binding[attest.KeyHashSize:]) {
		return fail("freshness", errors.New("nonce of the document does not bind the nonce and user data of the evidence"))
	}
	detail := "public_key is the key hash; nonce binds the nonce and user data"
	if document.userData != nil {
		detail += fmt.Sprintf("; the %d bytes of user_data in the document bind nothing", len(document.userData))
	}
	record("freshness", attest.StatusPass, detail)

	claims.TCB = map[string]string{
		"module-id": document.moduleID,
		"digest":    document.digest,
		"timestamp": document.timestamp.Format("2006-01-02T15:04:05.000Z07:00"),
	}
	// A register that holds a measurement is never all zero, so one zero
	// register among them is enough to call it debug mode.
	var zero, absent []int
	for _, index := range profile.DebugPCRs {
		value, exists := document.pcrs[index]
		switch {
		case !exists:
			absent = append(absent, index)
		case bytes.Equal(value, make([]byte, len(value))):
			zero = append(zero, index)
		}
	}
	if len(absent) != 0 {
		return fail("appraisal-policy", fmt.Errorf("the document does not report %s, which tell whether the enclave runs in debug mode", registerNames(absent)))
	}
	claims.Debug = len(zero) != 0
	if claims.Debug && !options.AllowDebug {
		return fail("appraisal-policy", fmt.Errorf("%s all zero: the enclave runs in debug mode", isOrAre(zero)))
	}
	if options.MinimumTCB != "" {
		return fail("appraisal-policy", fmt.Errorf("a minimum TCB (--min-tcb) cannot be checked for %s: the document states no TCB version to compare it with", profile.Service))
	}
	switch {
	case claims.Debug:
		detail = fmt.Sprintf("%s all zero: the enclave runs in debug mode, which was allowed by the caller", isOrAre(zero))
	case len(profile.DebugPCRs) != 0:
		detail = fmt.Sprintf("none of %s is all zero: the enclave does not run in debug mode", registerNames(profile.DebugPCRs))
	default:
		detail = fmt.Sprintf("a %s document states no debug mode and no TCB version; no minimum TCB was asked for", profile.Service)
	}
	record("appraisal-policy", attest.StatusPass, detail)

	for index, value := range document.pcrs {
		claims.Measurements[fmt.Sprintf("PCR%d", index)] = hex.EncodeToString(value)
	}
	return claims, nil
}

func isOrAre(indexes []int) string {
	if len(indexes) == 1 {
		return registerNames(indexes) + " is"
	}
	return registerNames(indexes) + " are"
}

// chain returns the certificates that verify the document, from the
// certificate of the document to the root. AWS defines the CA bundle as
// [root, intermediate 1, ..., intermediate N], and the path to validate as
// the certificate of the document, intermediate N to 1, and the root. The
// root of the bundle must be one of the trusted roots; the path is validated
// at the given time, without revocation, which AWS does not publish.
func (document *document) chain(roots []*x509.Certificate, at time.Time) ([]*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(document.certificate)
	if err != nil {
		return nil, fmt.Errorf("the certificate of the document is not an X.509 certificate: %v", err)
	}
	path := []*x509.Certificate{leaf}
	for index := len(document.bundle) - 1; index >= 0; index-- {
		certificate, err := x509.ParseCertificate(document.bundle[index])
		if err != nil {
			return nil, fmt.Errorf("CA bundle entry %d is not an X.509 certificate: %v", index, err)
		}
		path = append(path, certificate)
	}
	root := path[len(path)-1]
	trusted := false
	for _, candidate := range roots {
		trusted = trusted || bytes.Equal(candidate.Raw, root.Raw)
	}
	if !trusted {
		return nil, fmt.Errorf("the CA bundle starts with %q (sha256 %s), which is not the trusted root %q (sha256 %s)",
			root.Subject.String(), fingerprint(root), roots[0].Subject.String(), fingerprint(roots[0]))
	}
	for index := 0; index < len(path)-1; index++ {
		if err := path[index].CheckSignatureFrom(path[index+1]); err != nil {
			return nil, fmt.Errorf("%q is not issued by %q, the certificate before it in the CA bundle: %v",
				path[index].Subject.String(), path[index+1].Subject.String(), err)
		}
	}
	// What AWS asks of the key usages: every issuer may sign certificates,
	// and the certificate of the document may sign and is not a CA.
	for _, certificate := range path[1:] {
		if certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("%q may not sign certificates", certificate.Subject.String())
		}
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("the certificate of the document %q must be an end-entity certificate for digital signatures", leaf.Subject.String())
	}

	// The library validates the path: validity periods, basic constraints,
	// path lengths, name constraints and critical extensions.
	rootPool, intermediates := x509.NewCertPool(), x509.NewCertPool()
	rootPool.AddCert(root)
	for _, certificate := range path[1 : len(path)-1] {
		intermediates.AddCert(certificate)
	}
	found, err := leaf.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("at %s: %v", at.UTC().Format(time.RFC3339), err)
	}
	for _, candidate := range found {
		if samePath(candidate, path) {
			return path, nil
		}
	}
	return nil, errors.New("the certificates verify in another order than that of the CA bundle")
}

func samePath(left, right []*x509.Certificate) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !bytes.Equal(left[index].Raw, right[index].Raw) {
			return false
		}
	}
	return true
}

// verify checks the COSE_Sign1 signature: ECDSA with P-384 and SHA-384 over
// the Sig_structure, as r and s of 48 bytes each.
func (document *document) verify(certificate *x509.Certificate) error {
	if document.algorithm != algorithmES384 {
		return fmt.Errorf("COSE algorithm %d is not ES384 (%d)", document.algorithm, algorithmES384)
	}
	key, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA || key.Curve != elliptic.P384() {
		return errors.New("the certificate does not hold an ECDSA P-384 key, which ES384 needs")
	}
	if len(document.signature) != signatureES384Size {
		return fmt.Errorf("the signature is %d bytes; an ES384 signature is %d", len(document.signature), signatureES384Size)
	}
	digest := sha512.Sum384(document.signedData())
	r := new(big.Int).SetBytes(document.signature[:signatureES384Size/2])
	s := new(big.Int).SetBytes(document.signature[signatureES384Size/2:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return errors.New("the signature does not verify")
	}
	return nil
}

func describe(certificate *x509.Certificate) attest.CertificateInfo {
	return attest.CertificateInfo{
		Subject:     certificate.Subject.String(),
		Fingerprint: fingerprint(certificate),
		NotBefore:   certificate.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    certificate.NotAfter.UTC().Format(time.RFC3339),
	}
}
