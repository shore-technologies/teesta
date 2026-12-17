package tdx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
	"github.com/shore-technologies/teesta/internal/attest"
)

// tdAttributeDebug is the DEBUG bit of the TD attributes: the host can read
// and change the memory and the CPU state of such a TD.
const tdAttributeDebug = 1

// TCBStatusUpToDate is the only TCB status of Intel's collateral that passes.
const TCBStatusUpToDate = string(pcs.TcbComponentStatusUpToDate)

type Appraiser struct {
	// roots returns the trusted roots of evidence that is appraised without
	// an emulation root: Intel's pinned root, unless a test replaces it.
	roots func() (*x509.CertPool, error)
}

func NewAppraiser() *Appraiser {
	return &Appraiser{roots: pinnedRoots}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// Registers: a TD quote states the build-time measurement of the TD and its
// four runtime measurement registers.
func (appraiser *Appraiser) Registers() []string {
	return []string{"MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3"}
}

// parseQuote decodes a version 4 TD quote with an ECDSA P-256 attestation
// key, the only format that the verifier handles.
func parseQuote(report []byte) (quote *pb.QuoteV4, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			quote, err = nil, fmt.Errorf("malformed TDX quote: %v", recovered)
		}
	}()
	if len(report) < abi.QuoteMinSize {
		return nil, fmt.Errorf("a TDX quote has at least %d bytes, got %d", abi.QuoteMinSize, len(report))
	}
	if version := binary.LittleEndian.Uint16(report[0:2]); version != abi.QuoteVersion {
		return nil, fmt.Errorf("quote version %d is not supported: only version %d TDX quotes are appraised", version, abi.QuoteVersion)
	}
	if keyType := binary.LittleEndian.Uint16(report[2:4]); keyType != abi.AttestationKeyType {
		return nil, fmt.Errorf("attestation key type %d is not supported: only ECDSA P-256 keys (type %d) are appraised", keyType, abi.AttestationKeyType)
	}
	if teeType := binary.LittleEndian.Uint32(report[4:8]); teeType != abi.TeeTDX {
		return nil, fmt.Errorf("the quote is not of a TDX guest: TEE type 0x%x, want 0x%x", teeType, abi.TeeTDX)
	}
	parsed, err := abi.QuoteToProto(report)
	if err != nil {
		return nil, err
	}
	quote, ok := parsed.(*pb.QuoteV4)
	if !ok || quote == nil {
		return nil, fmt.Errorf("unsupported quote type %T", parsed)
	}
	return quote, nil
}

// verifyQuote runs the verifier of go-tdx-guest.
func verifyQuote(quote *pb.QuoteV4, options *verify.Options) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("malformed TDX quote: %v", recovered)
		}
	}()
	return verify.TdxQuote(quote, options)
}

// signatureErrors are the errors of the verifier that concern the signatures
// of the quote. The verifier reports them after the certificate chain passed.
var signatureErrors = []string{
	"attestation key in the quote is invalid",
	"unable to convert QuoteV4's signature",
	"could not get message digest",
	verify.ErrHashVerificationFail.Error(),
	"error verifying QE report signature",
	"error verifying QE report data",
}

func isSignatureError(err error) bool {
	for _, message := range signatureErrors {
		if strings.Contains(err.Error(), message) {
			return true
		}
	}
	return false
}

// Appraise checks a TD quote against the Intel SGX Root CA pinned in the
// binary, or against options.EmulationRoot alone when that is set.
func (appraiser *Appraiser) Appraise(ctx context.Context, evidence attest.Evidence, options attest.Options) (attest.Claims, error) {
	claims := attest.Claims{
		Measurements: map[string]string{},
		Rooted:       attest.RootedUnsigned,
	}
	fail := func(link string, err error) (attest.Claims, error) {
		claims.Measurements = map[string]string{}
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: attest.StatusFail, Detail: err.Error()})
		return claims, err
	}
	pass := func(link, detail string) {
		claims.Links = append(claims.Links, attest.Link{Name: link, Status: attest.StatusPass, Detail: detail})
	}
	if evidence.TEE != TEE {
		return fail("report-format", fmt.Errorf("the TDX appraiser received %q evidence", evidence.TEE))
	}
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	quote, err := parseQuote(evidence.Report)
	if err != nil {
		return fail("report-format", fmt.Errorf("parse TDX quote: %v", err))
	}
	claims.KeyType = "Intel PCK"

	now := options.Now
	if now.IsZero() {
		now = time.Now()
	}
	emulation := len(options.EmulationRoot) != 0
	rooted := attest.RootedHardware
	chainDetail := "Intel SGX Root CA pinned in this binary"
	var roots *x509.CertPool
	if emulation {
		if roots, err = emulationRoots(options.EmulationRoot); err != nil {
			return fail("vendor-chain", err)
		}
		rooted = attest.RootedEmulation
		chainDetail = "test-only emulation root; not an Intel root"
	} else {
		load := appraiser.roots
		if load == nil {
			load = pinnedRoots
		}
		if roots, err = load(); err != nil {
			return fail("vendor-chain", err)
		}
	}

	// Without collateral the verifier checks the certificate chain, the
	// signature of the PCK key on the QE report, the hash of the attestation
	// key in the QE report and the signature of that key on the quote.
	if err := verifyQuote(quote, &verify.Options{Now: now, TrustedRoots: roots}); err != nil {
		if isSignatureError(err) {
			pass("vendor-chain", fmt.Sprintf("PCK certificate chains to the %s", chainDetail))
			return fail("report-signature", fmt.Errorf("the quote is not signed by a key that the PCK certifies: %v", err))
		}
		return fail("vendor-chain", fmt.Errorf("PCK certificate chain: %v", err))
	}
	claims.Rooted = rooted
	claims.Chain = certificateInfo(quote)
	pass("vendor-chain", fmt.Sprintf("PCK certificate chains to the %s", chainDetail))
	pass("report-signature", "the PCK key signs the QE report, the QE report binds the attestation key, and that key signs the quote")

	body := quote.GetTdQuoteBody()
	claims.TCB = tcbClaims(quote)
	if emulation {
		claims.Links = append(claims.Links, attest.Link{Name: "tcb-status", Status: attest.StatusNotChecked,
			Detail: "an emulated platform has no Intel TCB collateral; its TCB status is not evaluated"})
	} else {
		if err := ctx.Err(); err != nil {
			return claims, err
		}
		getter := &CachedGetter{ToolsDir: options.ToolsDir, CollateralDir: options.CollateralDir, Offline: options.CollateralDir != "", Context: ctx}
		err := verifyQuote(quote, &verify.Options{
			GetCollateral:    true,
			CheckRevocations: options.CheckRevocation,
			Getter:           getter,
			Now:              now,
			TrustedRoots:     roots,
		})
		if ctxErr := ctx.Err(); ctxErr != nil {
			return claims, ctxErr
		}
		switch {
		case err == nil:
		case getter.failure != nil && isRevocationList(getter.failureURL):
			return fail("revocation", fmt.Errorf("revocation was not checked: Intel's revocation list is unavailable: %v", getter.failure))
		case getter.failure != nil:
			return fail("tcb-status", fmt.Errorf("the TCB status was not evaluated: Intel's collateral is unavailable: %v", getter.failure))
		case options.CheckRevocation && (strings.Contains(err.Error(), "CRL") || strings.Contains(err.Error(), "revoked")):
			return fail("revocation", fmt.Errorf("revocation check: %v", err))
		default:
			return fail("tcb-status", fmt.Errorf("Intel's collateral does not rate the platform %s: %v", TCBStatusUpToDate, err))
		}
		if options.CheckRevocation {
			pass("revocation", "the PCK certificate and its issuers are not on Intel's revocation lists")
		}
		claims.TCB["status"] = TCBStatusUpToDate
		pass("tcb-status", fmt.Sprintf("Intel's TCB info and QE identity rate the platform, the TDX module and the quoting enclave %s (%s)", TCBStatusUpToDate, getter))
	}

	binding, err := evidence.Binding()
	if err != nil {
		return fail("freshness", err)
	}
	if !bytes.Equal(body.GetReportData(), binding[:]) {
		return fail("freshness", errors.New("report data does not bind the key hash, nonce and user data of the evidence"))
	}
	pass("freshness", "report data binds the key hash, nonce and user data")

	attributes := binary.LittleEndian.Uint64(body.GetTdAttributes())
	claims.Debug = attributes&tdAttributeDebug != 0
	policy := &validate.Options{}
	detail := "debug is disabled"
	if options.MinimumTCB != "" {
		minimum, err := parseTCB(options.MinimumTCB)
		if err != nil {
			return fail("appraisal-policy", fmt.Errorf("minimum TCB: %v", err))
		}
		policy.TdQuoteBodyOptions.MinimumTeeTcbSvn = minimum
	}
	if err := validate.TdxQuote(quote, policy); err != nil {
		return fail("appraisal-policy", fmt.Errorf("TD quote policy: %v", err))
	}
	if claims.Debug && !options.AllowDebug {
		return fail("appraisal-policy", errors.New("the TD attributes allow debugging"))
	}
	if claims.Debug {
		detail = "debug is enabled and was allowed by the caller"
	}
	if options.MinimumTCB != "" {
		detail += "; every component of the TEE TCB SVN is at least that of " + options.MinimumTCB
	}
	pass("appraisal-policy", detail)

	claims.Measurements["MRTD"] = hex.EncodeToString(body.GetMrTd())
	for index, register := range body.GetRtmrs() {
		claims.Measurements[fmt.Sprintf("RTMR%d", index)] = hex.EncodeToString(register)
	}
	return claims, nil
}

// parseTCB reads a minimum TEE TCB SVN: 16 bytes in hexadecimal, one
// security version number per component, in the order of the quote.
func parseTCB(value string) ([]byte, error) {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	minimum, err := hex.DecodeString(value)
	if err != nil || len(minimum) != abi.TeeTcbSvnSize {
		return nil, fmt.Errorf("expected the %d bytes of a TEE TCB SVN as %d hexadecimal digits, got %q", abi.TeeTcbSvnSize, 2*abi.TeeTcbSvnSize, value)
	}
	return minimum, nil
}

func isRevocationList(rawURL string) bool {
	return strings.Contains(rawURL, "/pckcrl") || strings.HasSuffix(rawURL, ".der") || strings.HasSuffix(rawURL, ".crl")
}

func tcbClaims(quote *pb.QuoteV4) map[string]string {
	header, body := quote.GetHeader(), quote.GetTdQuoteBody()
	tcb := map[string]string{
		"tee-tcb-svn":    hex.EncodeToString(body.GetTeeTcbSvn()),
		"mrseam":         hex.EncodeToString(body.GetMrSeam()),
		"mrsigner-seam":  hex.EncodeToString(body.GetMrSignerSeam()),
		"td-attributes":  fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(body.GetTdAttributes())),
		"xfam":           fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(body.GetXfam())),
		"qe-vendor-id":   hex.EncodeToString(header.GetQeVendorId()),
		"quote-qe-svn":   fmt.Sprintf("%d", binary.LittleEndian.Uint16(header.GetQeSvn())),
		"quote-pce-svn":  fmt.Sprintf("%d", binary.LittleEndian.Uint16(header.GetPceSvn())),
		"qe-report-svn":  fmt.Sprintf("%d", quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvSvn()),
		"qe-report-prod": fmt.Sprintf("%d", quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvProdId()),
	}
	for name, value := range map[string][]byte{
		"mr-config-id":    body.GetMrConfigId(),
		"mr-owner":        body.GetMrOwner(),
		"mr-owner-config": body.GetMrOwnerConfig(),
	} {
		if len(bytes.Trim(value, "\x00")) != 0 {
			tcb[name] = hex.EncodeToString(value)
		}
	}
	if certificates := quoteCertificates(quote); len(certificates) != 0 {
		if extensions, err := pcs.PckCertificateExtensions(certificates[0]); err == nil {
			tcb["pck-fmspc"] = extensions.FMSPC
			tcb["pck-pce-id"] = extensions.PCEID
			tcb["pck-cpu-svn"] = hex.EncodeToString(extensions.TCB.CPUSvn)
			tcb["pck-pce-svn"] = fmt.Sprintf("%d", extensions.TCB.PCESvn)
		}
	}
	return tcb
}

// quoteCertificates returns the certificates that the quote carries: the PCK
// certificate, its issuer and the root.
func quoteCertificates(quote *pb.QuoteV4) []*x509.Certificate {
	data := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certificates
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return certificates
		}
		certificates = append(certificates, certificate)
	}
}

// certificateInfo describes the chain that verified the quote, from the root
// to the PCK certificate.
func certificateInfo(quote *pb.QuoteV4) []attest.CertificateInfo {
	certificates := quoteCertificates(quote)
	chain := make([]attest.CertificateInfo, 0, len(certificates))
	for index := len(certificates) - 1; index >= 0; index-- {
		chain = append(chain, describe(certificates[index]))
	}
	return chain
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
