package tdx

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
	"github.com/shore-technologies/teesta/internal/attest"
)

// ReportDataLink is the link of AppraiseQuote that compares the report
// data. Evidence that embeds a quote gives the link the name of what the
// report data binds there.
const ReportDataLink = "report-data"

// QuotedTD is what a TD quote copies from the TD report that it was issued
// for: the values that identify the TD and the TDX module. The registers
// have 48 bytes, the attributes and XFAM 8, the TEE TCB SVN 16 and the
// report data 64.
type QuotedTD struct {
	TEETCBSVN     []byte
	MRSEAM        []byte
	MRSignerSEAM  []byte
	Attributes    []byte
	XFAM          []byte
	MRTD          []byte
	MRConfigID    []byte
	MROwner       []byte
	MROwnerConfig []byte
	RTMRs         [4][]byte
	ReportData    []byte
}

// ParseQuotedTD decodes a version 4 TD quote and returns what it states
// about the TD. Nothing is verified.
func ParseQuotedTD(quote []byte) (QuotedTD, error) {
	parsed, err := parseQuote(quote)
	if err != nil {
		return QuotedTD{}, fmt.Errorf("parse TDX quote: %v", err)
	}
	body := parsed.GetTdQuoteBody()
	td := QuotedTD{
		TEETCBSVN:     body.GetTeeTcbSvn(),
		MRSEAM:        body.GetMrSeam(),
		MRSignerSEAM:  body.GetMrSignerSeam(),
		Attributes:    body.GetTdAttributes(),
		XFAM:          body.GetXfam(),
		MRTD:          body.GetMrTd(),
		MRConfigID:    body.GetMrConfigId(),
		MROwner:       body.GetMrOwner(),
		MROwnerConfig: body.GetMrOwnerConfig(),
		ReportData:    body.GetReportData(),
	}
	if len(body.GetRtmrs()) != len(td.RTMRs) {
		return QuotedTD{}, fmt.Errorf("parse TDX quote: the quote states %d runtime measurement registers, want %d", len(body.GetRtmrs()), len(td.RTMRs))
	}
	copy(td.RTMRs[:], body.GetRtmrs())
	return td, nil
}

// AppraiseQuote appraises a TD quote that other evidence embeds: a quote
// whose report data is not the binding of an evidence document but a value
// that the embedding evidence defines, such as the hash of the key of a
// virtual TPM.
//
// The quote is appraised as Appraise does it, with the same root, the same
// collateral and its cache, the same emulation root and the same policy, and
// its links have the same names and order: vendor-chain, report-signature,
// revocation when it is checked, tcb-status, then ReportDataLink in the
// place of freshness, then appraisal-policy.
func AppraiseQuote(ctx context.Context, report []byte, reportData [64]byte, options attest.Options) (attest.Claims, error) {
	return NewAppraiser().appraiseQuote(ctx, report, reportData, options)
}

func (appraiser *Appraiser) appraiseQuote(ctx context.Context, report []byte, reportData [64]byte, options attest.Options) (attest.Claims, error) {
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
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	quote, err := parseQuote(report)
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

	if !bytes.Equal(body.GetReportData(), reportData[:]) {
		return fail(ReportDataLink, errors.New("the report data of the TD quote is not the expected value"))
	}
	pass(ReportDataLink, "the report data of the TD quote is the expected value")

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
