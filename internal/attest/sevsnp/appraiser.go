package sevsnp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"github.com/shore-technologies/teesta/internal/attest"
)

type Appraiser struct{}

func NewAppraiser() *Appraiser {
	return &Appraiser{}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// Registers: an SEV-SNP report states one launch measurement.
func (appraiser *Appraiser) Registers() []string {
	return []string{"LAUNCH_DIGEST"}
}

// Appraise checks an SEV-SNP report against AMD's roots pinned in the
// binary, or against options.EmulationRoot alone when that is set.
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
	if evidence.TEE != TEE {
		return fail("report-format", fmt.Errorf("the SEV-SNP appraiser received %q evidence", evidence.TEE))
	}
	attestation, err := abi.ReportCertsToProto(evidence.Report)
	if err != nil {
		return fail("report-format", fmt.Errorf("parse SEV-SNP report: %v", err))
	}
	report := attestation.GetReport()
	signerInfo, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return fail("report-format", fmt.Errorf("parse SEV-SNP signer information: %v", err))
	}
	switch signerInfo.SigningKey {
	case abi.VcekReportSigner:
		claims.KeyType = "VCEK"
	case abi.VlekReportSigner:
		claims.KeyType = "VLEK"
	default:
		return fail("report-format", fmt.Errorf("SEV-SNP report is signed with unsupported key type %v", signerInfo.SigningKey))
	}

	verifyOptions := verify.DefaultOptions()
	verifyOptions.CheckRevocations = options.CheckRevocation
	if !options.Now.IsZero() {
		verifyOptions.Now = options.Now
	}
	rooted := attest.RootedHardware
	chainDetail := "AMD root pinned in this binary"
	if len(options.EmulationRoot) != 0 {
		roots, err := emulationRoots(options.EmulationRoot)
		if err != nil {
			return fail("vendor-chain", err)
		}
		verifyOptions.TrustedRoots = roots
		verifyOptions.DisableCertFetching = true
		verifyOptions.CheckRevocations = false
		rooted = attest.RootedEmulation
		chainDetail = "test-only emulation root; not an AMD root"
	} else {
		roots, err := pinnedRoots()
		if err != nil {
			return fail("vendor-chain", err)
		}
		verifyOptions.TrustedRoots = roots
		verifyOptions.Getter = CachedGetter{
			ToolsDir:      options.ToolsDir,
			CollateralDir: options.CollateralDir,
			Offline:       options.CollateralDir != "",
		}
	}
	if err := verify.SnpAttestationContext(ctx, attestation, verifyOptions); err != nil {
		// The library checks the report signature last, after the chain.
		if strings.Contains(err.Error(), "report signature") {
			pass("vendor-chain", fmt.Sprintf("%s certificate chains to the %s", claims.KeyType, chainDetail))
			return fail("report-signature", fmt.Errorf("the report is not signed by the %s: %v", claims.KeyType, err))
		}
		return fail("vendor-chain", fmt.Errorf("%s certificate chain: %v", claims.KeyType, err))
	}
	claims.Rooted = rooted
	claims.Chain = certificateInfo(attestation.GetCertificateChain(), signerInfo.SigningKey, verifyOptions.TrustedRoots)
	pass("vendor-chain", fmt.Sprintf("%s certificate chains to the %s", claims.KeyType, chainDetail))
	if verifyOptions.CheckRevocations {
		pass("revocation", "the endorsement key certificate is not on AMD's revocation list")
	}
	pass("report-signature", fmt.Sprintf("report version %d is signed by the %s", report.GetVersion(), claims.KeyType))

	binding, err := evidence.Binding()
	if err != nil {
		return fail("freshness", err)
	}
	if !bytes.Equal(report.GetReportData(), binding[:]) {
		return fail("freshness", errors.New("report data does not bind the key hash, nonce and user data of the evidence"))
	}
	pass("freshness", "report data binds the key hash, nonce and user data")

	policy, err := abi.ParseSnpPolicy(report.GetPolicy())
	if err != nil {
		return fail("appraisal-policy", fmt.Errorf("parse SEV-SNP guest policy: %v", err))
	}
	claims.Debug = policy.Debug
	claims.TCB = tcbClaims(report)
	if policy.Debug && !options.AllowDebug {
		return fail("appraisal-policy", errors.New("the guest policy allows debugging"))
	}
	detail := "debug is disabled"
	if policy.Debug {
		detail = "debug is enabled and was allowed by the caller"
	}
	if options.MinimumTCB != "" {
		minimum, err := parseTCB(options.MinimumTCB)
		if err != nil {
			return fail("appraisal-policy", fmt.Errorf("minimum TCB: %v", err))
		}
		for _, item := range []struct {
			name  string
			value uint64
		}{{"current", report.GetCurrentTcb()}, {"committed", report.GetCommittedTcb()}, {"launch", report.GetLaunchTcb()}, {"reported", report.GetReportedTcb()}} {
			if !tcbAtLeast(kds.DecomposeTCBVersion(kds.TCBVersion(item.value)), minimum) {
				return fail("appraisal-policy", fmt.Errorf("%s TCB 0x%016x is below the minimum %s", item.name, item.value, options.MinimumTCB))
			}
		}
		detail += "; TCB is at least " + options.MinimumTCB
	}
	pass("appraisal-policy", detail)

	claims.Measurements["LAUNCH_DIGEST"] = hex.EncodeToString(report.GetMeasurement())
	return claims, nil
}

func parseTCB(value string) (kds.TCBParts, error) {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	if len(value) != 16 {
		return kds.TCBParts{}, fmt.Errorf("expected 16 hexadecimal digits, got %q", value)
	}
	parsed, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		return kds.TCBParts{}, fmt.Errorf("expected 16 hexadecimal digits, got %q", value)
	}
	return kds.DecomposeTCBVersion(kds.TCBVersion(parsed)), nil
}

func tcbAtLeast(value, minimum kds.TCBParts) bool {
	return value.BlSpl >= minimum.BlSpl && value.TeeSpl >= minimum.TeeSpl &&
		value.SnpSpl >= minimum.SnpSpl && value.UcodeSpl >= minimum.UcodeSpl
}

func tcbClaims(report *spb.Report) map[string]string {
	return map[string]string{
		"current":   fmt.Sprintf("0x%016x", report.GetCurrentTcb()),
		"committed": fmt.Sprintf("0x%016x", report.GetCommittedTcb()),
		"launch":    fmt.Sprintf("0x%016x", report.GetLaunchTcb()),
		"reported":  fmt.Sprintf("0x%016x", report.GetReportedTcb()),
	}
}

// certificateInfo describes the chain that verified the report: the
// endorsement key certificate of the evidence and the trusted intermediate
// and root that issued it.
func certificateInfo(chain *spb.CertificateChain, key abi.ReportSigner, roots map[string][]*trust.AMDRootCerts) []attest.CertificateInfo {
	data := chain.GetVcekCert()
	if key == abi.VlekReportSigner {
		data = chain.GetVlekCert()
	}
	leaf, err := trust.ParseCert(data)
	if err != nil {
		return nil
	}
	for _, line := range productLines {
		for _, root := range roots[line] {
			if root.ProductCerts == nil {
				continue
			}
			intermediate := root.ProductCerts.Ask
			if key == abi.VlekReportSigner {
				intermediate = root.ProductCerts.Asvk
			}
			if intermediate == nil || root.ProductCerts.Ark == nil || leaf.CheckSignatureFrom(intermediate) != nil {
				continue
			}
			return []attest.CertificateInfo{describe(root.ProductCerts.Ark), describe(intermediate), describe(leaf)}
		}
	}
	return []attest.CertificateInfo{describe(leaf)}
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
