package sevsnp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"github.com/shore-technologies/teesta/internal/attest"
)

// ReportDataLink is the link of AppraiseReport that compares the report
// data. Evidence that embeds a report gives the link the name of what the
// report data binds there.
const ReportDataLink = "report-data"

// AppraiseReport appraises an SEV-SNP report that other evidence embeds: a
// report whose report data is not the binding of an evidence document but a
// value that the embedding evidence defines, such as the hash of the key of
// a virtual TPM.
//
// The report is appraised as Appraise does it, with the same roots, the
// same collateral cache, the same emulation root and the same policy, and
// its links have the same names and order: vendor-chain, revocation when it
// is checked, report-signature, then ReportDataLink in the place of
// freshness, then appraisal-policy. The report is the 1184 bytes of the
// firmware, or those followed by the certificate table of an extended
// report. endorsementKey, when not empty, is the certificate of the key that
// signed the report (VCEK or VLEK) in DER, for a report without a table;
// without either, the certificate is fetched from AMD's key distribution
// service through the collateral cache.
func AppraiseReport(ctx context.Context, report, endorsementKey []byte, reportData [64]byte, options attest.Options) (attest.Claims, error) {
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
	var attestation *spb.Attestation
	var err error
	if len(report) == abi.ReportSize {
		var bare *spb.Report
		if bare, err = abi.ReportToProto(report); err == nil {
			attestation = &spb.Attestation{Report: bare}
		}
	} else {
		attestation, err = abi.ReportCertsToProto(report)
	}
	if err != nil {
		return fail("report-format", fmt.Errorf("parse SEV-SNP report: %v", err))
	}
	parsed := attestation.GetReport()
	signerInfo, err := abi.ParseSignerInfo(parsed.GetSignerInfo())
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
	if len(endorsementKey) != 0 {
		if attestation.CertificateChain == nil {
			attestation.CertificateChain = &spb.CertificateChain{}
		}
		switch {
		case len(attestation.CertificateChain.GetVcekCert()) != 0 || len(attestation.CertificateChain.GetVlekCert()) != 0:
			return fail("report-format", errors.New("the SEV-SNP report comes with a certificate table and with a separate endorsement key certificate"))
		case signerInfo.SigningKey == abi.VlekReportSigner:
			attestation.CertificateChain.VlekCert = endorsementKey
		default:
			attestation.CertificateChain.VcekCert = endorsementKey
		}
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
	if len(endorsementKey) != 0 {
		fillIssuers(attestation, signerInfo.SigningKey, verifyOptions.TrustedRoots)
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
	pass("report-signature", fmt.Sprintf("report version %d is signed by the %s", parsed.GetVersion(), claims.KeyType))

	if !bytes.Equal(parsed.GetReportData(), reportData[:]) {
		return fail(ReportDataLink, errors.New("the report data of the SEV-SNP report is not the expected value"))
	}
	pass(ReportDataLink, "the report data of the SEV-SNP report is the expected value")

	policy, err := abi.ParseSnpPolicy(parsed.GetPolicy())
	if err != nil {
		return fail("appraisal-policy", fmt.Errorf("parse SEV-SNP guest policy: %v", err))
	}
	claims.Debug = policy.Debug
	claims.TCB = tcbClaims(parsed)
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
		}{{"current", parsed.GetCurrentTcb()}, {"committed", parsed.GetCommittedTcb()}, {"launch", parsed.GetLaunchTcb()}, {"reported", parsed.GetReportedTcb()}} {
			if !tcbAtLeast(kds.DecomposeTCBVersion(kds.TCBVersion(item.value)), minimum) {
				return fail("appraisal-policy", fmt.Errorf("%s TCB 0x%016x is below the minimum %s", item.name, item.value, options.MinimumTCB))
			}
		}
		detail += "; TCB is at least " + options.MinimumTCB
	}
	pass("appraisal-policy", detail)

	claims.Measurements["LAUNCH_DIGEST"] = hex.EncodeToString(parsed.GetMeasurement())
	return claims, nil
}

// fillIssuers completes an attestation that comes with the certificate of
// its VCEK alone: with the product that the certificate names, which a
// report of version 2 does not state, and with the trusted ASK and ARK that
// issued the certificate, which the verifier would otherwise fetch from AMD
// only to compare them with the trusted ones.
func fillIssuers(attestation *spb.Attestation, key abi.ReportSigner, roots map[string][]*trust.AMDRootCerts) {
	if key != abi.VcekReportSigner {
		return
	}
	chain := attestation.GetCertificateChain()
	leaf, err := trust.ParseCert(chain.GetVcekCert())
	if err != nil {
		return
	}
	if attestation.Product == nil {
		if extensions, err := kds.VcekCertificateExtensions(leaf); err == nil {
			if product, err := kds.ParseProductName(extensions.ProductName, abi.VcekReportSigner); err == nil {
				attestation.Product = product
			}
		}
	}
	if len(chain.GetAskCert()) != 0 || len(chain.GetArkCert()) != 0 {
		return
	}
	for _, line := range productLines {
		for _, root := range roots[line] {
			certs := root.ProductCerts
			if certs == nil || certs.Ask == nil || certs.Ark == nil || leaf.CheckSignatureFrom(certs.Ask) != nil {
				continue
			}
			chain.AskCert, chain.ArkCert = certs.Ask.Raw, certs.Ark.Raw
			return
		}
	}
}
