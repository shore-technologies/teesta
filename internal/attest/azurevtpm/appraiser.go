package azurevtpm

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
)

type Appraiser struct {
	// snp and td appraise the hardware report; tests replace them.
	snp func(ctx context.Context, report, endorsementKey []byte, reportData [64]byte, options attest.Options) (attest.Claims, error)
	td  func(ctx context.Context, quote []byte, reportData [64]byte, options attest.Options) (attest.Claims, error)
}

func NewAppraiser() *Appraiser {
	return &Appraiser{snp: sevsnp.AppraiseReport, td: tdx.AppraiseQuote}
}

func (appraiser *Appraiser) TEE() string {
	return TEE
}

// ParavisorRegister is the measurement that the hardware report states: the
// launch digest of an SEV-SNP report or the MRTD of a TD quote. On an Azure
// confidential VM it is that of Microsoft's paravisor, the code that runs
// the virtual TPM. The PCR values of the evidence are worth what that code is
// worth: a report with another measurement comes from a guest that runs
// something else, which can state any PCR values. No build records the value,
// so it is compared only with a reference that the verifier supplies.
const ParavisorRegister = "PARAVISOR"

// paravisorSource names the measurement of the hardware appraisal that
// becomes the paravisor register.
var paravisorSource = map[string]string{HardwareSEVSNP: "LAUNCH_DIGEST", HardwareTDX: "MRTD"}

// Registers: the quote of the virtual TPM covers the 24 PCRs of the
// SHA-256 bank, and the hardware report states the paravisor measurement.
func (appraiser *Appraiser) Registers() []string {
	registers := make([]string, PCRCount, PCRCount+1)
	for index := range registers {
		registers[index] = fmt.Sprintf("PCR%d", index)
	}
	return append(registers, ParavisorRegister)
}

// paravisorReferenced reports whether the verifier supplied a reference for
// the paravisor register, under its own name or that of a service.
func paravisorReferenced(references map[string]string) bool {
	for name := range references {
		if name == ParavisorRegister || strings.HasSuffix(name, "."+ParavisorRegister) {
			return true
		}
	}
	return false
}

// hardwareNames say what the vendor signed for each TEE.
var hardwareNames = map[string]string{HardwareSEVSNP: "SEV-SNP report", HardwareTDX: "TD quote"}

// matchTDReport checks that a TD quote was issued for a TD report: that
// the values which the quote copies from the report are those of the
// report. The TD report itself proves nothing to a verifier, since only the
// CPU that made it can check its MAC; the comparison rejects evidence whose
// parts do not belong together.
func matchTDReport(report, quote []byte) error {
	td, err := tdx.ParseQuotedTD(quote)
	if err != nil {
		return err
	}
	fields := []struct {
		name   string
		offset int
		value  []byte
	}{
		{"report data", tdReportData, td.ReportData},
		{"TEE TCB SVN", tdTEETCBSVN, td.TEETCBSVN},
		{"MRSEAM", tdMRSEAM, td.MRSEAM},
		{"MRSIGNERSEAM", tdMRSignerSEAM, td.MRSignerSEAM},
		{"TD attributes", tdAttributes, td.Attributes},
		{"XFAM", tdXFAM, td.XFAM},
		{"MRTD", tdMRTD, td.MRTD},
		{"MRCONFIGID", tdMRConfigID, td.MRConfigID},
		{"MROWNER", tdMROwner, td.MROwner},
		{"MROWNERCONFIG", tdMROwnerConfig, td.MROwnerConfig},
	}
	for index, register := range td.RTMRs {
		fields = append(fields, struct {
			name   string
			offset int
			value  []byte
		}{fmt.Sprintf("RTMR%d", index), tdRTMR0 + index*len(register), register})
	}
	for _, field := range fields {
		if len(field.value) == 0 || field.offset+len(field.value) > len(report) ||
			!bytes.Equal(report[field.offset:field.offset+len(field.value)], field.value) {
			return fmt.Errorf("the TD quote of the endorsements was not issued for the TD report of the HCL report: %s differs", field.name)
		}
	}
	return nil
}

// Appraise checks the evidence of an Azure confidential VM: the hardware
// report as the appraiser of its TEE checks it, that the report binds the
// runtime claims of the paravisor and with them the attestation key of the
// virtual TPM, that this key signed a quote over the PCRs of the evidence,
// and that the quote was made for the binding of the evidence document.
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
		return fail("report-format", fmt.Errorf("the Azure vTPM appraiser received %q evidence", evidence.TEE))
	}
	if err := ctx.Err(); err != nil {
		return claims, err
	}
	switch options.Hardware {
	case "", HardwareSEVSNP, HardwareTDX:
	default:
		return fail("report-format", fmt.Errorf("Azure vTPM evidence contains a report of %s or %s; a report of %q cannot be asked for", HardwareSEVSNP, HardwareTDX, options.Hardware))
	}
	container, err := decodeContainer(evidence.Report)
	if err != nil {
		return fail("report-format", err)
	}
	report, err := parseHCLReport(container.HCLReport)
	if err != nil {
		return fail("report-format", err)
	}
	if len(container.HCLReport) != report.Size {
		return fail("report-format", fmt.Errorf("the HCL report of the evidence has %d bytes of padding", len(container.HCLReport)-report.Size))
	}
	if options.Hardware != "" && options.Hardware != report.Hardware {
		return fail("report-format", fmt.Errorf("the evidence contains a hardware report of %s, not of %s as expected", report.Hardware, options.Hardware))
	}
	runtime, err := parseRuntimeClaims(report.RuntimeClaims)
	if err != nil {
		return fail("report-format", err)
	}
	for _, endorsement := range evidence.Endorsements {
		if len(endorsement) == 0 || len(endorsement) > maxEndorsementSize {
			return fail("report-format", fmt.Errorf("an endorsement of the evidence has %d bytes, want 1 to %d", len(endorsement), maxEndorsementSize))
		}
	}
	reportData, hashName := report.reportData()

	// The hardware report, as the appraiser of its TEE checks it.
	var hardware attest.Claims
	var hardwareErr error
	reportDataLink := sevsnp.ReportDataLink
	switch report.Hardware {
	case HardwareSEVSNP:
		if len(evidence.Endorsements) > 1 {
			return fail("report-format", fmt.Errorf("evidence with an SEV-SNP report has at most one endorsement, the VCEK certificate; got %d", len(evidence.Endorsements)))
		}
		var endorsementKey []byte
		if len(evidence.Endorsements) == 1 {
			endorsementKey = evidence.Endorsements[0]
		}
		hardware, hardwareErr = appraiser.snp(ctx, report.HardwareReport, endorsementKey, reportData, options)
	case HardwareTDX:
		if len(evidence.Endorsements) != 1 {
			return fail("report-format", fmt.Errorf("evidence with a TD report needs one endorsement, the TD quote that the platform issued for the report; got %d", len(evidence.Endorsements)))
		}
		if err := matchTDReport(report.HardwareReport, evidence.Endorsements[0]); err != nil {
			return fail("report-format", err)
		}
		reportDataLink = tdx.ReportDataLink
		hardware, hardwareErr = appraiser.td(ctx, evidence.Endorsements[0], reportData, options)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return claims, ctxErr
	}
	claims.Rooted = hardware.Rooted
	if claims.Rooted == "" {
		claims.Rooted = attest.RootedUnsigned
	}
	claims.Chain = hardware.Chain
	claims.Debug = hardware.Debug
	claims.KeyType = strings.TrimPrefix(hardware.KeyType+", vTPM attestation key", ", ")
	claims.TCB = map[string]string{"hardware": report.Hardware}
	for name, value := range hardware.TCB {
		claims.TCB[name] = value
	}
	var binding, policy *attest.Link
	for index, link := range hardware.Links {
		switch link.Name {
		case reportDataLink:
			binding = &hardware.Links[index]
		case "appraisal-policy":
			policy = &hardware.Links[index]
		default:
			claims.Links = append(claims.Links, link)
			if link.Status == attest.StatusFail {
				claims.Measurements = map[string]string{}
				if hardwareErr == nil {
					hardwareErr = errors.New(link.Detail)
				}
				return claims, hardwareErr
			}
		}
	}
	if binding == nil {
		// The appraisal ended before the report data without a failed link.
		if hardwareErr == nil {
			hardwareErr = errors.New("the appraisal of the hardware report ended without a result")
		}
		claims.Measurements = map[string]string{}
		return claims, fmt.Errorf("appraise the %s: %w", hardwareNames[report.Hardware], hardwareErr)
	}

	// The report data binds the runtime claims, and those the key.
	if binding.Status != attest.StatusPass {
		return fail("vtpm-binding", fmt.Errorf("the %s does not bind the runtime claims of the paravisor: its report data is not their %s hash followed by zeros", hardwareNames[report.Hardware], hashName))
	}
	key, err := runtime.attestationKey()
	if err != nil {
		return fail("vtpm-binding", err)
	}
	for name, value := range runtime.configuration() {
		claims.TCB[name] = value
	}
	pass("vtpm-binding", fmt.Sprintf("the report data of the %s is the %s hash of the runtime claims of the paravisor, which carry the attestation key of the virtual TPM (%s, RSA %d)",
		hardwareNames[report.Hardware], hashName, attestationKeyID, key.N.BitLen()))

	// The quote: signed by that key, made by the TPM, over the PCRs.
	if err := verifySignature(key, container.Quote, container.Signature); err != nil {
		return fail("vtpm-quote", err)
	}
	quote, err := parseQuote(container.Quote)
	if err != nil {
		return fail("vtpm-quote", err)
	}
	if err := quote.covers(container.PCRs); err != nil {
		return fail("vtpm-quote", err)
	}
	claims.TCB["vtpm-firmware-version"] = fmt.Sprintf("0x%016x", quote.Firmware)
	claims.TCB["vtpm-reset-count"] = fmt.Sprintf("%d", quote.ResetCount)
	claims.TCB["vtpm-restart-count"] = fmt.Sprintf("%d", quote.RestartCount)
	pass("vtpm-quote", fmt.Sprintf("the attestation key signs a quote of the TPM whose PCR digest is that of the %d SHA-256 PCR values of the evidence", PCRCount))

	expected, err := evidence.Binding()
	if err != nil {
		return fail("freshness", err)
	}
	if !bytes.Equal(quote.ExtraData, QualifyingData(expected)) {
		return fail("freshness", errors.New("the qualifying data of the quote is not the SHA-256 digest of the binding of key hash, nonce and user data of the evidence"))
	}
	pass("freshness", "the qualifying data of the quote is the SHA-256 digest of the binding of key hash, nonce and user data")

	// The policy of the hardware report, as the appraiser of its TEE
	// applies it. The claims of the paravisor are reported, not judged.
	if policy == nil || policy.Status != attest.StatusPass || hardwareErr != nil {
		detail := "its appraisal ended without a result of the policy"
		if policy != nil && policy.Status != attest.StatusPass {
			detail = policy.Detail
		} else if hardwareErr != nil {
			detail = hardwareErr.Error()
		}
		return fail("appraisal-policy", fmt.Errorf("%s: %s", hardwareNames[report.Hardware], detail))
	}
	pass("appraisal-policy", fmt.Sprintf("%s: %s", hardwareNames[report.Hardware], policy.Detail))

	// What the hardware report measures is the paravisor, not the image.
	for name, value := range hardware.Measurements {
		claims.TCB["paravisor-"+strings.ToLower(strings.ReplaceAll(name, "_", "-"))] = value
	}
	for index, value := range container.PCRs {
		claims.Measurements[fmt.Sprintf("PCR%d", index)] = hex.EncodeToString(value)
	}
	if paravisor := hardware.Measurements[paravisorSource[report.Hardware]]; paravisor != "" {
		claims.Measurements[ParavisorRegister] = paravisor
		if !paravisorReferenced(options.References) {
			claims.Links = append(claims.Links, attest.Link{Name: "paravisor", Status: attest.StatusNotChecked, Detail: fmt.Sprintf(
				"the %s measures the code that runs the virtual TPM; its measurement %s was compared with no reference, so the PCR values are those of whatever code has that measurement. Supply the measurement of Microsoft's paravisor as a reference for %s",
				hardwareNames[report.Hardware], paravisor, ParavisorRegister)})
		}
	}
	return claims, nil
}
