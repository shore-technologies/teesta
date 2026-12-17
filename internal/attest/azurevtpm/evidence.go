// Package azurevtpm collects and appraises the evidence of an Azure
// confidential VM: a quote of the virtual TPM that Microsoft's paravisor
// runs inside the TEE of the guest, tied to an AMD SEV-SNP report or an
// Intel TDX quote of that TEE.
//
// The chain of the evidence:
//
//   - The hardware report (an SEV-SNP attestation report, or a TD report
//     for which the platform issues a TD quote) is signed by the hardware
//     vendor. Its report data begins with the hash of the runtime claims.
//   - The runtime claims are a JSON document of the paravisor. They carry
//     the public attestation key of the virtual TPM (HCLAkPub).
//   - A TPM quote signed by that key covers the PCRs and qualifying data
//     that the collector chose: the SHA-256 digest of the 64-byte binding
//     of the evidence document. A TPM takes qualifying data of the size of
//     its largest digest, so the binding itself fits only a TPM with
//     SHA-512.
//
// Layout of the evidence. Evidence.Report is one CBOR map in the
// deterministic encoding that this package writes; any other encoding of
// the same values is rejected:
//
//	{
//	  "version":    1,
//	  "hcl-report": bytes,   the report of NV index 0x01400001 without the
//	                         zeros that pad the index
//	  "quote":      bytes,   TPMS_ATTEST of TPM2_Quote
//	  "signature":  bytes,   TPMT_SIGNATURE of TPM2_Quote
//	  "pcrs":       [24 x bytes(32)]   PCR 0 to 23 of the SHA-256 bank
//	}
//
// Evidence.Endorsements holds at most one entry, which the platform
// supplies. For SEV-SNP it is optional: the certificate of the VCEK in DER,
// as the instance metadata service offers it; without it the appraiser
// fetches the certificate from AMD. For TDX it is required: the TD quote
// that the instance metadata service issued for the TD report of the HCL
// report.
//
// The HCL report ("HCL" is the paravisor) is the attestation request that
// the paravisor keeps in the TPM, as openhcl_attestation_protocol of
// microsoft/openvmm defines it (igvm_attest/get.rs): a header of 32 bytes
// (signature "HCLA", version, size, request type, status), 1184 bytes for
// the hardware report, a header of the runtime data of 20 bytes (size,
// version, report type, hash type, size of the claims), from version 2 of
// the runtime data four more bytes, and the runtime claims.
package azurevtpm

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// TEE is the name of the evidence of an Azure confidential VM.
const TEE = "azure-vtpm"

// The TEEs whose report the evidence can contain, as Options.Hardware and
// the service profiles name them.
const (
	HardwareSEVSNP = "sev-snp"
	HardwareTDX    = "tdx"
)

const (
	containerVersion = 1
	// PCRCount is the number of PCRs that a quote covers: all of the
	// SHA-256 bank, as the tools of Microsoft quote them.
	PCRCount = 24
	pcrSize  = 32

	maxContainerSize   = 16 << 10
	maxHCLReportSize   = 8 << 10
	maxQuoteSize       = 1 << 10
	maxSignatureSize   = 1 << 10
	maxEndorsementSize = 16 << 10
)

// container is the content of Evidence.Report.
type container struct {
	Version   uint64   `cbor:"version"`
	HCLReport []byte   `cbor:"hcl-report"`
	Quote     []byte   `cbor:"quote"`
	Signature []byte   `cbor:"signature"`
	PCRs      [][]byte `cbor:"pcrs"`
}

var (
	containerEncoding = func() cbor.EncMode {
		mode, err := cbor.EncOptions{Sort: cbor.SortNone, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden}.EncMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
	containerDecoding = func() cbor.DecMode {
		mode, err := cbor.DecOptions{
			DupMapKey:         cbor.DupMapKeyEnforcedAPF,
			MaxNestedLevels:   4,
			MaxArrayElements:  32,
			MaxMapPairs:       16,
			IndefLength:       cbor.IndefLengthForbidden,
			TagsMd:            cbor.TagsForbidden,
			ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
)

func (container container) validate() error {
	switch {
	case container.Version != containerVersion:
		return fmt.Errorf("version %d of the evidence is not supported, only version %d", container.Version, containerVersion)
	case len(container.HCLReport) == 0 || len(container.HCLReport) > maxHCLReportSize:
		return fmt.Errorf("the HCL report has %d bytes, want 1 to %d", len(container.HCLReport), maxHCLReportSize)
	case len(container.Quote) == 0 || len(container.Quote) > maxQuoteSize:
		return fmt.Errorf("the TPM quote has %d bytes, want 1 to %d", len(container.Quote), maxQuoteSize)
	case len(container.Signature) == 0 || len(container.Signature) > maxSignatureSize:
		return fmt.Errorf("the signature of the TPM quote has %d bytes, want 1 to %d", len(container.Signature), maxSignatureSize)
	case len(container.PCRs) != PCRCount:
		return fmt.Errorf("the evidence holds %d PCR values, want %d", len(container.PCRs), PCRCount)
	}
	for index, value := range container.PCRs {
		if len(value) != pcrSize {
			return fmt.Errorf("PCR %d has %d bytes, want the %d of the SHA-256 bank", index, len(value), pcrSize)
		}
	}
	return nil
}

func encodeContainer(container container) ([]byte, error) {
	if err := container.validate(); err != nil {
		return nil, err
	}
	encoded, err := containerEncoding.Marshal(container)
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxContainerSize {
		return nil, fmt.Errorf("the evidence has %d bytes, more than %d", len(encoded), maxContainerSize)
	}
	return encoded, nil
}

// decodeContainer reads Evidence.Report. It accepts the one encoding that
// encodeContainer writes.
func decodeContainer(data []byte) (decoded container, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			decoded, err = container{}, fmt.Errorf("malformed evidence: %v", recovered)
		}
	}()
	if len(data) > maxContainerSize {
		return container{}, fmt.Errorf("the evidence has %d bytes, more than %d", len(data), maxContainerSize)
	}
	if err := containerDecoding.Unmarshal(data, &decoded); err != nil {
		return container{}, fmt.Errorf("the evidence is not the CBOR map of Azure vTPM evidence: %v", err)
	}
	if err := decoded.validate(); err != nil {
		return container{}, err
	}
	canonical, err := containerEncoding.Marshal(decoded)
	if err != nil {
		return container{}, err
	}
	if !bytes.Equal(canonical, data) {
		return container{}, errors.New("the evidence is not in the deterministic encoding of Azure vTPM evidence")
	}
	return decoded, nil
}
