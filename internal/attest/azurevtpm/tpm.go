package azurevtpm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/shore-technologies/teesta/internal/attest/nitrotpm"
)

// What the paravisor of an Azure confidential VM provisions in the virtual
// TPM, as the guest attestation tools of Microsoft read it
// (Azure/confidential-computing-cvm-guest-attestation, Tss2Util.h) and as
// az-cvm-vtpm of kinvolk/azure-cvm-tooling does.
const (
	// ReportIndex is the NV index of the HCL report.
	ReportIndex uint32 = 0x01400001
	// AttestationKeyHandle is the persistent handle of the attestation key.
	AttestationKeyHandle uint32 = 0x81000003
)

// Commands of the TPM 2.0 library specification (Part 3) that the collector
// sends. None of them changes the TPM.
const (
	commandNVRead       uint32 = 0x0000014e
	commandQuote        uint32 = 0x00000158
	commandNVReadPublic uint32 = 0x00000169
	commandPCRRead      uint32 = 0x0000017e

	// nvOwnerRead is TPMA_NV_OWNERREAD: the owner authorization, which is
	// empty in the virtual TPM, reads the index.
	nvOwnerRead uint32 = 0x00020000

	// chunkSize is how much of an NV index is read at a time when the TPM
	// does not state the size of its buffer; chunkMaxSize bounds what it
	// states.
	chunkSize    = 512
	chunkMaxSize = 2048
	// quoteAttempts is how often the quote and the PCRs are read until
	// they agree: a PCR can be extended between the two.
	quoteAttempts = 3
)

// vtpm sends the commands of the collector.
type vtpm struct {
	transport *nitrotpm.Transport
}

func u16(value uint16) []byte {
	return binary.BigEndian.AppendUint16(nil, value)
}

func u32(values ...uint32) []byte {
	var encoded []byte
	for _, value := range values {
		encoded = binary.BigEndian.AppendUint32(encoded, value)
	}
	return encoded
}

// selection is a TPML_PCR_SELECTION of the SHA-256 bank.
func selection(bitmap []byte) []byte {
	encoded := append(u32(1), u16(algorithmSHA256)...)
	encoded = append(encoded, byte(len(bitmap)))
	return append(encoded, bitmap...)
}

// exists reports whether the TPM has an object or an index at a handle.
func (tpm *vtpm) exists(handle uint32) (bool, error) {
	handles, _, err := tpm.transport.Capability(nitrotpm.CapabilityHandles, handle, 1, 1)
	if err != nil {
		return false, err
	}
	return len(handles) == 1 && handles[0] == handle, nil
}

// indexPublic returns the attributes and the size of an NV index.
func (tpm *vtpm) indexPublic(index uint32) (attributes uint32, size int, err error) {
	const name = "TPM2_NV_ReadPublic"
	body, err := tpm.transport.Execute(name, nitrotpm.Command(nitrotpm.TagNoSessions, commandNVReadPublic, u32(index)))
	if err != nil {
		return 0, 0, err
	}
	response := &decoder{data: body}
	public := &decoder{data: response.sized()}
	response.sized()
	stated := public.u32()
	public.u16()
	attributes = public.u32()
	public.sized()
	size = int(public.u16())
	if !public.done() || !response.done() {
		return 0, 0, fmt.Errorf("%s: the response is not the public area and the name of an NV index", name)
	}
	if stated != index {
		return 0, 0, fmt.Errorf("%s: the response describes NV index %#08x, not %#08x", name, stated, index)
	}
	return attributes, size, nil
}

// read reads a part of an NV index with the owner authorization.
func (tpm *vtpm) read(index uint32, size, offset int) ([]byte, error) {
	const name = "TPM2_NV_Read"
	body, err := tpm.transport.Execute(name, nitrotpm.Command(nitrotpm.TagSessions, commandNVRead,
		u32(nitrotpm.HandleOwner, index), nitrotpm.Password(nil), u16(uint16(size)), u16(uint16(offset))))
	if err != nil {
		return nil, err
	}
	parameters, err := nitrotpm.Parameters(name, body)
	if err != nil {
		return nil, err
	}
	response := &decoder{data: parameters}
	data := response.sized()
	if !response.done() || len(data) != size {
		return nil, fmt.Errorf("%s: the response does not hold the %d bytes that were asked for", name, size)
	}
	return data, nil
}

// readIndex reads an NV index of the given size.
func (tpm *vtpm) readIndex(ctx context.Context, index uint32, size int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	chunk := chunkSize
	if reported, exists, err := tpm.transport.Property(nitrotpm.PropertyNVBufferMax); err != nil {
		return nil, err
	} else if exists && reported != 0 {
		chunk = int(min(reported, chunkMaxSize))
	}
	content := make([]byte, 0, size)
	for len(content) < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := tpm.read(index, min(chunk, size-len(content)), len(content))
		if err != nil {
			return nil, err
		}
		content = append(content, data...)
	}
	return content, nil
}

// pcrs reads the 24 PCRs of the SHA-256 bank. The TPM answers with as many
// as fit into a response and says which.
func (tpm *vtpm) pcrs(ctx context.Context) ([][]byte, error) {
	const name = "TPM2_PCR_Read"
	values := make([][]byte, PCRCount)
	missing := append([]byte(nil), pcrSelect...)
	for remaining := PCRCount; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		body, err := tpm.transport.Execute(name, nitrotpm.Command(nitrotpm.TagNoSessions, commandPCRRead, selection(missing)))
		if err != nil {
			return nil, err
		}
		response := &decoder{data: body}
		response.u32()
		count, hash := response.u32(), response.u16()
		returned := response.take(int(response.u8()))
		digests := int(response.u32())
		if response.failed || count != 1 || hash != algorithmSHA256 || len(returned) != len(missing) {
			return nil, fmt.Errorf("%s: the response does not state one selection of the SHA-256 bank", name)
		}
		read := 0
		for index := 0; index < PCRCount; index++ {
			if returned[index/8]&(1<<(index%8)) == 0 {
				continue
			}
			if missing[index/8]&(1<<(index%8)) == 0 {
				return nil, fmt.Errorf("%s: the TPM returned PCR %d, which was not asked for", name, index)
			}
			value := response.sized()
			if len(value) != pcrSize {
				return nil, fmt.Errorf("%s: PCR %d has %d bytes, want the %d of the SHA-256 bank", name, index, len(value), pcrSize)
			}
			values[index] = value
			missing[index/8] &^= 1 << (index % 8)
			read++
		}
		if !response.done() || read != digests {
			return nil, fmt.Errorf("%s: the response does not hold the PCR values that it states", name)
		}
		if read == 0 {
			return nil, fmt.Errorf("%s: the TPM has no SHA-256 bank with the PCRs that the quote covers", name)
		}
		remaining -= read
	}
	return values, nil
}

// quote has the attestation key sign a quote over the 24 PCRs of the
// SHA-256 bank, with the scheme of the key. It returns the TPMS_ATTEST and
// the TPMT_SIGNATURE.
func (tpm *vtpm) quote(qualifyingData []byte) (attestation, signature []byte, err error) {
	const name = "TPM2_Quote"
	body, err := tpm.transport.Execute(name, nitrotpm.Command(nitrotpm.TagSessions, commandQuote,
		u32(AttestationKeyHandle), nitrotpm.Password(nil),
		nitrotpm.Sized(qualifyingData), u16(algorithmNull), selection(pcrSelect)))
	if err != nil {
		return nil, nil, err
	}
	parameters, err := nitrotpm.Parameters(name, body)
	if err != nil {
		return nil, nil, err
	}
	response := &decoder{data: parameters}
	attestation = response.sized()
	if response.failed || len(attestation) == 0 || len(response.data) == 0 {
		return nil, nil, fmt.Errorf("%s: the response does not hold a quote and its signature", name)
	}
	return attestation, response.data, nil
}

// quoted takes a quote and reads the PCRs that it covers.
func (tpm *vtpm) quoted(ctx context.Context, qualifyingData []byte) (attestation, signature []byte, values [][]byte, err error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		if attestation, signature, err = tpm.quote(qualifyingData); err != nil {
			return nil, nil, nil, err
		}
		quote, err := parseQuote(attestation)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("TPM2_Quote: %w", err)
		}
		if values, err = tpm.pcrs(ctx); err != nil {
			return nil, nil, nil, err
		}
		if err = quote.covers(values); err == nil {
			return attestation, signature, values, nil
		}
		if attempt == quoteAttempts {
			return nil, nil, nil, fmt.Errorf("the PCRs changed between the quote and reading them, %d times: %w", quoteAttempts, err)
		}
	}
}

// probe reports why a TPM is not the virtual TPM of an Azure confidential
// VM, with commands that read and change nothing: the paravisor keeps its
// report in an NV index of its own, which the owner reads and which begins
// with the signature of the report, and the attestation key at a handle of
// its own. It returns the size of the index.
func (tpm *vtpm) probe() (reason string, size int, err error) {
	if exists, err := tpm.exists(ReportIndex); err != nil {
		return "", 0, err
	} else if !exists {
		return fmt.Sprintf("the TPM has no NV index %#08x, where the paravisor of an Azure confidential VM keeps its report", ReportIndex), 0, nil
	}
	if exists, err := tpm.exists(AttestationKeyHandle); err != nil {
		return "", 0, err
	} else if !exists {
		return fmt.Sprintf("the TPM has no key at %#08x, the attestation key of the virtual TPM of an Azure confidential VM", AttestationKeyHandle), 0, nil
	}
	attributes, size, err := tpm.indexPublic(ReportIndex)
	if err != nil {
		return "", 0, err
	}
	if attributes&nvOwnerRead == 0 {
		return fmt.Sprintf("NV index %#08x is not read with the owner authorization, as the report of the paravisor is", ReportIndex), 0, nil
	}
	if size < minHCLReportSize || size > maxHCLReportSize {
		return fmt.Sprintf("NV index %#08x has %d bytes; the report of the paravisor has %d to %d", ReportIndex, size, minHCLReportSize, maxHCLReportSize), 0, nil
	}
	header, err := tpm.read(ReportIndex, hclHeaderSize, 0)
	if err != nil {
		return "", 0, err
	}
	if binary.LittleEndian.Uint32(header) != hclSignature {
		return fmt.Sprintf("NV index %#08x does not begin with the signature \"HCLA\" of the report of the paravisor", ReportIndex), 0, nil
	}
	return "", size, nil
}

// errNotAzure is the error of a collection on a TPM that probe refuses.
var errNotAzure = errors.New("not the virtual TPM of an Azure confidential VM")
