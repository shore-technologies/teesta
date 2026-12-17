package azurevtpm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/shore-technologies/teesta/internal/attest/nitrotpm"
)

// Opener opens a TPM device for reading and writing. One write is one
// command and the read that follows returns its response, as the TPM
// devices of Linux behave. The error of a device that does not exist is
// fs.ErrNotExist.
type Opener func(device string) (io.ReadWriteCloser, error)

type Collector struct {
	open Opener
	http HTTPClient
}

func NewCollector() *Collector {
	return &Collector{open: nitrotpm.OpenDevice, http: metadataClient()}
}

// NewCollectorWith returns a collector that reaches the TPM through the
// given opener and the instance metadata service through the given client.
func NewCollectorWith(open Opener, client HTTPClient) *Collector {
	return &Collector{open: open, http: client}
}

func (collector *Collector) TEE() string {
	return TEE
}

// device opens the TPM device that commands are sent to: the resource
// manager of the kernel, or the device without it where there is none.
func (collector *Collector) device() (io.ReadWriteCloser, string, error) {
	if collector.open == nil {
		return nil, "", errors.New("TPM device is not configured")
	}
	for _, path := range []string{nitrotpm.ResourceManagerDevice, nitrotpm.DirectDevice} {
		device, err := collector.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("open %s: %w", path, err)
		}
		if device == nil {
			return nil, "", errors.New("TPM device is not configured")
		}
		return device, path, nil
	}
	return nil, "", fmt.Errorf("the machine has no TPM device (%s, %s)", nitrotpm.ResourceManagerDevice, nitrotpm.DirectDevice)
}

// Available reports whether the TPM of the machine is the virtual TPM of an
// Azure confidential VM. It opens the device, asks for two handles, reads
// the public area of the NV index of the report and the first bytes of the
// report, and closes the device. Nothing is written and no key is used.
func (collector *Collector) Available() (bool, string) {
	device, path, err := collector.device()
	if err != nil {
		return false, fmt.Sprintf("no virtual TPM of an Azure confidential VM: %v", err)
	}
	reason, _, err := (&vtpm{transport: nitrotpm.NewTransport(device)}).probe()
	if err := errors.Join(err, device.Close()); err != nil {
		return false, fmt.Sprintf("%s is not a usable TPM 2.0: %v", path, err)
	}
	if reason != "" {
		return false, fmt.Sprintf("%s is not the virtual TPM of an Azure confidential VM: %s", path, reason)
	}
	return true, fmt.Sprintf("the virtual TPM of an Azure confidential VM is available at %s", path)
}

// Collect reads the report of the paravisor and takes a quote of the
// attestation key over the 24 PCRs of the SHA-256 bank, with the SHA-256
// digest of the binding as qualifying data. For a TDX guest it has the
// instance metadata service issue the TD quote for the TD report; for an
// SEV-SNP guest it adds the certificate of the VCEK when that service
// answers. The context is looked at between the commands.
func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	device, path, err := collector.device()
	if err != nil {
		return nil, nil, fmt.Errorf("open the virtual TPM: %w", err)
	}
	evidence, report, err := collector.quote(ctx, &vtpm{transport: nitrotpm.NewTransport(device)}, path, binding)
	if err := errors.Join(err, device.Close()); err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("collect Azure vTPM evidence: %w", err)
	}
	var endorsements [][]byte
	switch report.Hardware {
	case HardwareTDX:
		quote, err := tdQuote(ctx, collector.http, report.HardwareReport)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return nil, nil, ctx.Err()
			}
			return nil, nil, fmt.Errorf("collect Azure vTPM evidence: the TD quote of a TDX guest is issued by the instance metadata service (%s), which did not answer: %w; "+
				"the guest needs a network interface from which %s is reached, and an image that brings up no network has none", TDQuoteURL, err, metadataHost)
		}
		endorsements = [][]byte{quote}
	case HardwareSEVSNP:
		// Optional: without it the verifier fetches the certificate from
		// AMD. A guest without network gets no answer.
		if collector.http != nil {
			if certificate, err := vcekCertificate(ctx, collector.http); err == nil {
				endorsements = [][]byte{certificate}
			} else if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
		}
	}
	return evidence, endorsements, nil
}

// quote reads what the TPM contributes to the evidence.
func (collector *Collector) quote(ctx context.Context, tpm *vtpm, path string, binding [64]byte) ([]byte, hclReport, error) {
	reason, size, err := tpm.probe()
	if err != nil {
		return nil, hclReport{}, err
	}
	if reason != "" {
		return nil, hclReport{}, fmt.Errorf("%s is %w: %s", path, errNotAzure, reason)
	}
	content, err := tpm.readIndex(ctx, ReportIndex, size)
	if err != nil {
		return nil, hclReport{}, err
	}
	report, err := parseHCLReport(content)
	if err != nil {
		return nil, hclReport{}, fmt.Errorf("NV index %#08x: %w", ReportIndex, err)
	}
	attestation, signature, values, err := tpm.quoted(ctx, QualifyingData(binding))
	if err != nil {
		return nil, hclReport{}, err
	}
	evidence, err := encodeContainer(container{
		Version:   containerVersion,
		HCLReport: content[:report.Size],
		Quote:     attestation,
		Signature: signature,
		PCRs:      values,
	})
	if err != nil {
		return nil, hclReport{}, err
	}
	return evidence, report, nil
}
