package nitrotpm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/shore-technologies/teesta/internal/attest/nitro"
)

// TPM devices of Linux. Commands go through the resource manager of the
// kernel; the device without it is used where there is no resource manager,
// and for the vendor command where the resource manager refuses it. Only one
// process can have the device without the resource manager open.
const (
	ResourceManagerDevice = "/dev/tpmrm0"
	DirectDevice          = "/dev/tpm0"
)

// Opener opens a TPM device for reading and writing. One write is one
// command and the read that follows returns its response, as the TPM
// devices of Linux behave. The error of a device that does not exist is
// fs.ErrNotExist.
type Opener func(device string) (io.ReadWriteCloser, error)

type Collector struct {
	open Opener
}

func NewCollector() *Collector {
	return &Collector{open: openDevice}
}

// NewCollectorWithTransport returns a collector that reaches the TPM
// through the given opener.
func NewCollectorWithTransport(open Opener) *Collector {
	return &Collector{open: open}
}

func (collector *Collector) TEE() string {
	return TEE
}

// device opens the TPM device that commands are sent to.
func (collector *Collector) device() (io.ReadWriteCloser, string, error) {
	if collector.open == nil {
		return nil, "", errors.New("TPM device is not configured")
	}
	for _, path := range []string{ResourceManagerDevice, DirectDevice} {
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
	return nil, "", fmt.Errorf("the machine has no TPM device (%s, %s)", ResourceManagerDevice, DirectDevice)
}

// attestable reports why a TPM is not a NitroTPM that attests, with nothing
// but TPM2_GetCapability, which changes nothing in a TPM. A NitroTPM that
// attests lists the vendor command of the attestation among its commands and
// takes an NV index of the size of the attestation buffer.
//
// That the NitroTPM lists the vendor command is not documented by AWS. It
// follows from the kernel: since Linux 6.3 the resource manager passes a
// vendor command to the TPM only when the TPM lists it, and that is the path
// that nitro-tpm-attest takes first.
func attestable(tpm *tpm) (string, error) {
	listed, err := tpm.supports(commandNSMRequest)
	if err != nil {
		return "", err
	}
	if !listed {
		return fmt.Sprintf("the TPM does not list the attestation command of the NitroTPM (%#x): it is another TPM, or a NitroTPM without attestation", commandNSMRequest), nil
	}
	limit, exists, err := tpm.property(propertyNVIndexMax)
	if err != nil {
		return "", err
	}
	if !exists || limit < bufferSize {
		return fmt.Sprintf("the TPM takes NV indexes of at most %d bytes; the attestation buffer needs %d", limit, bufferSize), nil
	}
	return "", nil
}

// Available reports whether the TPM of the machine is a NitroTPM that
// attests. It opens the device, asks the TPM for capabilities and closes the
// device; it defines no NV index.
func (collector *Collector) Available() (bool, string) {
	device, path, err := collector.device()
	if err != nil {
		return false, fmt.Sprintf("no NitroTPM: %v", err)
	}
	reason, err := attestable(&tpm{device: device})
	if err := errors.Join(err, device.Close()); err != nil {
		return false, fmt.Sprintf("%s is not a usable TPM 2.0: %v", path, err)
	}
	if reason != "" {
		return false, fmt.Sprintf("%s is not a NitroTPM that attests: %s", path, reason)
	}
	return true, fmt.Sprintf("NitroTPM with attestation is available at %s", path)
}

// Collect requests an attestation document whose public_key and nonce are
// the two halves of the binding. The context is looked at between the
// commands of the exchange; the NV index of the exchange is removed also
// when the context ends.
func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	device, path, err := collector.device()
	if err != nil {
		return nil, nil, fmt.Errorf("open NitroTPM: %w", err)
	}
	document, err := collector.request(ctx, &tpm{device: device}, path, nitro.AttestationRequest(binding))
	if err := errors.Join(err, device.Close()); err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("request NitroTPM attestation document: %w", err)
	}
	return document, nil, nil
}

func (collector *Collector) request(ctx context.Context, tpm *tpm, path string, request []byte) ([]byte, error) {
	// No NV index is defined in a TPM that is not a NitroTPM.
	reason, err := attestable(tpm)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return nil, fmt.Errorf("%s is not a NitroTPM that attests: %s", path, reason)
	}
	return tpm.exchange(ctx, request, bufferSize, func(index uint32, auth []byte) error {
		err := tpm.nsmRequest(index, auth)
		if responseCode(err) != responseUnsupported || path != ResourceManagerDevice {
			return err
		}
		// Before Linux 6.3 the resource manager refuses vendor commands.
		// The NV index and its password authorization need no resource
		// manager, so the command goes to the TPM directly.
		return collector.direct(index, auth, err)
	})
}

// direct sends the vendor command through the device without the resource
// manager, after the resource manager refused it.
func (collector *Collector) direct(index uint32, auth []byte, refusal error) error {
	device, err := collector.open(DirectDevice)
	if err != nil {
		return fmt.Errorf("%w; open %s to send it without the resource manager: %w", refusal, DirectDevice, err)
	}
	if device == nil {
		return refusal
	}
	direct := &tpm{device: device}
	return errors.Join(direct.nsmRequest(index, auth), device.Close())
}
