package nitro

import (
	"context"
	"errors"
	"fmt"
)

const TEE = "nitro"

// devicePath is the device node of the Nitro Secure Module. The NSM driver
// (drivers/misc/nsm.c, in Linux since 6.8; before that the nsm.ko that
// nitro-cli puts into the EIF) registers it as a misc device in an enclave.
const devicePath = "/dev/nsm"

// Device is the Nitro Secure Module: it answers one CBOR-encoded request of
// the NSM API with one CBOR-encoded response.
type Device interface {
	Exchange(request []byte) ([]byte, error)
	Close() error
}

type DeviceFactory func() (Device, error)

type Collector struct {
	open DeviceFactory
}

func NewCollector() *Collector {
	return &Collector{open: openDevice}
}

func NewCollectorWithDevice(device Device) *Collector {
	return &Collector{open: func() (Device, error) { return device, nil }}
}

func (collector *Collector) TEE() string {
	return TEE
}

func (collector *Collector) device() (Device, error) {
	if collector.open == nil {
		return nil, errors.New("NSM device is not configured")
	}
	device, err := collector.open()
	if err != nil {
		return nil, err
	}
	if device == nil {
		return nil, errors.New("NSM device is not configured")
	}
	return device, nil
}

// Available reports whether the device answers as a Nitro Secure Module. It
// asks the module to describe itself, which changes nothing in it.
func (collector *Collector) Available() (bool, string) {
	device, err := collector.device()
	if err != nil {
		return false, fmt.Sprintf("no Nitro Secure Module: %v", err)
	}
	response, err := device.Exchange(describeRequest())
	if err := errors.Join(err, device.Close()); err != nil {
		return false, fmt.Sprintf("%s is not a usable Nitro Secure Module: %v", devicePath, err)
	}
	module, err := describeModule(response)
	if err != nil {
		return false, fmt.Sprintf("%s is not a Nitro Secure Module: %v", devicePath, err)
	}
	return true, fmt.Sprintf("Nitro Secure Module %s is available", module)
}

// Collect requests an attestation document whose public_key and nonce are
// the two halves of the binding.
func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	device, err := collector.device()
	if err != nil {
		return nil, nil, fmt.Errorf("open Nitro Secure Module: %w", err)
	}
	type result struct {
		response []byte
		err      error
	}
	// The driver waits for the module for up to two minutes; the exchange
	// cannot be interrupted, so it is left behind when the context ends.
	done := make(chan result, 1)
	go func() {
		response, err := device.Exchange(AttestationRequest(binding))
		done <- result{response, errors.Join(err, device.Close())}
	}()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case outcome := <-done:
		if outcome.err != nil {
			return nil, nil, fmt.Errorf("request Nitro attestation document: %w", outcome.err)
		}
		document, err := AttestationResponse(outcome.response)
		if err != nil {
			return nil, nil, fmt.Errorf("request Nitro attestation document: %w", err)
		}
		return document, nil, nil
	}
}
