// Package nitrotpmtest builds attestation documents of a NitroTPM for tests,
// signed by a generated chain in the shape of the AWS Nitro Attestation PKI,
// and a stand-in for the TPM of an instance that serves them.
package nitrotpmtest

import (
	"bytes"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/nitro/nitrotest"
)

// ModuleID is the module ID of the fixture documents. It has the shape of
// the module ID of an enclave; what a NitroTPM states is not known here.
const ModuleID = "i-0000000000000test-tpm0000000000000000"

type Options struct {
	// PCRs replaces registers of the documents, which otherwise report the
	// SHA-384 bank, PCR0 to PCR23: 0 to 15 with a value each, the others
	// zero.
	PCRs map[int][]byte
	// Request is what the document binds; a fixed request when its nonce
	// is empty.
	Request attest.Request
	// Timestamp is the time of the document; now when zero.
	Timestamp time.Time
	// Chain signs the documents; a new chain when nil.
	Chain *nitrotest.Chain
}

type Fixture struct {
	// Evidence is collected for Request.
	Evidence attest.Evidence
	Request  attest.Request
	// PCRs is what the evidence reports, as attest.Claims.Measurements
	// names it: "PCR0" and so on, in hexadecimal.
	PCRs map[string]string
	// Root is the root of the chain as a PEM certificate: the value of
	// attest.Options.EmulationRoot.
	Root  []byte
	Chain *nitrotest.Chain
	// TPM answers attestation requests with documents like that of
	// Evidence, for any binding. Its Open method is the opener of
	// nitrotpm.NewCollectorWithTransport.
	TPM *TPM
	// Document is what Evidence.Report was issued from.
	Document nitrotest.Document
}

// InstancePCRs are the registers of the SHA-384 bank of a TPM: PCR0 to
// PCR23, of which 0 to 15 hold a value.
func InstancePCRs() map[int][]byte {
	registers := make(map[int][]byte, 24)
	for index := 0; index < 24; index++ {
		registers[index] = make([]byte, 48)
		if index < 16 {
			registers[index] = bytes.Repeat([]byte{0xb0 + byte(index)}, 48)
		}
	}
	return registers
}

// New builds the attestation document of a NitroTPM that binds the request:
// public_key is the key hash and nonce is the SHA-256 of the nonce and the
// user data.
func New(t testing.TB, options Options) Fixture {
	t.Helper()
	request := options.Request
	if len(request.Nonce) == 0 {
		request = nitrotest.Request()
	}
	registers := InstancePCRs()
	for index, value := range options.PCRs {
		registers[index] = value
	}
	chain := options.Chain
	if chain == nil {
		chain = nitrotest.NewChain(t, nitrotest.ChainOptions{})
	}
	timestamp := options.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	binding := nitrotest.Binding(t, request)
	document := nitrotest.Document{
		ModuleID:    ModuleID,
		Digest:      "SHA384",
		Timestamp:   timestamp,
		PCRField:    nitrotest.NitroTPMPCRField,
		PCRs:        registers,
		Certificate: chain.Leaf.Raw,
		CABundle:    chain.Bundle(),
		PublicKey:   binding[:attest.KeyHashSize],
		Nonce:       binding[attest.KeyHashSize:],
	}
	report, err := document.Issue(chain.LeafKey)
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{
		Evidence: attest.Evidence{
			Version:  attest.EvidenceVersion,
			TEE:      "nitrotpm",
			Nonce:    request.Nonce,
			KeyHash:  request.KeyHash,
			UserData: request.UserData,
			Report:   report,
		},
		Request: request,
		PCRs:    nitrotest.Measurements(registers),
		Root:    chain.RootPEM(),
		Chain:   chain,
		TPM: &TPM{Issue: func(publicKey, userData, nonce []byte) ([]byte, error) {
			issued := document
			issued.PublicKey, issued.UserData, issued.Nonce = publicKey, userData, nonce
			return issued.Issue(chain.LeafKey)
		}},
		Document: document,
	}
}
