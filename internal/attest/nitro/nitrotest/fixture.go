// Package nitrotest builds AWS Nitro attestation documents for tests: signed
// by a generated chain in the shape of the AWS Nitro Attestation PKI, or
// unsigned as QEMU's emulated NSM issues them, and a stand-in for the Nitro
// Secure Module that serves them.
package nitrotest

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
)

// ModuleID is the module ID of the fixture documents.
const ModuleID = "i-0000000000000test-enc0000000000000000"

type Options struct {
	// Debug reports PCR0, PCR1 and PCR2 as zeros, as an enclave in debug
	// mode does.
	Debug bool
	// Unsigned issues the documents as QEMU's emulated NSM does: without a
	// certificate chain and without a signature.
	Unsigned bool
	// PCRs replaces registers of the documents, which otherwise report PCR0
	// to PCR15: 0 to 4 and 8 with a value each, the others zero.
	PCRs map[int][]byte
	// Request is what the document binds; a fixed request when its nonce is empty.
	Request attest.Request
	// Timestamp is the time of the document; now when zero.
	Timestamp time.Time
	// Chain signs the documents; a new chain when nil.
	Chain *Chain
}

type Fixture struct {
	// Evidence is collected for Request.
	Evidence attest.Evidence
	Request  attest.Request
	// PCRs is what the evidence reports, as attest.Claims.Measurements
	// names it: "PCR0" and so on, in hexadecimal.
	PCRs map[string]string
	// Root is the root of the chain as a PEM certificate: the value of
	// attest.Options.EmulationRoot. It verifies nothing when the documents
	// are unsigned.
	Root  []byte
	Chain *Chain
	// Device answers attestation requests with documents like that of
	// Evidence, for any binding.
	Device *NSM
	// Document is what Evidence.Report was issued from.
	Document Document
}

// Request is the request that fixtures bind when none is given.
func Request() attest.Request {
	return attest.Request{
		Nonce:    bytes.Repeat([]byte{0x6e}, 32),
		KeyHash:  bytes.Repeat([]byte{0x4b}, attest.KeyHashSize),
		UserData: []byte("fixture"),
	}
}

// Binding is the 64-byte binding of a request.
func Binding(t testing.TB, request attest.Request) [64]byte {
	t.Helper()
	keyHash, err := attest.NormalizeKeyHash(request.KeyHash)
	if err != nil {
		t.Fatal(err)
	}
	return attest.Binding(keyHash, request.Nonce, request.UserData)
}

// EnclavePCRs are the registers of an enclave: PCR0 to PCR15, of which 0 to
// 4 and 8 hold a value.
func EnclavePCRs() map[int][]byte {
	registers := make(map[int][]byte, 16)
	for index := 0; index < 16; index++ {
		registers[index] = make([]byte, 48)
	}
	for _, index := range []int{0, 1, 2, 3, 4, 8} {
		registers[index] = bytes.Repeat([]byte{0xa0 + byte(index)}, 48)
	}
	return registers
}

// Measurements names registers as attest.Claims.Measurements does.
func Measurements(registers map[int][]byte) map[string]string {
	measurements := make(map[string]string, len(registers))
	for index, value := range registers {
		measurements[fmt.Sprintf("PCR%d", index)] = hex.EncodeToString(value)
	}
	return measurements
}

// New builds the attestation document of a Nitro Enclave that binds the
// request: public_key is the key hash and nonce is the SHA-256 of the nonce
// and the user data.
func New(t testing.TB, options Options) Fixture {
	t.Helper()
	request := options.Request
	if len(request.Nonce) == 0 {
		request = Request()
	}
	registers := EnclavePCRs()
	if options.Debug {
		for index := 0; index < 3; index++ {
			registers[index] = make([]byte, 48)
		}
	}
	for index, value := range options.PCRs {
		registers[index] = value
	}
	chain := options.Chain
	if chain == nil {
		chain = NewChain(t, ChainOptions{})
	}
	timestamp := options.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	binding := Binding(t, request)
	document := Document{
		ModuleID:    ModuleID,
		Digest:      "SHA384",
		Timestamp:   timestamp,
		PCRField:    EnclavePCRField,
		PCRs:        registers,
		Certificate: chain.Leaf.Raw,
		CABundle:    chain.Bundle(),
		PublicKey:   binding[:attest.KeyHashSize],
		Nonce:       binding[attest.KeyHashSize:],
	}
	key := chain.LeafKey
	if options.Unsigned {
		key = nil
	}
	report, err := document.Issue(key)
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{
		Evidence: attest.Evidence{
			Version:  attest.EvidenceVersion,
			TEE:      "nitro",
			Nonce:    request.Nonce,
			KeyHash:  request.KeyHash,
			UserData: request.UserData,
			Report:   report,
		},
		Request: request,
		PCRs:    Measurements(registers),
		Root:    chain.RootPEM(),
		Chain:   chain,
		Device: &NSM{ModuleID: ModuleID, Issue: func(publicKey, userData, nonce []byte) ([]byte, error) {
			issued := document
			issued.PublicKey, issued.UserData, issued.Nonce = publicKey, userData, nonce
			return issued.Issue(key)
		}},
		Document: document,
	}
}
