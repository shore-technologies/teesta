package tdxtest

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
)

// TEE is the name of the TEE of the fixture evidence.
const TEE = "tdx"

type Options struct {
	// Debug sets the debug bit of the TD attributes.
	Debug bool
	// MRTD and RTMRs are the measurements of the TD, 48 bytes each; fixed
	// values when MRTD is empty, with RTMR3 zero.
	MRTD  []byte
	RTMRs [4][]byte
	// Request is what the quote binds; a fixed request when its nonce is empty.
	Request attest.Request
	// Chain signs the quote; a new chain when nil.
	Chain *Chain
}

type Fixture struct {
	// Evidence is collected for Request.
	Evidence attest.Evidence
	Request  attest.Request
	// Measurements are the registers of the quote as the appraiser names
	// them (MRTD, RTMR0 to RTMR3), in lower-case hexadecimal.
	Measurements map[string]string
	// Root is the root CA of the chain in PEM: the emulation root.
	Root  []byte
	Chain *Chain
	// Quote is what the report of the evidence was signed from.
	Quote Quote
	// Provider is a TSM report interface whose TDX guest driver answers
	// every request with a quote of the fixture's TD.
	Provider *TSM
}

// Binding is the report data that binds a request.
func Binding(request attest.Request) [64]byte {
	var keyHash [attest.KeyHashSize]byte
	copy(keyHash[:], request.KeyHash)
	return attest.Binding(keyHash, request.Nonce, request.UserData)
}

// New builds a signed quote whose report data binds the request.
func New(t testing.TB, options Options) Fixture {
	t.Helper()
	request := options.Request
	if len(request.Nonce) == 0 {
		request = attest.Request{
			Nonce:    bytes.Repeat([]byte{0x6e}, 32),
			KeyHash:  bytes.Repeat([]byte{0x4b}, attest.KeyHashSize),
			UserData: []byte("fixture"),
		}
	}
	chain := options.Chain
	if chain == nil {
		chain = NewChain(t)
	}
	quote := Quote{MRTD: options.MRTD, RTMRs: options.RTMRs, Debug: options.Debug, ReportData: Binding(request)}
	if len(quote.MRTD) == 0 {
		quote.MRTD = bytes.Repeat([]byte{0xd0}, 48)
		quote.RTMRs = [4][]byte{bytes.Repeat([]byte{0xa0}, 48), bytes.Repeat([]byte{0xa1}, 48), bytes.Repeat([]byte{0xa2}, 48), nil}
	}
	measurements := map[string]string{"MRTD": hex.EncodeToString(register(quote.MRTD))}
	for index, value := range quote.RTMRs {
		measurements[fmt.Sprintf("RTMR%d", index)] = hex.EncodeToString(register(value))
	}
	return Fixture{
		Evidence: attest.Evidence{
			Version:  attest.EvidenceVersion,
			TEE:      TEE,
			Nonce:    request.Nonce,
			KeyHash:  request.KeyHash,
			UserData: request.UserData,
			Report:   chain.Sign(t, quote),
		},
		Request:      request,
		Measurements: measurements,
		Root:         chain.RootPEM(),
		Chain:        chain,
		Quote:        quote,
		Provider: NewTSM("tdx_guest", func(reportData [64]byte) ([]byte, error) {
			answer := quote
			answer.ReportData = reportData
			return chain.Sign(t, answer), nil
		}),
	}
}

// MeasurementFile is what a build of the tdx target records for the TD of
// the fixture: MRTD, RTMR1 and RTMR2 computed, RTMR0 not computed.
func (fixture Fixture) MeasurementFile() attest.MeasurementFile {
	file := attest.MeasurementFile{Target: "tdx", Family: "tdx", Measurements: map[string]attest.Measurement{
		"RTMR0": {Status: "not-computed", Reason: "depends on the firmware configuration of the host"},
	}}
	for _, name := range []string{"MRTD", "RTMR1", "RTMR2"} {
		file.Measurements[name] = attest.Measurement{Status: "computed", Algorithm: "sha384", Value: fixture.Measurements[name]}
	}
	return file
}
