// Package sevsnptest builds SEV-SNP evidence for tests from the fake guest
// device and the test-only AMD certificate chain of go-sev-guest.
package sevsnptest

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	labi "github.com/google/go-sev-guest/client/linuxabi"
	test "github.com/google/go-sev-guest/testing"
	"github.com/shore-technologies/teesta/internal/attest"
)

// TCB is the TCB version that every fixture report states.
const TCB = 0x0a04000000000302

type Options struct {
	// VLEK signs the report with the VLEK instead of the VCEK.
	VLEK bool
	// Debug sets the debug bit of the guest policy.
	Debug bool
	// Measurement is the launch measurement; 48 bytes of 0xc4 when empty.
	Measurement []byte
	// Request is what the report binds; a fixed request when its nonce is empty.
	Request attest.Request
}

type Fixture struct {
	// Evidence is collected for Request.
	Evidence    attest.Evidence
	Request     attest.Request
	Measurement []byte
	// Provider answers a report request for the binding of Request only.
	Provider *test.QuoteProvider
	// Root is the test chain for VCEK-signed and VLEK-signed reports
	// (ARK, ASK, ASVK); VCEKRoot lacks the ASVK.
	Root     []byte
	VCEKRoot []byte
}

// New builds a signed report whose report data binds the request.
func New(t testing.TB, options Options) Fixture {
	t.Helper()
	now := time.Now()
	signer, err := test.DefaultTestOnlyCertChain(test.GetProductName(), now)
	if err != nil {
		t.Fatal(err)
	}
	request := options.Request
	if len(request.Nonce) == 0 {
		request = attest.Request{
			Nonce:    bytes.Repeat([]byte{0x6e}, 32),
			KeyHash:  bytes.Repeat([]byte{0x4b}, attest.KeyHashSize),
			UserData: []byte("fixture"),
		}
	}
	measurement := options.Measurement
	if len(measurement) == 0 {
		measurement = bytes.Repeat([]byte{0xc4}, 48)
	}
	keyHash, err := attest.NormalizeKeyHash(request.KeyHash)
	if err != nil {
		t.Fatal(err)
	}
	binding := attest.Binding(keyHash, request.Nonce, request.UserData)

	key := abi.ReportSigner(abi.VcekReportSigner)
	if options.VLEK {
		key = abi.VlekReportSigner
	}
	raw := test.CreateRawReport(&test.TestReportOptions{ReportData: binding[:], SignerInfo: abi.SignerInfo{SigningKey: key}})
	report, err := abi.ReportToProto(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	report.Policy = abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true, Debug: options.Debug})
	report.Measurement = measurement
	report.CurrentTcb, report.CommittedTcb, report.LaunchTcb, report.ReportedTcb = TCB, TCB, TCB, TCB
	patched, err := abi.ReportToAbiBytes(report)
	if err != nil {
		t.Fatal(err)
	}
	var output [labi.SnpReportRespReportSize]byte
	copy(output[:], patched)

	provider, err := test.TcQuoteProvider([]test.TestCase{{Input: binding, Output: output}}, &test.DeviceOptions{
		Signer:  signer,
		Now:     now,
		Product: abi.DefaultSevProduct(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := provider.GetRawQuote(binding)
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{
		Evidence: attest.Evidence{
			Version:  attest.EvidenceVersion,
			TEE:      "sev-snp",
			Nonce:    request.Nonce,
			KeyHash:  request.KeyHash,
			UserData: request.UserData,
			Report:   signed,
		},
		Request:     request,
		Measurement: measurement,
		Provider:    provider,
		Root:        bundle(signer.Ark, signer.Ask, signer.Asvk),
		VCEKRoot:    bundle(signer.Ark, signer.Ask),
	}
}

func bundle(certificates ...*x509.Certificate) []byte {
	var encoded bytes.Buffer
	for _, certificate := range certificates {
		_ = pem.Encode(&encoded, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	return encoded.Bytes()
}
