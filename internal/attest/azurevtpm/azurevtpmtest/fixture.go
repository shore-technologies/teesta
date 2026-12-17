package azurevtpmtest

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/shore-technologies/teesta/internal/attest"
)

type Options struct {
	// Hardware is the TEE of the hardware report: HardwareSEVSNP when
	// empty, or HardwareTDX.
	Hardware string
	// Debug makes the hardware report state that debugging is allowed.
	Debug bool
	// PCRs replace values of the SHA-256 bank, by the number of the PCR.
	PCRs map[int][]byte
	// Request is what the quote binds; a fixed request when its nonce is
	// empty.
	Request attest.Request
	// Key is the attestation key of the virtual TPM; Key(t, 0) when nil.
	Key *rsa.PrivateKey
	// SecureBoot is what the runtime claims state about Secure Boot.
	SecureBoot bool
}

// Fixture is an Azure confidential VM and evidence that it issued.
type Fixture struct {
	// Evidence is collected for Request.
	Evidence attest.Evidence
	Request  attest.Request
	Hardware string
	// PCRs are the PCR values of the quote as the appraiser names them
	// (PCR0 to PCR23), in lower-case hexadecimal.
	PCRs map[string]string
	// Paravisor is the measurement of the hardware report, which stands for
	// the paravisor of the machine, in lower-case hexadecimal. Measurements
	// are the PCRs and that measurement as the appraiser reports them.
	Paravisor    string
	Measurements map[string]string
	// Root is the emulation root of the hardware report in PEM.
	Root []byte
	// TPM is the virtual TPM of the machine and IMDS its instance metadata
	// service: what a collector is given.
	TPM  *TPM
	IMDS *IMDS

	// Key is the attestation key; Claims are the runtime claims, Report
	// the HCL report without padding, and Values the PCR values.
	Key    *rsa.PrivateKey
	Claims []byte
	Report []byte
	Values [][]byte
	// HardwareReport is the SEV-SNP report or the TD report, and
	// Endorsement the VCEK certificate or the TD quote.
	HardwareReport []byte
	Endorsement    []byte
}

// Binding is the 64-byte binding of a request.
func Binding(request attest.Request) [64]byte {
	var keyHash [attest.KeyHashSize]byte
	copy(keyHash[:], request.KeyHash)
	return attest.Binding(keyHash, request.Nonce, request.UserData)
}

// QualifyingData is the qualifying data of a quote for a request.
func QualifyingData(request attest.Request) []byte {
	binding := Binding(request)
	digest := sha256.Sum256(binding[:])
	return digest[:]
}

// New builds a machine and evidence that binds the request.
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
	fixture := Fixture{Request: request, Hardware: options.Hardware, Key: options.Key, Values: DefaultPCRs(), PCRs: map[string]string{}}
	if fixture.Hardware == "" {
		fixture.Hardware = HardwareSEVSNP
	}
	if fixture.Key == nil {
		fixture.Key = Key(t, 0)
	}
	for index, value := range options.PCRs {
		fixture.Values[index] = value
	}
	for index, value := range fixture.Values {
		fixture.PCRs[fmt.Sprintf("PCR%d", index)] = hex.EncodeToString(value)
	}
	fixture.Claims = RuntimeClaims(&fixture.Key.PublicKey, options.SecureBoot)
	hcl := HCL{Claims: fixture.Claims}
	reportData := ReportData(fixture.Claims, HashSHA256)
	fixture.IMDS = &IMDS{}
	switch fixture.Hardware {
	case HardwareSEVSNP:
		fixture.HardwareReport, fixture.Endorsement, fixture.Root = SNPReport(t, reportData, options.Debug)
		fixture.IMDS.VCEK = fixture.Endorsement
		fixture.Paravisor = hex.EncodeToString(ParavisorLaunchDigest)
	case HardwareTDX:
		hcl.ReportType = ReportTypeTDX
		fixture.HardwareReport, fixture.Endorsement, fixture.Root = TDReport(t, reportData, options.Debug)
		fixture.IMDS.Quotes = map[string][]byte{string(fixture.HardwareReport): fixture.Endorsement}
		fixture.Paravisor = hex.EncodeToString(ParavisorMRTD)
	default:
		t.Fatalf("no fixture for hardware %q", fixture.Hardware)
	}
	fixture.Measurements = map[string]string{"PARAVISOR": fixture.Paravisor}
	for name, value := range fixture.PCRs {
		fixture.Measurements[name] = value
	}
	hcl.HardwareReport = fixture.HardwareReport
	fixture.Report = hcl.Bytes()
	hcl.Padding = 2600 - len(fixture.Report)
	fixture.TPM = NewTPM(hcl.Bytes(), fixture.Key, fixture.Values)
	fixture.Evidence = fixture.Sign(t, request, Quote{})
	return fixture
}

// Sign returns evidence of the machine for a request with a quote like the
// given one, whose qualifying data and PCRs are those of the machine when
// it names none.
func (fixture Fixture) Sign(t testing.TB, request attest.Request, quote Quote) attest.Evidence {
	t.Helper()
	if quote.QualifyingData == nil {
		quote.QualifyingData = QualifyingData(request)
	}
	if quote.PCRs == nil {
		quote.PCRs = fixture.Values
	}
	attestation, signature := quote.Sign(t, fixture.Key)
	return fixture.Assemble(t, request, Parts{Version: 1, HCLReport: fixture.Report, Quote: attestation, Signature: signature, PCRs: fixture.Values})
}

// Assemble returns evidence of the machine with the given parts.
func (fixture Fixture) Assemble(t testing.TB, request attest.Request, parts Parts) attest.Evidence {
	t.Helper()
	evidence := attest.Evidence{
		Version:  attest.EvidenceVersion,
		TEE:      TEE,
		Nonce:    request.Nonce,
		KeyHash:  request.KeyHash,
		UserData: request.UserData,
		Report:   parts.Encode(t),
	}
	if fixture.Endorsement != nil {
		evidence.Endorsements = [][]byte{fixture.Endorsement}
	}
	return evidence
}

// Decode returns the parts of the report of evidence.
func Decode(t testing.TB, report []byte) Parts {
	t.Helper()
	var parts struct {
		Version   uint64   `cbor:"version"`
		HCLReport []byte   `cbor:"hcl-report"`
		Quote     []byte   `cbor:"quote"`
		Signature []byte   `cbor:"signature"`
		PCRs      [][]byte `cbor:"pcrs"`
	}
	if err := cbor.Unmarshal(report, &parts); err != nil {
		t.Fatal(err)
	}
	return Parts(parts)
}

// MeasurementFile is what a build records for a service of the image that
// runs on the machine, under the name of the service: PCR 11 as a computed
// SHA-256 value, and the measurement of the paravisor as not computed.
func (fixture Fixture) MeasurementFile(service string) attest.MeasurementFile {
	return attest.MeasurementFile{Target: "cvm", Family: "cvm", Measurements: map[string]attest.Measurement{
		service + ".PCR11":     {Status: "computed", Algorithm: "sha256", Value: fixture.PCRs["PCR11"]},
		service + ".PARAVISOR": {Status: "not-computed", Reason: "the build has no reference value for the paravisor"},
	}}
}

// Service is the profile of the Azure service for the hardware of the
// machine: azure-snp or azure-tdx.
func (fixture Fixture) Service() attest.Service {
	return ServiceFor(fixture.Hardware)
}

// ServiceFor is the profile of the Azure service for a TEE.
func ServiceFor(hardware string) attest.Service {
	if hardware == HardwareTDX {
		return attest.Service{Name: "azure-tdx", Evidence: TEE, ImageLink: attest.ImageLinkViaVTPM, Hardware: HardwareTDX,
			Measurements: []string{"azure-tdx.PCR11", "azure-tdx.PARAVISOR"}, DependsOn: []string{"Intel", "Microsoft paravisor"}}
	}
	return attest.Service{Name: "azure-snp", Evidence: TEE, ImageLink: attest.ImageLinkViaVTPM, Hardware: HardwareSEVSNP,
		Measurements: []string{"azure-snp.PCR11", "azure-snp.PARAVISOR"}, DependsOn: []string{"AMD", "Microsoft paravisor"}}
}

// Addresses of the instance metadata service.
const (
	TDQuoteURL = "http://169.254.169.254/acc/tdquote"
	VCEKURL    = "http://169.254.169.254/metadata/THIM/amd/certification"
)

// MetadataRequest is a request that the stand-in of the instance metadata
// service received.
type MetadataRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
}

// IMDS stands in for the instance metadata service of Azure. It answers
// the two requests of the collector, checks them and records them.
type IMDS struct {
	// Quotes are the TD quotes that the service issues, by TD report.
	Quotes map[string][]byte
	// VCEK is the certificate of the VCEK in DER; a service without it
	// when nil.
	VCEK []byte
	// Unreachable, when set, is the error of every request.
	Unreachable error
	// Status and Body, when set, replace the answer.
	Status int
	Body   []byte
	// Location, when set, makes the service answer with a redirect.
	Location string

	mutex      sync.Mutex
	requests   []MetadataRequest
	violations []string
}

// Requests returns the requests that the stand-in received.
func (imds *IMDS) Requests() []MetadataRequest {
	imds.mutex.Lock()
	defer imds.mutex.Unlock()
	return append([]MetadataRequest(nil), imds.requests...)
}

// Violations returns what was wrong with the requests.
func (imds *IMDS) Violations() []string {
	imds.mutex.Lock()
	defer imds.mutex.Unlock()
	return append([]string(nil), imds.violations...)
}

func (imds *IMDS) violation(format string, arguments ...any) {
	imds.violations = append(imds.violations, fmt.Sprintf(format, arguments...))
}

func answer(status int, header http.Header, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(body))}
}

// Do answers a request: the client of a collector.
func (imds *IMDS) Do(request *http.Request) (*http.Response, error) {
	imds.mutex.Lock()
	defer imds.mutex.Unlock()
	var body []byte
	if request.Body != nil {
		body, _ = io.ReadAll(request.Body)
	}
	imds.requests = append(imds.requests, MetadataRequest{Method: request.Method, URL: request.URL.String(), Header: request.Header.Clone(), Body: body})
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	if imds.Unreachable != nil {
		return nil, imds.Unreachable
	}
	if request.Header.Get("Metadata") != "true" {
		imds.violation("%s %s: no header Metadata: true", request.Method, request.URL)
		return answer(http.StatusBadRequest, nil, nil), nil
	}
	if imds.Location != "" {
		return answer(http.StatusFound, http.Header{"Location": {imds.Location}}, nil), nil
	}
	if imds.Status != 0 || imds.Body != nil {
		status := imds.Status
		if status == 0 {
			status = http.StatusOK
		}
		return answer(status, nil, imds.Body), nil
	}
	switch request.URL.String() {
	case TDQuoteURL:
		var document map[string]string
		if request.Method != http.MethodPost || json.Unmarshal(body, &document) != nil || len(document) != 1 {
			imds.violation("%s %s: the request is not a POST of a JSON object with the report alone: %s", request.Method, request.URL, body)
			return answer(http.StatusBadRequest, nil, nil), nil
		}
		report, err := base64.RawURLEncoding.DecodeString(document["report"])
		if err != nil || len(report) != 1024 {
			imds.violation("%s: the report is not a TD report of 1024 bytes in base64url", request.URL)
			return answer(http.StatusBadRequest, nil, nil), nil
		}
		quote, issued := imds.Quotes[string(report)]
		if !issued {
			return answer(http.StatusBadRequest, nil, []byte(`{"error":"the report is not of this host"}`)), nil
		}
		response, _ := json.Marshal(map[string]string{"quote": base64.RawURLEncoding.EncodeToString(quote)})
		return answer(http.StatusOK, nil, response), nil
	case VCEKURL:
		if request.Method != http.MethodGet || len(body) != 0 {
			imds.violation("%s %s: the request is not a GET without a body", request.Method, request.URL)
			return answer(http.StatusBadRequest, nil, nil), nil
		}
		if imds.VCEK == nil {
			return answer(http.StatusNotFound, nil, nil), nil
		}
		response, _ := json.Marshal(map[string]string{
			"vcekCert":         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: imds.VCEK})),
			"tcbm":             "DB18000000000004",
			"certificateChain": "",
		})
		return answer(http.StatusOK, nil, response), nil
	}
	imds.violation("%s %s: the collector asks for nothing but the TD quote and the VCEK certificate", request.Method, request.URL)
	return answer(http.StatusNotFound, nil, nil), nil
}
