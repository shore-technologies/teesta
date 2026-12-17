// Package azurevtpmtest builds the evidence of an Azure confidential VM for
// tests: an HCL report around an SEV-SNP report of the test chain of
// go-sev-guest or around a TD report with a TD quote of the tdxtest chain,
// runtime claims with a generated attestation key, and TPM quotes of that
// key; with stand-ins for the virtual TPM and the instance metadata
// service.
package azurevtpmtest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/go-sev-guest/abi"
	labi "github.com/google/go-sev-guest/client/linuxabi"
	sevtest "github.com/google/go-sev-guest/testing"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
	"github.com/shore-technologies/teesta/internal/attest/tdx/tdxtest"
)

// TEE is the name of the TEE of the fixture evidence.
const TEE = "azure-vtpm"

// The TEEs of the hardware report.
const (
	HardwareSEVSNP = "sev-snp"
	HardwareTDX    = "tdx"
)

// Values of the HCL report.
const (
	ReportTypeSNP uint32 = 2
	ReportTypeTDX uint32 = 4
	HashSHA256    uint32 = 1
	HashSHA384    uint32 = 2
	HashSHA512    uint32 = 3
	// ClaimsOffset is where the runtime claims begin when the runtime data
	// has version 1.
	ClaimsOffset = 1236
)

// Constants of TPM structures.
const (
	Generated   uint32 = 0xff544347
	AttestQuote uint16 = 0x8018
	// AttestCertify is the type of another attestation structure.
	AttestCertify uint16 = 0x8017
	AlgSHA256     uint16 = 0x000b
	AlgSHA384     uint16 = 0x000c
	AlgNull       uint16 = 0x0010
	AlgRSASSA     uint16 = 0x0014
	AlgRSAPSS     uint16 = 0x0016
	PCRCount             = 24
)

// SNPTCB is the TCB version that every SEV-SNP report of the fixture
// states.
const SNPTCB = 0x0a04000000000302

var shared struct {
	sync.Mutex
	keys   []*rsa.PrivateKey
	signer *sevtest.AmdSigner
	chain  *tdxtest.Chain
}

// Key returns an RSA key of the package: the same key for the same number,
// so that tests do not generate one each.
func Key(t testing.TB, number int) *rsa.PrivateKey {
	t.Helper()
	shared.Lock()
	defer shared.Unlock()
	for len(shared.keys) <= number {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		shared.keys = append(shared.keys, key)
	}
	return shared.keys[number]
}

func snpSigner(t testing.TB) *sevtest.AmdSigner {
	t.Helper()
	shared.Lock()
	defer shared.Unlock()
	if shared.signer == nil {
		signer, err := sevtest.DefaultTestOnlyCertChain(sevtest.GetProductName(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		shared.signer = signer
	}
	return shared.signer
}

// TDXChain is the chain that signs the TD quotes of the package.
func TDXChain(t testing.TB) *tdxtest.Chain {
	t.Helper()
	shared.Lock()
	defer shared.Unlock()
	if shared.chain == nil {
		shared.chain = tdxtest.NewChain(t)
	}
	return shared.chain
}

// RuntimeClaims is a document of runtime claims as the paravisor writes
// it, with the given attestation key.
func RuntimeClaims(key *rsa.PublicKey, secureBoot bool) []byte {
	encode := base64.RawURLEncoding.EncodeToString
	other := sha512.Sum512([]byte("fixture HCLEkPub"))
	document := map[string]any{
		"keys": []map[string]any{
			{"kid": "HCLAkPub", "key_ops": []string{"sign"}, "kty": "RSA", "e": encode(big(key.E)), "n": encode(key.N.Bytes())},
			{"kid": "HCLEkPub", "key_ops": []string{"encrypt"}, "kty": "RSA", "e": "AQAB", "n": encode(bytes.Repeat(other[:], 4))},
		},
		"vm-configuration": map[string]any{
			"console-enabled": true,
			"secure-boot":     secureBoot,
			"tpm-enabled":     true,
			"tpm-persisted":   true,
			"vmUniqueId":      "D270E56B-F668-4990-A5BC-9B624576841D",
		},
		"user-data": fmt.Sprintf("%0128d", 0),
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		panic(err)
	}
	return encoded
}

func big(value int) []byte {
	encoded := binary.BigEndian.AppendUint32(nil, uint32(value))
	return bytes.TrimLeft(encoded, "\x00")
}

// HCL is an HCL report. The zero values of the versions and types are
// replaced by those of a report with an SEV-SNP report.
type HCL struct {
	Version     uint32
	DataVersion uint32
	ReportType  uint32
	HashType    uint32
	// HardwareReport is an SEV-SNP report or a TD report.
	HardwareReport []byte
	Claims         []byte
	// Padding is the number of zeros after the report, as an NV index
	// that is larger than the report has them.
	Padding int
}

// Bytes encodes the report.
func (hcl HCL) Bytes() []byte {
	version, dataVersion, reportType, hashType := hcl.Version, hcl.DataVersion, hcl.ReportType, hcl.HashType
	if version == 0 {
		version = 2
	}
	if dataVersion == 0 {
		dataVersion = 1
	}
	if reportType == 0 {
		reportType = ReportTypeSNP
	}
	if hashType == 0 {
		hashType = HashSHA256
	}
	extension := 0
	if dataVersion >= 2 {
		extension = 4
	}
	dataSize := 20 + extension + len(hcl.Claims)
	report := make([]byte, 1216, 1216+dataSize+hcl.Padding)
	put := func(offset int, value uint32) {
		binary.LittleEndian.PutUint32(report[offset:], value)
	}
	put(0, 0x414c4348)
	put(4, version)
	put(8, uint32(1216+dataSize))
	put(12, 2)
	copy(report[32:1216], hcl.HardwareReport)
	for _, value := range []uint32{uint32(dataSize), dataVersion, reportType, hashType, uint32(len(hcl.Claims))} {
		report = binary.LittleEndian.AppendUint32(report, value)
	}
	if extension != 0 {
		report = binary.LittleEndian.AppendUint32(report, 0x7)
	}
	report = append(report, hcl.Claims...)
	return append(report, make([]byte, hcl.Padding)...)
}

// ReportData is the report data that binds runtime claims.
func ReportData(claims []byte, hashType uint32) [64]byte {
	var data [64]byte
	switch hashType {
	case HashSHA384:
		digest := sha512.Sum384(claims)
		copy(data[:], digest[:])
	case HashSHA512:
		data = sha512.Sum512(claims)
	default:
		digest := sha256.Sum256(claims)
		copy(data[:], digest[:])
	}
	return data
}

// SNPReport returns an SEV-SNP report with the given report data, signed
// by the VCEK of the test chain of go-sev-guest, the certificate of that
// VCEK in DER and the chain (ARK, ASK, ASVK) in PEM: the emulation root.
func SNPReport(t testing.TB, reportData [64]byte, debug bool) (report, vcek, root []byte) {
	t.Helper()
	signer := snpSigner(t)
	raw := sevtest.CreateRawReport(&sevtest.TestReportOptions{ReportData: reportData[:], SignerInfo: abi.SignerInfo{SigningKey: abi.VcekReportSigner}})
	parsed, err := abi.ReportToProto(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	parsed.Policy = abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true, Debug: debug})
	parsed.Measurement = ParavisorLaunchDigest
	parsed.CurrentTcb, parsed.CommittedTcb, parsed.LaunchTcb, parsed.ReportedTcb = SNPTCB, SNPTCB, SNPTCB, SNPTCB
	patched, err := abi.ReportToAbiBytes(parsed)
	if err != nil {
		t.Fatal(err)
	}
	var output [labi.SnpReportRespReportSize]byte
	copy(output[:], patched)
	provider, err := sevtest.TcQuoteProvider([]sevtest.TestCase{{Input: reportData, Output: output}}, &sevtest.DeviceOptions{
		Signer:  signer,
		Now:     time.Now(),
		Product: abi.DefaultSevProduct(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := provider.GetRawQuote(reportData)
	if err != nil {
		t.Fatal(err)
	}
	var bundle bytes.Buffer
	for _, certificate := range []*x509.Certificate{signer.Ark, signer.Ask, signer.Asvk} {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	return signed[:abi.ReportSize], signer.Vcek.Raw, bundle.Bytes()
}

// ParavisorLaunchDigest is the launch digest of every SEV-SNP report of the
// fixture, and ParavisorMRTD the MRTD of every TD: the measurement of the
// paravisor.
var (
	ParavisorLaunchDigest = bytes.Repeat([]byte{0xc4}, 48)
	ParavisorMRTD         = bytes.Repeat([]byte{0x9a}, 48)
)

// TDReport returns a TD report with the given report data, the TD quote
// that the tdxtest chain issues for it and the root of that chain in PEM:
// the emulation root.
func TDReport(t testing.TB, reportData [64]byte, debug bool) (report, quote, root []byte) {
	t.Helper()
	chain := TDXChain(t)
	quote = chain.Sign(t, tdxtest.Quote{MRTD: ParavisorMRTD, ReportData: reportData, Debug: debug})
	return TDReportOf(t, quote), quote, chain.RootPEM()
}

// TDReportOf returns the TD report that a TD quote was issued for, as far
// as the quote states it.
func TDReportOf(t testing.TB, quote []byte) []byte {
	t.Helper()
	td, err := tdx.ParseQuotedTD(quote)
	if err != nil {
		t.Fatal(err)
	}
	report := make([]byte, 1024)
	report[0] = 0x81
	copy(report[128:], td.ReportData)
	copy(report[264:], td.TEETCBSVN)
	copy(report[280:], td.MRSEAM)
	copy(report[328:], td.MRSignerSEAM)
	copy(report[512:], td.Attributes)
	copy(report[520:], td.XFAM)
	copy(report[528:], td.MRTD)
	copy(report[576:], td.MRConfigID)
	copy(report[624:], td.MROwner)
	copy(report[672:], td.MROwnerConfig)
	for index, register := range td.RTMRs {
		copy(report[720+48*index:], register)
	}
	return report
}

// Quote is what a TPM quote of the fixture states and how it is signed.
// The zero value of a field is replaced by that of a quote of the virtual
// TPM over all PCRs of the SHA-256 bank.
type Quote struct {
	// QualifyingData is the extra data of the quote.
	QualifyingData []byte
	// PCRs are the values whose digest the quote states.
	PCRs [][]byte
	// Digest replaces the digest of PCRs.
	Digest []byte
	Magic  uint32
	Type   uint16
	// Bank and Select are the PCR selection.
	Bank   uint16
	Select []byte
	// Scheme and Hash are the algorithms that the signature names.
	Scheme uint16
	Hash   uint16
	// SecondBank, when not zero, adds a selection of that bank without
	// a PCR.
	SecondBank uint16
	// Trailer is appended to the attestation structure.
	Trailer []byte
}

// Attestation encodes the TPMS_ATTEST of the quote.
func (quote Quote) Attestation(key *rsa.PublicKey) []byte {
	magic, kind, bank, selected := quote.Magic, quote.Type, quote.Bank, quote.Select
	if magic == 0 {
		magic = Generated
	}
	if kind == 0 {
		kind = AttestQuote
	}
	if bank == 0 {
		bank = AlgSHA256
	}
	if selected == nil {
		selected = []byte{0xff, 0xff, 0xff}
	}
	digest := quote.Digest
	if digest == nil {
		hash := sha256.New()
		for _, value := range quote.PCRs {
			hash.Write(value)
		}
		digest = hash.Sum(nil)
	}
	name := sha256.Sum256(key.N.Bytes())
	sized := func(value []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(value))), value...)
	}
	attestation := binary.BigEndian.AppendUint32(nil, magic)
	attestation = binary.BigEndian.AppendUint16(attestation, kind)
	attestation = append(attestation, sized(append([]byte{0x00, 0x0b}, name[:]...))...)
	attestation = append(attestation, sized(quote.QualifyingData)...)
	attestation = binary.BigEndian.AppendUint64(attestation, 0x2fc8b5)
	attestation = binary.BigEndian.AppendUint32(attestation, 3)
	attestation = binary.BigEndian.AppendUint32(attestation, 1)
	attestation = append(attestation, 1)
	attestation = binary.BigEndian.AppendUint64(attestation, 0x2020031200120003)
	selections := uint32(1)
	if quote.SecondBank != 0 {
		selections = 2
	}
	attestation = binary.BigEndian.AppendUint32(attestation, selections)
	attestation = binary.BigEndian.AppendUint16(attestation, bank)
	attestation = append(attestation, byte(len(selected)))
	attestation = append(attestation, selected...)
	if quote.SecondBank != 0 {
		attestation = binary.BigEndian.AppendUint16(attestation, quote.SecondBank)
		attestation = append(attestation, 3, 0, 0, 0)
	}
	attestation = append(attestation, sized(digest)...)
	return append(attestation, quote.Trailer...)
}

// Sign returns the TPMS_ATTEST of the quote and its TPMT_SIGNATURE by the
// key.
func (quote Quote) Sign(t testing.TB, key *rsa.PrivateKey) (attestation, signature []byte) {
	t.Helper()
	attestation = quote.Attestation(&key.PublicKey)
	return attestation, SignAttestation(t, key, attestation, quote.Scheme, quote.Hash)
}

// SignAttestation signs an attestation structure with RSASSA and SHA-256
// and returns the TPMT_SIGNATURE, which names the given scheme and hash, or
// those two when they are zero.
func SignAttestation(t testing.TB, key *rsa.PrivateKey, attestation []byte, scheme, hash uint16) []byte {
	t.Helper()
	signature, err := signAttestation(key, attestation, scheme, hash)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func signAttestation(key *rsa.PrivateKey, attestation []byte, scheme, hash uint16) ([]byte, error) {
	if scheme == 0 {
		scheme = AlgRSASSA
	}
	if hash == 0 {
		hash = AlgSHA256
	}
	digest := sha256.Sum256(attestation)
	value, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	signature := binary.BigEndian.AppendUint16(nil, scheme)
	signature = binary.BigEndian.AppendUint16(signature, hash)
	signature = binary.BigEndian.AppendUint16(signature, uint16(len(value)))
	return append(signature, value...), nil
}

// Parts are the parts of the report of the evidence.
type Parts struct {
	Version   uint64
	HCLReport []byte
	Quote     []byte
	Signature []byte
	PCRs      [][]byte
}

// Encode encodes the report of the evidence: the CBOR map of the parts.
func (parts Parts) Encode(t testing.TB) []byte {
	t.Helper()
	mode, err := cbor.EncOptions{Sort: cbor.SortNone}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := mode.Marshal(struct {
		Version   uint64   `cbor:"version"`
		HCLReport []byte   `cbor:"hcl-report"`
		Quote     []byte   `cbor:"quote"`
		Signature []byte   `cbor:"signature"`
		PCRs      [][]byte `cbor:"pcrs"`
	}{parts.Version, parts.HCLReport, parts.Quote, parts.Signature, parts.PCRs})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// DefaultPCRs are the PCR values of a machine: PCR n is 32 bytes of n+1,
// and PCR 17 to 22 are ones, as a TPM without dynamic launch has them.
func DefaultPCRs() [][]byte {
	values := make([][]byte, PCRCount)
	for index := range values {
		values[index] = bytes.Repeat([]byte{byte(index + 1)}, 32)
		if index >= 17 && index <= 22 {
			values[index] = bytes.Repeat([]byte{0xff}, 32)
		}
	}
	return values
}
