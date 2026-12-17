// Package tdxtest builds TDX evidence for tests: a test-only certificate
// chain in the format of Intel's with all of its keys, and version 4 quotes
// that it signs through the encoders of go-tdx-guest.
package tdxtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
)

// CPUSVN are the SGX TCB components that every PCK certificate states, with
// PCE SVN 11.
var CPUSVN = []byte{4, 4, 2, 2, 3, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0}

// TEETCBSVN is the TEE TCB SVN of every fixture quote.
var TEETCBSVN = []byte{5, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

// IntelQEVendorID is the vendor ID of Intel's quoting enclave, which every
// fixture quote names.
var IntelQEVendorID = []byte{0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07}

// QESigner and QESVN are the signer and the security version of the quoting
// enclave of every fixture quote; FMSPC is the platform of every PCK
// certificate.
var QESigner = bytes.Repeat([]byte{0xe2}, 32)

const (
	QESVN = 8
	FMSPC = "7e577e570000"
)

// RootCRLURL is where the certificates of a chain say the revocation list
// of the root CA is: the address of Intel's.
const RootCRLURL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"

// attributeSEPTVEDisable is the TD attribute that Linux guests require.
const attributeSEPTVEDisable = 1 << 28

var oidSGXExtension = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}

// Chain is a test-only chain: a root CA, a PCK platform CA, a PCK
// certificate and the attestation key of a quoting enclave.
type Chain struct {
	Root, Platform, PCK                          *x509.Certificate
	RootKey, PlatformKey, PCKKey, AttestationKey *ecdsa.PrivateKey
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// NewKey returns a P-256 key that belongs to no chain.
func NewKey(t testing.TB) *ecdsa.PrivateKey {
	return newKey(t)
}

func sgxExtension(t testing.TB) pkix.Extension {
	t.Helper()
	type octets struct {
		ID    asn1.ObjectIdentifier
		Value []byte
	}
	type integer struct {
		ID    asn1.ObjectIdentifier
		Value int
	}
	type sequence struct {
		ID    asn1.ObjectIdentifier
		Value []asn1.RawValue
	}
	member := func(numbers ...int) asn1.ObjectIdentifier {
		return append(append(asn1.ObjectIdentifier{}, oidSGXExtension...), numbers...)
	}
	raw := func(value any) asn1.RawValue {
		encoded, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: encoded}
	}
	cpuSVN := CPUSVN
	var components []asn1.RawValue
	for index, svn := range cpuSVN {
		components = append(components, raw(integer{member(2, index+1), int(svn)}))
	}
	components = append(components, raw(integer{member(2, 17), 11}), raw(octets{member(2, 18), cpuSVN}))
	value, err := asn1.Marshal([]asn1.RawValue{
		raw(octets{member(1), bytes.Repeat([]byte{0x70}, 16)}),
		raw(sequence{member(2), components}),
		raw(octets{member(3), []byte{0, 0}}),
		raw(octets{member(4), []byte{0x7e, 0x57, 0x7e, 0x57, 0, 0}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSGXExtension, Value: value}
}

// NewChain generates a chain that is valid from an hour ago for a year.
func NewChain(t testing.TB) *Chain {
	t.Helper()
	chain := &Chain{RootKey: newKey(t), PlatformKey: newKey(t), PCKKey: newKey(t), AttestationKey: newKey(t)}
	notBefore := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	serial := int64(0)
	create := func(commonName string, key, parentKey *ecdsa.PrivateKey, parent *x509.Certificate, authority bool) *x509.Certificate {
		serial++
		template := &x509.Certificate{
			Version:               3,
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: commonName, Organization: []string{"TEESTA test fixture"}},
			NotBefore:             notBefore,
			NotAfter:              notBefore.Add(365 * 24 * time.Hour),
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			CRLDistributionPoints: []string{RootCRLURL},
			BasicConstraintsValid: true,
			IsCA:                  authority,
			KeyUsage:              x509.KeyUsageDigitalSignature,
		}
		if authority {
			template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		} else {
			identifier := sha256.Sum256(publicBytes(t, key))
			template.SubjectKeyId = identifier[:20]
			template.ExtraExtensions = []pkix.Extension{sgxExtension(t)}
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	chain.Root = create("Intel SGX Root CA", chain.RootKey, chain.RootKey, nil, true)
	chain.Platform = create("Intel SGX PCK Platform CA", chain.PlatformKey, chain.RootKey, chain.Root, true)
	chain.PCK = create("Intel SGX PCK Certificate", chain.PCKKey, chain.PlatformKey, chain.Platform, false)
	return chain
}

// RootPEM is the root CA in PEM: the emulation root of the chain.
func (chain *Chain) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})
}

// Quote is what a fixture quote states and how it is signed. The zero value
// is a quote of a TD without debugging, signed as a quoting enclave signs.
type Quote struct {
	// MRTD and RTMRs are 48 bytes each; zeros when empty.
	MRTD       []byte
	RTMRs      [4][]byte
	ReportData [64]byte
	// Debug sets the debug bit of the TD attributes; Attributes are further
	// bits of them.
	Debug      bool
	Attributes uint64
	// TEETCBSVN replaces the 16 bytes of the fixture's.
	TEETCBSVN []byte

	// QEReportSigner signs the QE report in place of the PCK key.
	QEReportSigner *ecdsa.PrivateKey
	// QuoteSigner signs the quote in place of the attestation key that the
	// quote names.
	QuoteSigner *ecdsa.PrivateKey
	// UnboundKey makes the QE report bind another attestation key.
	UnboundKey bool
	// Certificates replace the PCK certificate, the platform CA and the root
	// CA as the chain that the quote carries.
	Certificates []*x509.Certificate
}

func register(value []byte) []byte {
	result := make([]byte, 48)
	copy(result, value)
	return result
}

func sign(t testing.TB, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature
}

func publicBytes(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	public, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return public.Bytes()[1:]
}

// Sign builds the quote and signs it with the keys of the chain.
func (chain *Chain) Sign(t testing.TB, quote Quote) []byte {
	t.Helper()
	attributes := quote.Attributes | attributeSEPTVEDisable
	if quote.Debug {
		attributes |= 1
	}
	svn := quote.TEETCBSVN
	if svn == nil {
		svn = TEETCBSVN
	}
	header := &pb.Header{
		Version:            abi.QuoteVersion,
		AttestationKeyType: abi.AttestationKeyType,
		TeeType:            abi.TeeTDX,
		QeSvn:              []byte{8, 0},
		PceSvn:             []byte{11, 0},
		QeVendorId:         IntelQEVendorID,
		UserData:           make([]byte, 20),
	}
	body := &pb.TDQuoteBody{
		TeeTcbSvn:      svn,
		MrSeam:         bytes.Repeat([]byte{0x5e}, 48),
		MrSignerSeam:   make([]byte, 48),
		SeamAttributes: make([]byte, 8),
		TdAttributes:   binary.LittleEndian.AppendUint64(nil, attributes),
		Xfam:           binary.LittleEndian.AppendUint64(nil, 0xe7),
		MrTd:           register(quote.MRTD),
		MrConfigId:     make([]byte, 48),
		MrOwner:        make([]byte, 48),
		MrOwnerConfig:  make([]byte, 48),
		Rtmrs:          [][]byte{register(quote.RTMRs[0]), register(quote.RTMRs[1]), register(quote.RTMRs[2]), register(quote.RTMRs[3])},
		ReportData:     quote.ReportData[:],
	}
	headerBytes, err := abi.HeaderToAbiBytes(header)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := abi.TdQuoteBodyToAbiBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	quoteSigner := quote.QuoteSigner
	if quoteSigner == nil {
		quoteSigner = chain.AttestationKey
	}
	attestationKey := publicBytes(t, chain.AttestationKey)
	authData := []byte("fixture QE authentication data.")
	bound := attestationKey
	if quote.UnboundKey {
		bound = publicBytes(t, newKey(t))
	}
	binding := sha256.Sum256(append(append([]byte(nil), bound...), authData...))
	qeReport := &pb.EnclaveReport{
		CpuSvn:     make([]byte, 16),
		Reserved1:  make([]byte, 28),
		Attributes: append([]byte{0x11}, make([]byte, 15)...),
		MrEnclave:  bytes.Repeat([]byte{0xe1}, 32),
		Reserved2:  make([]byte, 32),
		MrSigner:   QESigner,
		Reserved3:  make([]byte, 96),
		IsvProdId:  2,
		IsvSvn:     QESVN,
		Reserved4:  make([]byte, 60),
		ReportData: append(binding[:], make([]byte, 32)...),
	}
	qeReportBytes, err := abi.EnclaveReportToAbiBytes(qeReport)
	if err != nil {
		t.Fatal(err)
	}
	qeReportSigner := quote.QEReportSigner
	if qeReportSigner == nil {
		qeReportSigner = chain.PCKKey
	}
	certificates := quote.Certificates
	if certificates == nil {
		certificates = []*x509.Certificate{chain.PCK, chain.Platform, chain.Root}
	}
	var certificatePEM bytes.Buffer
	for _, certificate := range certificates {
		_ = pem.Encode(&certificatePEM, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	certificationSize := uint32(len(qeReportBytes) + 64 + 2 + len(authData) + 6 + certificatePEM.Len())
	encoded, err := abi.QuoteToAbiBytes(&pb.QuoteV4{
		Header:         header,
		TdQuoteBody:    body,
		SignedDataSize: 64 + 64 + 6 + certificationSize,
		SignedData: &pb.Ecdsa256BitQuoteV4AuthData{
			Signature:           sign(t, quoteSigner, append(append([]byte(nil), headerBytes...), bodyBytes...)),
			EcdsaAttestationKey: attestationKey,
			CertificationData: &pb.CertificationData{
				CertificateDataType: 6,
				Size:                certificationSize,
				QeReportCertificationData: &pb.QEReportCertificationData{
					QeReport:          qeReport,
					QeReportSignature: sign(t, qeReportSigner, qeReportBytes),
					QeAuthData:        &pb.QeAuthData{ParsedDataSize: uint32(len(authData)), Data: authData},
					PckCertificateChainData: &pb.PCKCertificateChainData{
						CertificateDataType: 5,
						Size:                uint32(certificatePEM.Len()),
						PckCertChain:        certificatePEM.Bytes(),
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
