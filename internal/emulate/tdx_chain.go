package emulate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// The common names of Intel's chain. Verifiers of TDX quotes require
	// them; the organization and the serial-number attribute of every
	// subject say that the chain is not Intel's.
	tdxRootName     = "Intel SGX Root CA"
	tdxPlatformName = "Intel SGX PCK Platform CA"
	tdxPCKName      = "Intel SGX PCK Certificate"

	// TDXOrganization is the organization of every certificate of the chain.
	TDXOrganization = "TEESTA emulation, not Intel"

	// TDXQEVendorID is the vendor of the quoting enclave that every emulated
	// quote names, in place of Intel's.
	TDXQEVendorID = "TEESTA-EMULATION"

	// tdxCRL is where the certificates of the chain say their revocation
	// list is: nowhere.
	tdxCRL = "https://emulation.invalid/teesta-test-only.crl"

	tdxKeyFilename = "pck.key"

	// tdxAttributes of every emulated TD: no debugging, and EPT violations
	// are not turned into #VE, as Linux guests require.
	tdxAttributes = 1 << 28
	// tdxXFAM of every emulated TD: x87, SSE, AVX and AVX-512 state.
	tdxXFAM = 0xe7

	tdxQuoteVersion       = 4
	tdxAttestationKeyType = 2
	tdxTEEType            = 0x81
	tdxHeaderSize         = 48
	tdxBodySize           = 584
	tdxQEReportSize       = 384
	tdxRegisterSize       = 48
)

var (
	// TDXTEETCBSVN is the TEE TCB SVN of every emulated quote: the security
	// versions of a TDX module 1.5 and its loader.
	TDXTEETCBSVN = [16]byte{5, 1, 9}

	// tdxPlatformTCB is the TCB that the PCK certificate states: the SGX TCB
	// components, which are also the CPU SVN, and the PCE SVN.
	tdxPlatformTCB = [16]byte{9, 9, 2, 2, 3, 1, 0, 3}
	tdxPCESVN      = uint16(11)

	oidSGXExtension = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}
)

// TDXMeasurements are the measurements of a TD that a quote states: the
// build-time measurement and the four runtime measurement registers.
type TDXMeasurements struct {
	MRTD  [tdxRegisterSize]byte
	RTMR0 [tdxRegisterSize]byte
	RTMR1 [tdxRegisterSize]byte
	RTMR2 [tdxRegisterSize]byte
	RTMR3 [tdxRegisterSize]byte
}

// ParseTDXMeasurements reads the measurements from hexadecimal values under
// the names MRTD and RTMR0 to RTMR3, as measurements.json records them. A
// register without a value is zero; other names are ignored.
func ParseTDXMeasurements(values map[string]string) (TDXMeasurements, error) {
	var measurements TDXMeasurements
	for name, register := range map[string]*[tdxRegisterSize]byte{
		"MRTD": &measurements.MRTD, "RTMR0": &measurements.RTMR0, "RTMR1": &measurements.RTMR1,
		"RTMR2": &measurements.RTMR2, "RTMR3": &measurements.RTMR3,
	} {
		value, exists := values[name]
		if !exists || value == "" {
			continue
		}
		decoded, err := hex.DecodeString(value)
		if err != nil {
			return TDXMeasurements{}, fmt.Errorf("the recorded %s is not hexadecimal", name)
		}
		if len(decoded) != tdxRegisterSize {
			return TDXMeasurements{}, fmt.Errorf("the recorded %s must be %d bytes, got %d", name, tdxRegisterSize, len(decoded))
		}
		copy(register[:], decoded)
	}
	return measurements, nil
}

// TDXChain is a test-only certificate chain in the format of Intel's: the
// root CA, the PCK platform CA and the provisioning certification key (PCK)
// certificate of the emulated platform. The PCK key certifies the attestation
// key of an emulated quoting enclave, which signs quotes.
type TDXChain struct {
	RootCA     *x509.Certificate
	PlatformCA *x509.Certificate
	PCK        *x509.Certificate
	// Root is the path of the PEM file of the root CA.
	Root string
	key  *ecdsa.PrivateKey
	// The attestation key is made anew whenever the chain is loaded, as a
	// quoting enclave does; the QE report certifies it.
	attestationKey    *ecdsa.PrivateKey
	attestationPublic []byte
	qeReport          []byte
	qeReportSignature []byte
}

func tdxName(commonName string) pkix.Name {
	return pkix.Name{
		Organization: []string{TDXOrganization},
		SerialNumber: Marker,
		CommonName:   commonName,
	}
}

// tdxPCKExtension is the SGX extension of a PCK certificate, from which a
// verifier reads the platform that the key was provisioned for.
func tdxPCKExtension(ppid []byte) (pkix.Extension, error) {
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
	type enumerated struct {
		ID    asn1.ObjectIdentifier
		Value asn1.Enumerated
	}
	member := func(number int) asn1.ObjectIdentifier {
		return append(append(asn1.ObjectIdentifier{}, oidSGXExtension...), number)
	}
	var items, components []asn1.RawValue
	add := func(list *[]asn1.RawValue, value any) error {
		encoded, err := asn1.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode the SGX extension of the PCK certificate: %w", err)
		}
		*list = append(*list, asn1.RawValue{FullBytes: encoded})
		return nil
	}
	for index, svn := range tdxPlatformTCB {
		if err := add(&components, integer{append(member(2), index+1), int(svn)}); err != nil {
			return pkix.Extension{}, err
		}
	}
	if err := add(&components, integer{append(member(2), 17), int(tdxPCESVN)}); err != nil {
		return pkix.Extension{}, err
	}
	if err := add(&components, octets{append(member(2), 18), tdxPlatformTCB[:]}); err != nil {
		return pkix.Extension{}, err
	}
	for _, item := range []any{
		octets{member(1), ppid},            // PPID
		sequence{member(2), components},    // TCB
		octets{member(3), []byte{0, 0}},    // PCE ID
		octets{member(4), make([]byte, 6)}, // FMSPC: no Intel platform
		enumerated{member(5), 0},           // SGX type: standard
	} {
		if err := add(&items, item); err != nil {
			return pkix.Extension{}, err
		}
	}
	value, err := asn1.Marshal(items)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("encode the SGX extension of the PCK certificate: %w", err)
	}
	return pkix.Extension{Id: oidSGXExtension, Value: value}, nil
}

// createTDXChain generates the keys and certificates of a new chain.
func createTDXChain(now time.Time) (root, platform, pck []byte, key *ecdsa.PrivateKey, err error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the root CA key: %w", err)
	}
	platformKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the PCK platform CA key: %w", err)
	}
	if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the PCK key: %w", err)
	}
	notBefore := now.Add(-time.Hour).UTC().Truncate(time.Second)
	notAfter := notBefore.Add(chainValidity)
	template := func(commonName string) (*x509.Certificate, error) {
		serial, err := serialNumber()
		if err != nil {
			return nil, err
		}
		return &x509.Certificate{
			Version:               3,
			SerialNumber:          serial,
			Subject:               tdxName(commonName),
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			CRLDistributionPoints: []string{tdxCRL},
			BasicConstraintsValid: true,
		}, nil
	}
	rootTemplate, err := template(tdxRootName)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	rootTemplate.IsCA, rootTemplate.MaxPathLen = true, 1
	rootTemplate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if root, err = x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the root CA certificate: %w", err)
	}
	rootCertificate, err := x509.ParseCertificate(root)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	platformTemplate, err := template(tdxPlatformName)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	platformTemplate.IsCA, platformTemplate.MaxPathLenZero = true, true
	platformTemplate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if platform, err = x509.CreateCertificate(rand.Reader, platformTemplate, rootCertificate, &platformKey.PublicKey, rootKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the PCK platform CA certificate: %w", err)
	}
	platformCertificate, err := x509.ParseCertificate(platform)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	identifier := sha256.Sum256(publicKey)
	extension, err := tdxPCKExtension(identifier[:16])
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pckTemplate, err := template(tdxPCKName)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// A verifier requires exactly the six extensions of Intel's PCK
	// certificates: key usage, basic constraints, both key identifiers, the
	// CRL distribution point and the SGX extension.
	pckTemplate.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	pckTemplate.SubjectKeyId = identifier[16:]
	pckTemplate.ExtraExtensions = []pkix.Extension{extension}
	if pck, err = x509.CreateCertificate(rand.Reader, pckTemplate, platformCertificate, &key.PublicKey, platformKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the PCK certificate: %w", err)
	}
	return root, platform, pck, key, nil
}

// LoadOrCreateTDXChain reads the chain of the directory, or creates it there
// when the directory has none. The directory holds the certificates
// (chain.pem), the emulation root for verifiers (root.pem) and the private
// key of the PCK certificate (pck.key, readable by its owner only). The keys
// of the root CA and the PCK platform CA are discarded after the chain is
// created.
func LoadOrCreateTDXChain(dir string, now time.Time) (*TDXChain, error) {
	chainPath := filepath.Join(dir, chainFilename)
	keyPath := filepath.Join(dir, tdxKeyFilename)
	rootPath := filepath.Join(dir, RootFilename)
	if _, err := os.Stat(chainPath); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create the emulation chain directory: %w", err)
		}
		root, platform, pck, key, err := createTDXChain(now)
		if err != nil {
			return nil, err
		}
		encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("encode the PCK key: %w", err)
		}
		// The key is written first and the chain last: a directory without
		// chain.pem is created again.
		if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600); err != nil {
			return nil, fmt.Errorf("write the PCK key: %w", err)
		}
		if err := writeFile(rootPath, certificatePEM(root), 0644); err != nil {
			return nil, fmt.Errorf("write the emulation root: %w", err)
		}
		if err := writeFile(chainPath, certificatePEM(root, platform, pck), 0644); err != nil {
			return nil, fmt.Errorf("write the emulation chain: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("inspect the emulation chain: %w", err)
	}

	data, err := os.ReadFile(chainPath)
	if err != nil {
		return nil, fmt.Errorf("read the emulation chain: %w", err)
	}
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the emulation chain %s holds an invalid certificate: %w", chainPath, err)
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) != 3 {
		return nil, fmt.Errorf("the emulation chain %s holds %d certificates, want 3; remove %s to create a new chain", chainPath, len(certificates), dir)
	}
	chain := &TDXChain{RootCA: certificates[0], PlatformCA: certificates[1], PCK: certificates[2], Root: rootPath}
	for index, commonName := range []string{tdxRootName, tdxPlatformName, tdxPCKName} {
		certificate := certificates[index]
		if certificate.Subject.SerialNumber != Marker {
			return nil, fmt.Errorf("the certificate %q of %s is not a TEESTA emulation certificate", certificate.Subject.CommonName, chainPath)
		}
		if certificate.Subject.CommonName != commonName {
			return nil, fmt.Errorf("the certificate %q of %s is not the %q of a TDX emulation chain", certificate.Subject.CommonName, chainPath, commonName)
		}
		if now.After(certificate.NotAfter) {
			return nil, fmt.Errorf("the emulation chain %s expired on %s; remove %s to create a new chain", chainPath, certificate.NotAfter.Format(time.DateOnly), dir)
		}
	}
	if err := chain.PlatformCA.CheckSignatureFrom(chain.RootCA); err != nil {
		return nil, fmt.Errorf("the emulation chain %s is broken: %w", chainPath, err)
	}
	if err := chain.PCK.CheckSignatureFrom(chain.PlatformCA); err != nil {
		return nil, fmt.Errorf("the emulation chain %s is broken: %w", chainPath, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read the PCK key: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("the PCK key %s is accessible to other users (mode %04o)", keyPath, info.Mode().Perm())
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read the PCK key: %w", err)
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("the PCK key %s is not PEM", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the PCK key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(chain.PCK.PublicKey) {
		return nil, fmt.Errorf("the PCK key %s does not belong to the certificate of %s", keyPath, chainPath)
	}
	chain.key = key
	if _, err := os.Stat(rootPath); err != nil {
		if err := writeFile(rootPath, certificatePEM(chain.RootCA.Raw), 0644); err != nil {
			return nil, fmt.Errorf("write the emulation root: %w", err)
		}
	}
	if err := chain.certifyAttestationKey(); err != nil {
		return nil, err
	}
	return chain, nil
}

// signP256 signs the SHA-256 digest of a message and encodes the signature as
// quotes carry it: r and s, 32 bytes each.
func signP256(key *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

// certifyAttestationKey makes the attestation key of the emulated quoting
// enclave and the QE report that binds it, signed by the PCK key.
func (chain *TDXChain) certifyAttestationKey() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate the attestation key: %w", err)
	}
	public, err := key.PublicKey.ECDH()
	if err != nil {
		return fmt.Errorf("encode the attestation key: %w", err)
	}
	// The uncompressed point without its format byte: x and y.
	chain.attestationKey, chain.attestationPublic = key, public.Bytes()[1:]

	report := make([]byte, tdxQEReportSize)
	enclave := sha256.Sum256([]byte("teesta emulated quoting enclave"))
	signer := sha256.Sum256([]byte("teesta emulated quoting enclave signer"))
	binding := sha256.Sum256(append(append([]byte(nil), chain.attestationPublic...), Marker...))
	copy(report[0x00:0x10], tdxPlatformTCB[:])            // CPU SVN
	copy(report[0x30:0x40], []byte{0x11})                 // attributes: initialized, 64-bit
	copy(report[0x40:0x60], enclave[:])                   // MRENCLAVE
	copy(report[0x80:0xA0], signer[:])                    // MRSIGNER
	binary.LittleEndian.PutUint16(report[0x100:0x102], 2) // product ID of a TD quoting enclave
	binary.LittleEndian.PutUint16(report[0x102:0x104], 8) // security version
	copy(report[0x140:0x160], binding[:])                 // report data: SHA-256(attestation key || QE authentication data)
	signature, err := signP256(chain.key, report)
	if err != nil {
		return fmt.Errorf("sign the QE report: %w", err)
	}
	chain.qeReport, chain.qeReportSignature = report, signature
	return nil
}

// SignQuote builds a version 4 TD quote with the given measurements and
// report data, signs it with the attestation key and appends the QE report
// and the PCK certificate chain as its certification data, as a quoting
// enclave does. The TD of the quote does not allow debugging.
func (chain *TDXChain) SignQuote(measurements TDXMeasurements, reportData [64]byte) ([]byte, error) {
	if chain == nil || chain.attestationKey == nil {
		return nil, errors.New("the TDX emulation chain has no attestation key")
	}
	quote := make([]byte, tdxHeaderSize+tdxBodySize, 8192)
	binary.LittleEndian.PutUint16(quote[0:2], tdxQuoteVersion)
	binary.LittleEndian.PutUint16(quote[2:4], tdxAttestationKeyType)
	binary.LittleEndian.PutUint32(quote[4:8], tdxTEEType)
	binary.LittleEndian.PutUint16(quote[8:10], tdxPCESVN) // PCE SVN
	binary.LittleEndian.PutUint16(quote[10:12], 8)        // QE SVN
	copy(quote[12:28], TDXQEVendorID)

	body := quote[tdxHeaderSize:]
	module := sha512.Sum384([]byte("teesta emulated tdx module"))
	copy(body[0x00:0x10], TDXTEETCBSVN[:])                        // TEE TCB SVN
	copy(body[0x10:0x40], module[:])                              // MRSEAM
	binary.LittleEndian.PutUint64(body[0x78:0x80], tdxAttributes) // TD attributes
	binary.LittleEndian.PutUint64(body[0x80:0x88], tdxXFAM)       // XFAM
	copy(body[0x88:0xB8], measurements.MRTD[:])                   // MRTD
	copy(body[0x148:0x178], measurements.RTMR0[:])                // RTMR0
	copy(body[0x178:0x1A8], measurements.RTMR1[:])                // RTMR1
	copy(body[0x1A8:0x1D8], measurements.RTMR2[:])                // RTMR2
	copy(body[0x1D8:0x208], measurements.RTMR3[:])                // RTMR3
	copy(body[0x208:0x248], reportData[:])                        // report data
	signature, err := signP256(chain.attestationKey, quote)
	if err != nil {
		return nil, fmt.Errorf("sign the quote: %w", err)
	}

	certificates := certificatePEM(chain.PCK.Raw, chain.PlatformCA.Raw, chain.RootCA.Raw)
	// QE report certification data: the QE report, its signature by the PCK
	// key, the QE authentication data and the PCK certificate chain.
	certification := append(append([]byte(nil), chain.qeReport...), chain.qeReportSignature...)
	certification = binary.LittleEndian.AppendUint16(certification, uint16(len(Marker)))
	certification = append(certification, Marker...)
	certification = binary.LittleEndian.AppendUint16(certification, 5) // PCK certificate chain
	certification = binary.LittleEndian.AppendUint32(certification, uint32(len(certificates)))
	certification = append(certification, certificates...)

	signed := append(signature, chain.attestationPublic...)
	signed = binary.LittleEndian.AppendUint16(signed, 6) // QE report certification data
	signed = binary.LittleEndian.AppendUint32(signed, uint32(len(certification)))
	signed = append(signed, certification...)

	quote = binary.LittleEndian.AppendUint32(quote, uint32(len(signed)))
	return append(quote, signed...), nil
}

// Respond returns the function that answers a report request with a quote of
// the given measurements, as a Signer calls it.
func (chain *TDXChain) Respond(measurements TDXMeasurements) func(reportData [64]byte) ([]byte, error) {
	return func(reportData [64]byte) ([]byte, error) {
		return chain.SignQuote(measurements, reportData)
	}
}
