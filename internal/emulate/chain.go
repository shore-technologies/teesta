// Package emulate plays the security processor for a guest that runs outside
// a TEE: it answers the guest's report requests with evidence in the vendor's
// format, signed by a test-only certificate chain. Nothing it signs is rooted
// in hardware.
package emulate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/uuid"
)

const (
	// Marker is the serial-number attribute of the subject of every
	// certificate of the chain. The other subject attributes follow AMD's
	// naming, because verifiers of SEV-SNP evidence require it.
	Marker = "TEESTA-EMULATION-TEST-ONLY"

	// snpProductLine and snpProductName are the AMD product that the emulated
	// chain claims.
	snpProductLine = "Milan"
	snpProductName = "Milan-B0"

	// SNPTCB is the TCB version of every emulated report and of the VCEK.
	SNPTCB = 0x0a04000000000302

	chainValidity = 10 * 365 * 24 * time.Hour
	rsaKeyBits    = 4096
)

// RootFilename is the PEM bundle that a verifier takes as its emulation root.
const RootFilename = "root.pem"

// SNPChain is a test-only certificate chain in the format of AMD's: the root
// key (ARK), the SEV signing key (ASK) and the chip endorsement key (VCEK)
// that signs reports.
type SNPChain struct {
	ARK  *x509.Certificate
	ASK  *x509.Certificate
	VCEK *x509.Certificate
	// Root is the path of the PEM bundle of the ARK and the ASK.
	Root string
	key  *ecdsa.PrivateKey
}

// ChipID is the chip identifier of the emulated platform. It is derived from
// the VCEK, so that every chain has its own.
func (chain *SNPChain) ChipID() [abi.ChipIDSize]byte {
	return sha512.Sum512(chain.VCEK.RawSubjectPublicKeyInfo)
}

func amdName(commonName string) pkix.Name {
	return pkix.Name{
		Organization:       []string{"Advanced Micro Devices"},
		Country:            []string{"US"},
		OrganizationalUnit: []string{"Engineering"},
		Locality:           []string{"Santa Clara"},
		Province:           []string{"CA"},
		SerialNumber:       Marker,
		CommonName:         commonName,
	}
}

func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	return rand.Int(rand.Reader, limit)
}

// vcekExtensions are the extensions of AMD's key distribution service that a
// verifier reads from a VCEK: the TCB version it was derived for and the chip.
func vcekExtensions(tcb kds.TCBParts, chipID []byte) ([]pkix.Extension, error) {
	type item struct {
		id    asn1.ObjectIdentifier
		value any
		ia5   bool
	}
	items := []item{
		{id: kds.OidStructVersion, value: 0},
		{id: kds.OidProductName1, value: snpProductName, ia5: true},
		{id: kds.OidBlSpl, value: int(tcb.BlSpl)},
		{id: kds.OidTeeSpl, value: int(tcb.TeeSpl)},
		{id: kds.OidSnpSpl, value: int(tcb.SnpSpl)},
		{id: kds.OidSpl4, value: int(tcb.Spl4)},
		{id: kds.OidSpl5, value: int(tcb.Spl5)},
		{id: kds.OidSpl6, value: int(tcb.Spl6)},
		{id: kds.OidSpl7, value: int(tcb.Spl7)},
		{id: kds.OidUcodeSpl, value: int(tcb.UcodeSpl)},
		{id: kds.OidHwid, value: chipID},
	}
	extensions := make([]pkix.Extension, 0, len(items))
	for _, item := range items {
		var encoded []byte
		var err error
		if item.ia5 {
			encoded, err = asn1.MarshalWithParams(item.value, "ia5")
		} else {
			encoded, err = asn1.Marshal(item.value)
		}
		if err != nil {
			return nil, fmt.Errorf("encode VCEK extension %v: %w", item.id, err)
		}
		extensions = append(extensions, pkix.Extension{Id: item.id, Value: encoded})
	}
	return extensions, nil
}

// createSNPChain generates the keys and certificates of a new chain.
func createSNPChain(now time.Time) (ark, ask, vcek []byte, key *ecdsa.PrivateKey, err error) {
	arkKey, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the ARK key: %w", err)
	}
	askKey, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the ASK key: %w", err)
	}
	key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate the VCEK key: %w", err)
	}
	notBefore := now.Add(-time.Hour).UTC().Truncate(time.Second)
	notAfter := notBefore.Add(chainValidity)
	crl := []string{kds.CrlLinkByKey(snpProductLine, abi.VcekReportSigner)}
	authority := func(commonName string) (*x509.Certificate, error) {
		serial, err := serialNumber()
		if err != nil {
			return nil, err
		}
		return &x509.Certificate{
			Version:               3,
			SerialNumber:          serial,
			Subject:               amdName(commonName),
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			SignatureAlgorithm:    x509.SHA384WithRSAPSS,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			CRLDistributionPoints: crl,
			IsCA:                  true,
			BasicConstraintsValid: true,
		}, nil
	}
	arkTemplate, err := authority("ARK-" + snpProductLine)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if ark, err = x509.CreateCertificate(rand.Reader, arkTemplate, arkTemplate, &arkKey.PublicKey, arkKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the ARK certificate: %w", err)
	}
	arkCertificate, err := x509.ParseCertificate(ark)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	askTemplate, err := authority("SEV-" + snpProductLine)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if ask, err = x509.CreateCertificate(rand.Reader, askTemplate, arkCertificate, &askKey.PublicKey, arkKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the ASK certificate: %w", err)
	}
	askCertificate, err := x509.ParseCertificate(ask)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	chipID := sha512.Sum512(publicKey)
	extensions, err := vcekExtensions(kds.DecomposeTCBVersion(kds.TCBVersion(SNPTCB)), chipID[:])
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	vcekTemplate := &x509.Certificate{
		Version:            3,
		SerialNumber:       serial,
		Subject:            amdName("SEV-VCEK"),
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions:    extensions,
	}
	if vcek, err = x509.CreateCertificate(rand.Reader, vcekTemplate, askCertificate, &key.PublicKey, askKey); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create the VCEK certificate: %w", err)
	}
	return ark, ask, vcek, key, nil
}

func certificatePEM(der ...[]byte) []byte {
	var bundle bytes.Buffer
	for _, certificate := range der {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: certificate})
	}
	return bundle.Bytes()
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

const (
	chainFilename = "chain.pem"
	keyFilename   = "vcek.key"
)

// LoadOrCreateSNPChain reads the chain of the directory, or creates it there
// when the directory has none. The directory holds the certificates
// (chain.pem), the emulation root for verifiers (root.pem) and the private
// key of the VCEK (vcek.key, readable by its owner only). The keys of the ARK
// and the ASK are discarded after the chain is created.
func LoadOrCreateSNPChain(dir string, now time.Time) (*SNPChain, error) {
	chainPath := filepath.Join(dir, chainFilename)
	keyPath := filepath.Join(dir, keyFilename)
	rootPath := filepath.Join(dir, RootFilename)
	if _, err := os.Stat(chainPath); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create the emulation chain directory: %w", err)
		}
		ark, ask, vcek, key, err := createSNPChain(now)
		if err != nil {
			return nil, err
		}
		encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("encode the VCEK key: %w", err)
		}
		// The key is written first and the chain last: a directory without
		// chain.pem is created again.
		if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600); err != nil {
			return nil, fmt.Errorf("write the VCEK key: %w", err)
		}
		if err := writeFile(rootPath, certificatePEM(ark, ask), 0644); err != nil {
			return nil, fmt.Errorf("write the emulation root: %w", err)
		}
		if err := writeFile(chainPath, certificatePEM(ark, ask, vcek), 0644); err != nil {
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
	chain := &SNPChain{ARK: certificates[0], ASK: certificates[1], VCEK: certificates[2], Root: rootPath}
	for _, certificate := range certificates {
		if certificate.Subject.SerialNumber != Marker {
			return nil, fmt.Errorf("the certificate %q of %s is not a TEESTA emulation certificate", certificate.Subject.CommonName, chainPath)
		}
		if now.After(certificate.NotAfter) {
			return nil, fmt.Errorf("the emulation chain %s expired on %s; remove %s to create a new chain", chainPath, certificate.NotAfter.Format(time.DateOnly), dir)
		}
	}
	if err := chain.ASK.CheckSignatureFrom(chain.ARK); err != nil {
		return nil, fmt.Errorf("the emulation chain %s is broken: %w", chainPath, err)
	}
	if err := chain.VCEK.CheckSignatureFrom(chain.ASK); err != nil {
		return nil, fmt.Errorf("the emulation chain %s is broken: %w", chainPath, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read the VCEK key: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("the VCEK key %s is accessible to other users (mode %04o)", keyPath, info.Mode().Perm())
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read the VCEK key: %w", err)
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("the VCEK key %s is not PEM", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the VCEK key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(chain.VCEK.PublicKey) {
		return nil, fmt.Errorf("the VCEK key %s does not belong to the certificate of %s", keyPath, chainPath)
	}
	chain.key = key
	if _, err := os.Stat(rootPath); err != nil {
		if err := writeFile(rootPath, certificatePEM(chain.ARK.Raw, chain.ASK.Raw), 0644); err != nil {
			return nil, fmt.Errorf("write the emulation root: %w", err)
		}
	}
	return chain, nil
}

// SignReport builds an SEV-SNP attestation report with the given launch
// measurement and report data, signs it with the VCEK and appends the
// certificate table, as a host does for an extended report request.
func (chain *SNPChain) SignReport(measurement []byte, reportData [64]byte) ([]byte, error) {
	if len(measurement) != abi.MeasurementSize {
		return nil, fmt.Errorf("the launch measurement must be %d bytes, got %d", abi.MeasurementSize, len(measurement))
	}
	report := make([]byte, abi.ReportSize)
	put32 := func(offset int, value uint32) {
		report[offset], report[offset+1], report[offset+2], report[offset+3] = byte(value), byte(value>>8), byte(value>>16), byte(value>>24)
	}
	put64 := func(offset int, value uint64) {
		put32(offset, uint32(value))
		put32(offset+4, uint32(value>>32))
	}
	chipID := chain.ChipID()
	reportID := sha512.Sum384(append(append([]byte("teesta emulated report id"), chipID[:]...), measurement...))
	put32(0x00, 2)                                                                       // report version
	put64(0x08, abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true}))                          // guest policy: no debug
	put32(0x34, 1)                                                                       // signature algorithm: ECDSA P-384 with SHA-384
	put64(0x38, SNPTCB)                                                                  // current TCB
	put64(0x40, 1)                                                                       // platform info: SMT enabled
	put32(0x48, abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: abi.VcekReportSigner})) // signed by the VCEK
	copy(report[0x50:0x90], reportData[:])                                               // report data
	copy(report[0x90:0xC0], measurement)                                                 // launch measurement
	copy(report[0x140:0x160], reportID[:32])                                             // report ID
	copy(report[0x160:0x180], bytes.Repeat([]byte{0xff}, 32))                            // report ID of the migration agent: none
	put64(0x180, SNPTCB)                                                                 // reported TCB
	copy(report[0x1A0:0x1E0], chipID[:])                                                 // chip ID
	put64(0x1E0, SNPTCB)                                                                 // committed TCB
	put64(0x1F0, SNPTCB)                                                                 // launch TCB

	digest := crypto.SHA384.New()
	digest.Write(abi.SignedComponent(report))
	r, s, err := ecdsa.Sign(rand.Reader, chain.key, digest.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("sign the report: %w", err)
	}
	if err := abi.SetSignature(r, s, report); err != nil {
		return nil, fmt.Errorf("encode the report signature: %w", err)
	}
	table := abi.CertTable{Entries: []abi.CertTableEntry{
		{GUID: uuid.MustParse(abi.ArkGUID), RawCert: chain.ARK.Raw},
		{GUID: uuid.MustParse(abi.AskGUID), RawCert: chain.ASK.Raw},
		{GUID: uuid.MustParse(abi.VcekGUID), RawCert: chain.VCEK.Raw},
	}}
	return append(report, table.Marshal()...), nil
}
