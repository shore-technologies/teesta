package tdxtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The addresses of Intel's provisioning certification service that a
// verifier asks for the collateral of a fixture quote.
const (
	TCBInfoURL    = "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=" + FMSPC
	QEIdentityURL = "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
	PCKCRLURL     = "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der"
)

// Response is one answer of the service: the body and the headers that carry
// the certificates of its issuer.
type Response struct {
	Header map[string][]string
	Body   []byte
}

// CollateralOptions say what the collateral states about the platform of a
// chain. The zero value rates everything UpToDate and revokes nothing.
type CollateralOptions struct {
	// Status, ModuleStatus and QEStatus are the TCB statuses of the
	// platform, the TDX module and the quoting enclave; UpToDate when empty.
	Status       string
	ModuleStatus string
	QEStatus     string
	// Issued is when the collateral was issued; now when zero. It is valid
	// for 30 days.
	Issued time.Time
	// RevokePCK and RevokePlatformCA put the certificate on its revocation
	// list.
	RevokePCK        bool
	RevokePlatformCA bool
}

func upToDate(status string) string {
	if status == "" {
		return "UpToDate"
	}
	return status
}

// Collateral builds what Intel's service would answer for the platform of
// the chain: TCB info, the QE identity and both revocation lists, signed by
// a TCB signing certificate and the authorities of the chain.
func (chain *Chain) Collateral(t testing.TB, options CollateralOptions) map[string]Response {
	t.Helper()
	issued := options.Issued
	if issued.IsZero() {
		issued = time.Now()
	}
	issued = issued.UTC().Truncate(time.Second)
	next := issued.Add(30 * 24 * time.Hour)
	stamp := func(value time.Time) string { return value.Format(time.RFC3339) }

	signingKey := newKey(t)
	template := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Intel SGX TCB Signing", Organization: []string{"TEESTA test fixture"}},
		NotBefore:             chain.Root.NotBefore,
		NotAfter:              chain.Root.NotAfter,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, chain.Root, &signingKey.PublicKey, chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	issuers := func(certificates ...[]byte) string {
		var bundle bytes.Buffer
		for _, certificate := range certificates {
			_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: certificate})
		}
		return url.QueryEscape(bundle.String())
	}
	signed := func(name, document string, key *ecdsa.PrivateKey) []byte {
		return []byte(fmt.Sprintf(`{"%s":%s,"signature":"%s"}`, name, document, hex.EncodeToString(sign(t, key, []byte(document)))))
	}
	components := func(values []byte) string {
		items := make([]string, 0, len(values))
		for _, value := range values {
			items = append(items, fmt.Sprintf(`{"svn":%d}`, value))
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	module := fmt.Sprintf(`"mrsigner":"%s","attributes":"0000000000000000","attributesMask":"FFFFFFFFFFFFFFFF"`, strings.Repeat("00", 48))
	tcbInfo := fmt.Sprintf(`{"id":"TDX","version":3,"issueDate":"%s","nextUpdate":"%s","fmspc":"%s","pceId":"0000","tcbType":0,"tcbEvaluationDataNumber":1,`+
		`"tdxModule":{%s},"tdxModuleIdentities":[{"id":"TDX_%02x",%s,"tcbLevels":[{"tcb":{"isvsvn":%d},"tcbDate":"%s","tcbStatus":"%s"}]}],`+
		`"tcbLevels":[{"tcb":{"sgxtcbcomponents":%s,"pcesvn":11,"tdxtcbcomponents":%s},"tcbDate":"%s","tcbStatus":"%s"}]}`,
		stamp(issued), stamp(next), FMSPC, module, TEETCBSVN[1], module, TEETCBSVN[0], stamp(issued), upToDate(options.ModuleStatus),
		components(CPUSVN), components(TEETCBSVN), stamp(issued), upToDate(options.Status))
	qeIdentity := fmt.Sprintf(`{"id":"TD_QE","version":2,"issueDate":"%s","nextUpdate":"%s","tcbEvaluationDataNumber":1,"miscselect":"00000000","miscselectMask":"FFFFFFFF",`+
		`"attributes":"11000000000000000000000000000000","attributesMask":"FBFFFFFFFFFFFFFF0000000000000000","mrsigner":"%s","isvprodid":2,`+
		`"tcbLevels":[{"tcb":{"isvsvn":%d},"tcbDate":"%s","tcbStatus":"%s"}]}`,
		stamp(issued), stamp(next), hex.EncodeToString(QESigner), QESVN, stamp(issued), upToDate(options.QEStatus))

	revocations := func(issuer *x509.Certificate, key *ecdsa.PrivateKey, revoked *x509.Certificate) []byte {
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: issued, NextUpdate: next}
		if revoked != nil {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: revoked.SerialNumber, RevocationTime: issued}}
		}
		encoded, err := x509.CreateRevocationList(rand.Reader, list, issuer, key)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	var revokedPCK, revokedPlatform *x509.Certificate
	if options.RevokePCK {
		revokedPCK = chain.PCK
	}
	if options.RevokePlatformCA {
		revokedPlatform = chain.Platform
	}
	return map[string]Response{
		TCBInfoURL:    {map[string][]string{"Tcb-Info-Issuer-Chain": {issuers(der, chain.Root.Raw)}}, signed("tcbInfo", tcbInfo, signingKey)},
		QEIdentityURL: {map[string][]string{"Sgx-Enclave-Identity-Issuer-Chain": {issuers(der, chain.Root.Raw)}}, signed("enclaveIdentity", qeIdentity, signingKey)},
		PCKCRLURL:     {map[string][]string{"Sgx-Pck-Crl-Issuer-Chain": {issuers(chain.Platform.Raw, chain.Root.Raw)}}, revocations(chain.Platform, chain.PlatformKey, revokedPCK)},
		RootCRLURL:    {nil, revocations(chain.Root, chain.RootKey, revokedPlatform)},
	}
}
