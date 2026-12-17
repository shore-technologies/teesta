package sevsnp

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/go-sev-guest/verify/trust"
	"github.com/google/logger"
)

// productLines are the AMD product lines with roots pinned in the binary.
var productLines = []string{"Milan", "Genoa", "Turin"}

func init() {
	// The library logs through a package-level logger that complains on
	// standard error until it is initialised.
	logger.Init("teesta", false, false, io.Discard)
}

// pinnedRoots returns AMD's certificates embedded in the binary: for every
// product line the ARK, the ASK that issues VCEK certificates and the ASVK
// that issues VLEK certificates.
func pinnedRoots() (map[string][]*trust.AMDRootCerts, error) {
	bundles := map[string][2][]byte{
		"Milan": {trust.AskArkMilanVcekBytes, trust.AskArkMilanVlekBytes},
		"Genoa": {trust.AskArkGenoaVcekBytes, trust.AskArkGenoaVlekBytes},
		"Turin": {trust.AskArkTurinVcekBytes, trust.AskArkTurinVlekBytes},
	}
	roots := map[string][]*trust.AMDRootCerts{}
	for _, line := range productLines {
		certs := &trust.ProductCerts{}
		for _, bundle := range bundles[line] {
			if err := addRootBundle(certs, bundle); err != nil {
				return nil, fmt.Errorf("pinned AMD %s certificates: %v", line, err)
			}
		}
		if certs.Ark == nil || certs.Ask == nil || certs.Asvk == nil {
			return nil, fmt.Errorf("pinned AMD %s certificates are incomplete", line)
		}
		roots[line] = []*trust.AMDRootCerts{{Product: line, ProductLine: line, ProductCerts: certs}}
	}
	return roots, nil
}

// emulationRoots reads the PEM bundle of a test chain: the ARK, the ASK and,
// for VLEK-signed reports, the ASVK. The chain is offered for every product
// line.
func emulationRoots(bundle []byte) (map[string][]*trust.AMDRootCerts, error) {
	certs := &trust.ProductCerts{}
	if err := addRootBundle(certs, bundle); err != nil {
		return nil, fmt.Errorf("emulation root: %v", err)
	}
	if certs.Ark == nil || (certs.Ask == nil && certs.Asvk == nil) {
		return nil, errors.New("emulation root must contain an ARK certificate and an ASK or ASVK certificate")
	}
	roots := map[string][]*trust.AMDRootCerts{}
	for _, line := range productLines {
		roots[line] = []*trust.AMDRootCerts{{Product: line, ProductLine: line, ProductCerts: certs}}
	}
	return roots, nil
}

// addRootBundle adds the certificates of a PEM bundle, told apart by AMD's
// common names: ARK-<line>, SEV-<line> for the ASK and SEV-VLEK-<line> for
// the ASVK.
func addRootBundle(certs *trust.ProductCerts, bundle []byte) error {
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid certificate: %v", err)
		}
		name := certificate.Subject.CommonName
		var slot **x509.Certificate
		switch {
		case strings.HasPrefix(name, "ARK-"):
			slot = &certs.Ark
		case strings.HasPrefix(name, "SEV-VLEK-"):
			slot = &certs.Asvk
		case strings.HasPrefix(name, "SEV-"):
			slot = &certs.Ask
		default:
			return fmt.Errorf("certificate %q is not an ARK, ASK or ASVK", name)
		}
		if *slot != nil && !(*slot).Equal(certificate) {
			return fmt.Errorf("two different certificates for %q", name)
		}
		*slot = certificate
	}
	return nil
}
