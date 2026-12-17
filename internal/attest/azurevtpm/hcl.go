package azurevtpm

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// Layout of the HCL report: IgvmAttestRequestBase of
// openhcl_attestation_protocol (microsoft/openvmm) and what follows it.
const (
	// hclSignature is "HCLA" as a little-endian number.
	hclSignature  uint32 = 0x414c4348
	hclHeaderSize        = 32
	// hardwareAreaSize is the room for the hardware report: the size of an
	// SEV-SNP report, the largest report.
	hardwareAreaSize    = 1184
	runtimeHeaderOffset = hclHeaderSize + hardwareAreaSize
	runtimeHeaderSize   = 20
	// runtimeExtensionSize is the size of the capability bitmap that
	// follows the header of the runtime data from its version 2 on.
	runtimeExtensionSize = 4
	minHCLReportSize     = runtimeHeaderOffset + runtimeHeaderSize

	snpReportSize = 1184
	tdReportSize  = 1024

	reportTypeSNP uint32 = 2
	reportTypeTDX uint32 = 4

	hashTypeSHA256 uint32 = 1
	hashTypeSHA384 uint32 = 2
	hashTypeSHA512 uint32 = 3

	// attestationKeyID names the attestation key of the virtual TPM among
	// the keys of the runtime claims.
	attestationKeyID = "HCLAkPub"
)

// hclReport is what the paravisor keeps in the TPM: the hardware report of
// the guest and the runtime claims whose hash that report binds. Only the
// hardware report is signed; the headers are not, and nothing is taken
// from them but what is needed to find the two parts.
type hclReport struct {
	Version uint32
	// Size is the size of the report; what follows it in the NV index is
	// padding.
	Size int
	// Hardware is the TEE of the hardware report: HardwareSEVSNP or
	// HardwareTDX.
	Hardware string
	// HardwareReport is an SEV-SNP attestation report or a TD report.
	HardwareReport []byte
	HashType       uint32
	RuntimeClaims  []byte
}

// parseHCLReport reads an HCL report. Bytes after the report must be zero,
// as they are in the NV index.
func parseHCLReport(data []byte) (hclReport, error) {
	if len(data) < minHCLReportSize {
		return hclReport{}, fmt.Errorf("an HCL report has at least %d bytes, got %d", minHCLReportSize, len(data))
	}
	field := func(offset int) uint32 {
		return binary.LittleEndian.Uint32(data[offset:])
	}
	if signature := field(0); signature != hclSignature {
		return hclReport{}, fmt.Errorf("the HCL report begins with %#08x, not with the signature \"HCLA\"", signature)
	}
	report := hclReport{Version: field(4), Size: int(field(8))}
	if report.Version != 1 && report.Version != 2 {
		return hclReport{}, fmt.Errorf("version %d of the HCL report is not supported, only versions 1 and 2", report.Version)
	}
	if report.Size < minHCLReportSize || report.Size > len(data) {
		return hclReport{}, fmt.Errorf("the HCL report states a size of %d bytes and has %d", report.Size, len(data))
	}
	if len(bytes.Trim(data[report.Size:], "\x00")) != 0 {
		return hclReport{}, errors.New("the HCL report is followed by data that is not padding")
	}
	dataSize, dataVersion := int(field(runtimeHeaderOffset)), field(runtimeHeaderOffset+4)
	reportType := field(runtimeHeaderOffset + 8)
	report.HashType = field(runtimeHeaderOffset + 12)
	claimsSize := int(field(runtimeHeaderOffset + 16))
	extension := 0
	switch dataVersion {
	case 1:
	case 2:
		extension = runtimeExtensionSize
	default:
		return hclReport{}, fmt.Errorf("version %d of the runtime data of the HCL report is not supported, only versions 1 and 2", dataVersion)
	}
	if claimsSize <= 0 || dataSize != runtimeHeaderSize+extension+claimsSize || report.Size != runtimeHeaderOffset+dataSize {
		return hclReport{}, fmt.Errorf("the sizes of the HCL report do not agree: report %d, runtime data %d, runtime claims %d", report.Size, dataSize, claimsSize)
	}
	switch reportType {
	case reportTypeSNP:
		report.Hardware = HardwareSEVSNP
		report.HardwareReport = data[hclHeaderSize : hclHeaderSize+snpReportSize]
	case reportTypeTDX:
		report.Hardware = HardwareTDX
		report.HardwareReport = data[hclHeaderSize : hclHeaderSize+tdReportSize]
	default:
		return hclReport{}, fmt.Errorf("the HCL report holds a hardware report of type %d, which is neither SEV-SNP (%d) nor TDX (%d)", reportType, reportTypeSNP, reportTypeTDX)
	}
	switch report.HashType {
	case hashTypeSHA256, hashTypeSHA384, hashTypeSHA512:
	default:
		return hclReport{}, fmt.Errorf("the HCL report names hash type %d for the runtime claims, which is not SHA-256, SHA-384 or SHA-512", report.HashType)
	}
	report.RuntimeClaims = data[report.Size-claimsSize : report.Size]
	return report, nil
}

// reportData is the report data of a hardware report that binds the
// runtime claims: their hash, followed by zeros. The second result names
// the hash.
func (report hclReport) reportData() ([64]byte, string) {
	var data [64]byte
	switch report.HashType {
	case hashTypeSHA384:
		digest := sha512.Sum384(report.RuntimeClaims)
		copy(data[:], digest[:])
		return data, "SHA-384"
	case hashTypeSHA512:
		return sha512.Sum512(report.RuntimeClaims), "SHA-512"
	default:
		digest := sha256.Sum256(report.RuntimeClaims)
		copy(data[:], digest[:])
		return data, "SHA-256"
	}
}

// Offsets in a TD report (TDREPORT_STRUCT of the TDX module): the report
// MAC structure, the TEE TCB information from 256 on and the TD
// information from 512 on.
const (
	tdReportData    = 128
	tdTEETCBSVN     = 264
	tdMRSEAM        = 280
	tdMRSignerSEAM  = 328
	tdAttributes    = 512
	tdXFAM          = 520
	tdMRTD          = 528
	tdMRConfigID    = 576
	tdMROwner       = 624
	tdMROwnerConfig = 672
	tdRTMR0         = 720
)

// runtimeClaims is the JSON document of the paravisor (RuntimeClaims of
// openhcl_attestation_protocol).
type runtimeClaims struct {
	Keys []struct {
		ID   string `json:"kid"`
		Type string `json:"kty"`
		N    string `json:"n"`
		E    string `json:"e"`
	} `json:"keys"`
	VMConfiguration map[string]json.RawMessage `json:"vm-configuration"`
	UserData        string                     `json:"user-data"`
}

func parseRuntimeClaims(data []byte) (runtimeClaims, error) {
	var claims runtimeClaims
	if err := json.Unmarshal(data, &claims); err != nil {
		return runtimeClaims{}, fmt.Errorf("the runtime claims of the HCL report are not a JSON document: %v", err)
	}
	return claims, nil
}

// attestationKey returns the attestation key of the virtual TPM.
func (claims runtimeClaims) attestationKey() (*rsa.PublicKey, error) {
	var key *rsa.PublicKey
	for _, candidate := range claims.Keys {
		if candidate.ID != attestationKeyID {
			continue
		}
		if key != nil {
			return nil, fmt.Errorf("the runtime claims carry more than one key named %s", attestationKeyID)
		}
		if candidate.Type != "RSA" {
			return nil, fmt.Errorf("the key %s of the runtime claims is of type %q, not RSA", attestationKeyID, candidate.Type)
		}
		modulus, err := base64.RawURLEncoding.DecodeString(candidate.N)
		if err != nil {
			return nil, fmt.Errorf("the modulus of the key %s is not base64url: %v", attestationKeyID, err)
		}
		exponent, err := base64.RawURLEncoding.DecodeString(candidate.E)
		if err != nil {
			return nil, fmt.Errorf("the exponent of the key %s is not base64url: %v", attestationKeyID, err)
		}
		key = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus)}
		if bits := key.N.BitLen(); bits < 2048 || bits > 4096 {
			return nil, fmt.Errorf("the key %s has a modulus of %d bits, want 2048 to 4096", attestationKeyID, bits)
		}
		value := new(big.Int).SetBytes(exponent)
		if !value.IsInt64() || value.Int64() < 3 || value.Int64() > 1<<31-1 || value.Bit(0) == 0 {
			return nil, fmt.Errorf("the key %s has an unusable public exponent", attestationKeyID)
		}
		key.E = int(value.Int64())
	}
	if key == nil {
		return nil, fmt.Errorf("the runtime claims carry no key named %s", attestationKeyID)
	}
	return key, nil
}

// configuration returns what the paravisor states about the VM, under the
// names of the runtime claims with the prefix "vm-": the plain values of
// vm-configuration, and the user data when it is set.
func (claims runtimeClaims) configuration() map[string]string {
	const maxEntries, maxValueSize = 32, 128
	configuration := map[string]string{}
	names := make([]string, 0, len(claims.VMConfiguration))
	for name := range claims.VMConfiguration {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if len(configuration) == maxEntries {
			break
		}
		var value any
		if err := json.Unmarshal(claims.VMConfiguration[name], &value); err != nil || len(name) > maxValueSize {
			continue
		}
		switch value := value.(type) {
		case bool:
			configuration["vm-"+name] = fmt.Sprintf("%t", value)
		case string:
			if len(value) <= maxValueSize {
				configuration["vm-"+name] = value
			}
		case float64:
			configuration["vm-"+name] = strings.TrimSpace(string(claims.VMConfiguration[name]))
		}
	}
	if userData := claims.UserData; strings.Trim(userData, "0") != "" && len(userData) <= maxValueSize {
		configuration["vm-user-data"] = userData
	}
	return configuration
}
