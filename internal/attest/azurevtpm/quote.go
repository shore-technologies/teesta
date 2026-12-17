package azurevtpm

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Constants of the TPM 2.0 library specification (Part 2).
const (
	// tpmGenerated is TPM_GENERATED_VALUE: a structure that begins with it
	// was made by the TPM from its own state, not signed for a caller.
	tpmGenerated uint32 = 0xff544347
	// attestQuote is TPM_ST_ATTEST_QUOTE.
	attestQuote uint16 = 0x8018

	algorithmSHA256 uint16 = 0x000b
	algorithmNull   uint16 = 0x0010
	algorithmRSASSA uint16 = 0x0014
)

// pcrSelect is the selection of the quote: all 24 PCRs of one bank.
var pcrSelect = []byte{0xff, 0xff, 0xff}

// QualifyingData is the qualifying data of the TPM quote for a binding:
// its SHA-256 digest. The binding has 64 bytes; a TPM takes qualifying
// data of the size of its largest digest, which need not be that much.
func QualifyingData(binding [64]byte) []byte {
	digest := sha256.Sum256(binding[:])
	return digest[:]
}

// decoder reads the big-endian structures of a TPM.
type decoder struct {
	data   []byte
	failed bool
}

func (decoder *decoder) take(size int) []byte {
	if decoder.failed || size < 0 || size > len(decoder.data) {
		decoder.failed = true
		return nil
	}
	taken := decoder.data[:size]
	decoder.data = decoder.data[size:]
	return taken
}

func (decoder *decoder) u8() uint8 {
	if taken := decoder.take(1); taken != nil {
		return taken[0]
	}
	return 0
}

func (decoder *decoder) u16() uint16 {
	if taken := decoder.take(2); taken != nil {
		return binary.BigEndian.Uint16(taken)
	}
	return 0
}

func (decoder *decoder) u32() uint32 {
	if taken := decoder.take(4); taken != nil {
		return binary.BigEndian.Uint32(taken)
	}
	return 0
}

func (decoder *decoder) u64() uint64 {
	if taken := decoder.take(8); taken != nil {
		return binary.BigEndian.Uint64(taken)
	}
	return 0
}

// sized reads a TPM2B.
func (decoder *decoder) sized() []byte {
	return decoder.take(int(decoder.u16()))
}

// done reports whether everything was read and nothing is left.
func (decoder *decoder) done() bool {
	return !decoder.failed && len(decoder.data) == 0
}

// pcrSelection is a TPMS_PCR_SELECTION.
type pcrSelection struct {
	Hash   uint16
	Select []byte
}

// tpmQuote is a TPMS_ATTEST whose type is a quote.
type tpmQuote struct {
	// Signer is the name of the key that signed.
	Signer []byte
	// ExtraData is the qualifying data of the caller.
	ExtraData    []byte
	Clock        uint64
	ResetCount   uint32
	RestartCount uint32
	Safe         bool
	Firmware     uint64
	Selections   []pcrSelection
	// Digest is the digest of the selected PCRs.
	Digest []byte
}

// parseQuote reads a TPMS_ATTEST and requires it to be a quote that the
// TPM made from its PCRs.
func parseQuote(data []byte) (tpmQuote, error) {
	decoder := &decoder{data: data}
	magic, kind := decoder.u32(), decoder.u16()
	if decoder.failed {
		return tpmQuote{}, errors.New("the attestation structure of the TPM is cut off")
	}
	if magic != tpmGenerated {
		return tpmQuote{}, fmt.Errorf("the attestation structure begins with %#08x, not with TPM_GENERATED_VALUE: the TPM did not make it from its own state", magic)
	}
	if kind != attestQuote {
		return tpmQuote{}, fmt.Errorf("the attestation structure is of type %#04x, not a quote (%#04x)", kind, attestQuote)
	}
	quote := tpmQuote{Signer: decoder.sized(), ExtraData: decoder.sized()}
	quote.Clock, quote.ResetCount, quote.RestartCount = decoder.u64(), decoder.u32(), decoder.u32()
	quote.Safe = decoder.u8() != 0
	quote.Firmware = decoder.u64()
	count := decoder.u32()
	if count > 16 {
		return tpmQuote{}, fmt.Errorf("the quote selects PCRs of %d banks", count)
	}
	for ; count > 0 && !decoder.failed; count-- {
		selection := pcrSelection{Hash: decoder.u16()}
		selection.Select = decoder.take(int(decoder.u8()))
		quote.Selections = append(quote.Selections, selection)
	}
	quote.Digest = decoder.sized()
	if !decoder.done() {
		return tpmQuote{}, errors.New("the quote of the TPM is cut off or followed by other data")
	}
	return quote, nil
}

// pcrDigest is the digest that a quote with a SHA-256 signature states for
// the PCRs of a selection: the hash of their values in order.
func pcrDigest(values [][]byte) []byte {
	hash := sha256.New()
	for _, value := range values {
		hash.Write(value)
	}
	return hash.Sum(nil)
}

// covers checks that the quote covers exactly the given values as PCR 0 to
// 23 of the SHA-256 bank.
func (quote tpmQuote) covers(values [][]byte) error {
	if len(quote.Selections) != 1 {
		return fmt.Errorf("the quote selects PCRs of %d banks, want the SHA-256 bank alone", len(quote.Selections))
	}
	selection := quote.Selections[0]
	if selection.Hash != algorithmSHA256 {
		return fmt.Errorf("the quote covers the PCR bank of algorithm %#04x, not SHA-256 (%#04x)", selection.Hash, algorithmSHA256)
	}
	if !bytes.Equal(selection.Select, pcrSelect) {
		return fmt.Errorf("the quote covers the PCR selection %x, want all %d PCRs (%x)", selection.Select, PCRCount, pcrSelect)
	}
	if !bytes.Equal(quote.Digest, pcrDigest(values)) {
		return errors.New("the PCR values of the evidence are not those that the quote covers: their digest differs from the PCR digest of the quote")
	}
	return nil
}

// verifySignature checks a TPMT_SIGNATURE of the attestation key over the
// attestation structure: RSASSA (PKCS #1 v1.5) with SHA-256, the scheme of
// the attestation key of the virtual TPM.
func verifySignature(key *rsa.PublicKey, attestation, signature []byte) error {
	decoder := &decoder{data: signature}
	scheme, hash := decoder.u16(), decoder.u16()
	value := decoder.sized()
	if !decoder.done() {
		return errors.New("the signature of the quote is not one TPMT_SIGNATURE of an RSA key")
	}
	if scheme != algorithmRSASSA || hash != algorithmSHA256 {
		return fmt.Errorf("the quote is signed with scheme %#04x and hash %#04x, want RSASSA (%#04x) with SHA-256 (%#04x)", scheme, hash, algorithmRSASSA, algorithmSHA256)
	}
	digest := sha256.Sum256(attestation)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], value); err != nil {
		return fmt.Errorf("the quote is not signed by the attestation key of the runtime claims: %v", err)
	}
	return nil
}
