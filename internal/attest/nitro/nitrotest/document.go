package nitrotest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"sort"
	"testing"
	"time"

	cose "github.com/veraison/go-cose"
)

// Item is an encoded CBOR item.
type Item []byte

// Null is the CBOR null.
var Null = Item{0xf6}

func head(major byte, value uint64) Item {
	major <<= 5
	switch {
	case value < 24:
		return Item{major | byte(value)}
	case value <= 0xff:
		return Item{major | 24, byte(value)}
	case value <= 0xffff:
		return Item{major | 25, byte(value >> 8), byte(value)}
	case value <= 0xffffffff:
		return Item{major | 26, byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
	}
	return Item{major | 27, byte(value >> 56), byte(value >> 48), byte(value >> 40), byte(value >> 32),
		byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
}

// Uint encodes an unsigned integer.
func Uint(value uint64) Item {
	return head(0, value)
}

// Int encodes an integer.
func Int(value int64) Item {
	if value < 0 {
		return head(1, uint64(-1-value))
	}
	return head(0, uint64(value))
}

// Bytes encodes a byte string.
func Bytes(value []byte) Item {
	return append(head(2, uint64(len(value))), value...)
}

// Text encodes a text string.
func Text(value string) Item {
	return append(head(3, uint64(len(value))), value...)
}

// Array encodes an array of items.
func Array(items ...Item) Item {
	encoded := head(4, uint64(len(items)))
	for _, item := range items {
		encoded = append(encoded, item...)
	}
	return encoded
}

// Pair is one entry of a map.
type Pair struct {
	Key   Item
	Value Item
}

// Map encodes a map with its entries in the given order.
func Map(pairs ...Pair) Item {
	encoded := head(5, uint64(len(pairs)))
	for _, pair := range pairs {
		encoded = append(append(encoded, pair.Key...), pair.Value...)
	}
	return encoded
}

// Field is one field of an attestation document.
type Field struct {
	Name  string
	Value Item
}

// PCR fields of the documents of Nitro Enclaves and of NitroTPM.
const (
	EnclavePCRField  = "pcrs"
	NitroTPMPCRField = "nitrotpm_pcrs"
)

// Document describes an attestation document of the Nitro hypervisor.
type Document struct {
	ModuleID  string
	Digest    string
	Timestamp time.Time
	// PCRField is the field that carries the PCRs.
	PCRField string
	PCRs     map[int][]byte
	// Certificate signs the document; CABundle is its chain, root first.
	Certificate []byte
	CABundle    [][]byte
	// PublicKey, UserData and Nonce are null in the document when nil, as
	// the NSM states an optional field that was not requested.
	PublicKey []byte
	UserData  []byte
	Nonce     []byte
	// Replace gives fields another encoding; a field with a nil encoding is
	// left out. Extra fields follow the others.
	Replace map[string]Item
	Extra   []Field
}

func optional(value []byte) Item {
	if value == nil {
		return Null
	}
	return Bytes(value)
}

// Payload encodes the document with its fields in the order of the NSM.
func (document Document) Payload() []byte {
	indexes := make([]int, 0, len(document.PCRs))
	for index := range document.PCRs {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	registers := make([]Pair, 0, len(indexes))
	for _, index := range indexes {
		registers = append(registers, Pair{Int(int64(index)), Bytes(document.PCRs[index])})
	}
	bundle := make([]Item, 0, len(document.CABundle))
	for _, certificate := range document.CABundle {
		bundle = append(bundle, Bytes(certificate))
	}
	fields := []Field{
		{"module_id", Text(document.ModuleID)},
		{"digest", Text(document.Digest)},
		{"timestamp", Uint(uint64(document.Timestamp.UnixMilli()))},
		{document.PCRField, Map(registers...)},
		{"certificate", Bytes(document.Certificate)},
		{"cabundle", Array(bundle...)},
		{"public_key", optional(document.PublicKey)},
		{"user_data", optional(document.UserData)},
		{"nonce", optional(document.Nonce)},
	}
	fields = append(fields, document.Extra...)
	pairs := make([]Pair, 0, len(fields))
	for _, field := range fields {
		if replacement, replaced := document.Replace[field.Name]; replaced {
			if replacement == nil {
				continue
			}
			field.Value = replacement
		}
		pairs = append(pairs, Pair{Text(field.Name), field.Value})
	}
	return Map(pairs...)
}

// ProtectedES384 is the protected header of the documents of the NSM,
// {1: -35}; ProtectedEmulator is that of QEMU's emulated NSM, {1: -1}.
var (
	ProtectedES384    = []byte{0xa1, 0x01, 0x38, 0x22}
	ProtectedEmulator = []byte{0xa1, 0x01, 0x20}
)

// Message assembles a COSE_Sign1 message without the tag, as the NSM
// returns it: [protected header, {}, payload, signature].
func Message(protected, payload, signature []byte) []byte {
	return Array(Bytes(protected), Map(), Bytes(payload), Bytes(signature))
}

// Sign signs a payload as the NSM does: COSE_Sign1 with ES384, untagged. It
// signs through go-cose, which shares no code with the appraiser.
func Sign(t testing.TB, key *ecdsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	message, err := sign(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func sign(key *ecdsa.PrivateKey, payload []byte) ([]byte, error) {
	signer, err := cose.NewSigner(cose.AlgorithmES384, key)
	if err != nil {
		return nil, err
	}
	headers := cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES384}}
	return cose.Sign1Untagged(rand.Reader, signer, headers, payload, nil)
}

// Issue returns the document as a service issues it: signed by the key of
// its certificate, or in the form of QEMU's emulated NSM when the key is nil.
func (document Document) Issue(key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil {
		return document.Emulator(), nil
	}
	return sign(key, document.Payload())
}

// Signature signs the Sig_structure of a COSE_Sign1 message with ES384 for
// any protected header.
func Signature(t testing.TB, key *ecdsa.PrivateKey, protected, payload []byte) []byte {
	t.Helper()
	digest := sha512.Sum384(Array(Text("Signature1"), Bytes(protected), Bytes(nil), Bytes(payload)))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 96)
	r.FillBytes(signature[:48])
	s.FillBytes(signature[48:])
	return signature
}

// Emulator encodes the document as QEMU's emulated NSM issues it
// (hw/virtio/virtio-nsm.c of QEMU 11.1): the certificate and the one entry
// of the CA bundle are 64 zero bytes, the protected header states algorithm
// -1, and the signature is 64 zero bytes.
func (document Document) Emulator() []byte {
	document.Certificate = make([]byte, 64)
	document.CABundle = [][]byte{make([]byte, 64)}
	return Message(ProtectedEmulator, document.Payload(), make([]byte, 64))
}
