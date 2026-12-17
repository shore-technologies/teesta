package nitro

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Limits of an attestation document, from AWS's validation procedure
// (docs/attestation_process.md of aws-nitro-enclaves-nsm-api, section 3.2).
// That document bounds user_data and nonce by 512 bytes in one place and by
// 1024 in another; the NSM accepts 1024, which is the bound taken here.
const (
	maxDocumentSize    = 1 << 16
	maxPayloadSize     = 16384
	maxCertificateSize = 1024
	maxParameterSize   = 1024
	maxPCRs            = 32
)

// digestSHA384 is the only digest that AWS defines for the registers.
const (
	digestSHA384     = "SHA384"
	digestSHA384Size = 48
)

// COSE algorithm identifiers of the protected header: ES384, which signs
// every document of the Nitro hypervisor, and the value that QEMU's emulated
// NSM states because it does not sign.
const (
	algorithmES384     = -35
	algorithmEmulator  = -1
	signatureES384Size = 96
)

// PCR fields of the attestation documents and the evidence they belong to.
var pcrFields = map[string]string{
	"pcrs":          "Nitro Enclaves (nitro evidence)",
	"nitrotpm_pcrs": "NitroTPM (nitrotpm evidence)",
}

// document is an attestation document: the fields of its payload and the
// parts of the COSE_Sign1 message that carries it.
type document struct {
	moduleID    string
	digest      string
	timestamp   time.Time
	pcrs        map[int][]byte
	certificate []byte
	bundle      [][]byte
	// publicKey, userData and nonce are nil when the document does not
	// state them.
	publicKey []byte
	userData  []byte
	nonce     []byte

	algorithm int64
	protected []byte
	payload   []byte
	signature []byte
}

// parse decodes a COSE_Sign1 message and checks the syntax of the
// attestation document in it. pcrField is the field that carries the PCRs.
func parse(report []byte, pcrField string) (parsed *document, err error) {
	defer recovered(&err)
	if len(report) > maxDocumentSize {
		return nil, fmt.Errorf("%d bytes are more than an attestation document can have", len(report))
	}
	// AWS documents the message as tagged COSE_Sign1; the NSM returns it
	// without the tag.
	message := report
	if len(message) != 0 && message[0] == 0xd2 {
		message = message[1:]
	}
	if len(message) == 0 {
		return nil, errors.New("COSE_Sign1 message is empty")
	}
	parts, err := decodeArray(message)
	if err != nil {
		return nil, fmt.Errorf("COSE_Sign1 message: %v", err)
	}
	if len(parts) != 4 {
		return nil, fmt.Errorf("COSE_Sign1 message must be an array of 4, got %d", len(parts))
	}
	result := &document{}
	if result.protected, err = decodeBytes(parts[0]); err != nil {
		return nil, fmt.Errorf("COSE protected header: %v", err)
	}
	if !bytes.Equal(parts[1], []byte{majorMap << 5}) {
		return nil, errors.New("COSE unprotected header must be an empty map")
	}
	if result.payload, err = decodeBytes(parts[2]); err != nil {
		return nil, fmt.Errorf("COSE payload: %v", err)
	}
	if len(result.payload) == 0 || len(result.payload) > maxPayloadSize {
		return nil, fmt.Errorf("COSE payload must be between 1 and %d bytes, got %d", maxPayloadSize, len(result.payload))
	}
	if result.signature, err = decodeBytes(parts[3]); err != nil {
		return nil, fmt.Errorf("COSE signature: %v", err)
	}

	header, err := decodeIntegerMap(result.protected)
	if err != nil {
		return nil, fmt.Errorf("COSE protected header: %v", err)
	}
	algorithm, exists := header[1]
	if !exists || len(header) != 1 {
		return nil, errors.New("COSE protected header must state the algorithm and nothing else")
	}
	if result.algorithm, err = decodeInteger(algorithm); err != nil {
		return nil, fmt.Errorf("COSE algorithm: %v", err)
	}

	fields, err := decodeTextMap(result.payload)
	if err != nil {
		return nil, fmt.Errorf("attestation document: %v", err)
	}
	if err := result.read(fields, pcrField); err != nil {
		return nil, fmt.Errorf("attestation document: %v", err)
	}
	if result.algorithm != algorithmES384 && !result.unsigned() {
		return nil, fmt.Errorf("COSE algorithm %d is not ES384 (%d)", result.algorithm, algorithmES384)
	}
	return result, nil
}

// read checks the fields against AWS's syntactic rules. One rule is not
// applied as written: "no field content can be null". The NSM states an
// optional field that was not requested as null, as its API type and
// documents of real enclaves show, so null means absent for those three.
func (document *document) read(fields map[string]cbor.RawMessage, pcrField string) error {
	known := map[string]bool{
		"module_id": true, "digest": true, "timestamp": true, pcrField: true, "certificate": true,
		"cabundle": true, "public_key": true, "user_data": true, "nonce": true,
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if known[name] {
			continue
		}
		if service, exists := pcrFields[name]; exists {
			return fmt.Errorf("field %q makes this a document of %s", name, service)
		}
		return fmt.Errorf("unexpected field %q", name)
	}
	for _, name := range []string{"module_id", "digest", "timestamp", pcrField, "certificate", "cabundle"} {
		if _, exists := fields[name]; !exists {
			return fmt.Errorf("mandatory field %q is missing", name)
		}
	}

	var err error
	if document.moduleID, err = decodeText(fields["module_id"]); err != nil {
		return fmt.Errorf("module_id %v", err)
	}
	if document.moduleID == "" {
		return errors.New("module_id is empty")
	}
	if document.digest, err = decodeText(fields["digest"]); err != nil {
		return fmt.Errorf("digest %v", err)
	}
	if document.digest != digestSHA384 {
		return fmt.Errorf("digest %q is not %s, the only register bank that AWS defines", document.digest, digestSHA384)
	}
	timestamp, err := decodeUnsigned(fields["timestamp"])
	if err != nil {
		return fmt.Errorf("timestamp %v", err)
	}
	// Milliseconds since the Unix epoch, up to the year 9999.
	if timestamp == 0 || timestamp > 253402300799999 {
		return fmt.Errorf("timestamp %d is not a time", timestamp)
	}
	document.timestamp = time.UnixMilli(int64(timestamp)).UTC()

	registers, err := decodeIntegerMap(fields[pcrField])
	if err != nil {
		return fmt.Errorf("%s %v", pcrField, err)
	}
	if len(registers) == 0 || len(registers) > maxPCRs {
		return fmt.Errorf("%s must hold between 1 and %d registers, got %d", pcrField, maxPCRs, len(registers))
	}
	document.pcrs = make(map[int][]byte, len(registers))
	for index, item := range registers {
		if index < 0 || index >= maxPCRs {
			return fmt.Errorf("%s has a register %d; indexes are 0 to %d", pcrField, index, maxPCRs-1)
		}
		value, err := decodeBytes(item)
		if err != nil {
			return fmt.Errorf("PCR%d %v", index, err)
		}
		if len(value) != digestSHA384Size {
			return fmt.Errorf("PCR%d is %d bytes; a %s register is %d", index, len(value), digestSHA384, digestSHA384Size)
		}
		document.pcrs[int(index)] = value
	}

	if document.certificate, err = decodeBytes(fields["certificate"]); err != nil {
		return fmt.Errorf("certificate %v", err)
	}
	if len(document.certificate) == 0 || len(document.certificate) > maxCertificateSize {
		return fmt.Errorf("certificate must be between 1 and %d bytes, got %d", maxCertificateSize, len(document.certificate))
	}
	bundle, err := decodeArray(fields["cabundle"])
	if err != nil {
		return fmt.Errorf("cabundle %v", err)
	}
	if len(bundle) == 0 {
		return errors.New("cabundle is empty")
	}
	for index, item := range bundle {
		certificate, err := decodeBytes(item)
		if err != nil {
			return fmt.Errorf("cabundle entry %d %v", index, err)
		}
		if len(certificate) == 0 || len(certificate) > maxCertificateSize {
			return fmt.Errorf("cabundle entry %d must be between 1 and %d bytes, got %d", index, maxCertificateSize, len(certificate))
		}
		document.bundle = append(document.bundle, certificate)
	}

	for _, parameter := range []struct {
		name    string
		minimum int
		value   *[]byte
	}{
		{"public_key", 1, &document.publicKey},
		{"user_data", 0, &document.userData},
		{"nonce", 0, &document.nonce},
	} {
		item, exists := fields[parameter.name]
		if !exists || isNull(item) {
			continue
		}
		value, err := decodeBytes(item)
		if err != nil {
			return fmt.Errorf("%s %v", parameter.name, err)
		}
		if len(value) < parameter.minimum || len(value) > maxParameterSize {
			return fmt.Errorf("%s must be between %d and %d bytes, got %d", parameter.name, parameter.minimum, maxParameterSize, len(value))
		}
		*parameter.value = value
	}
	return nil
}

// unsigned reports whether this is the document that QEMU's emulated NSM
// issues (hw/virtio/virtio-nsm.c): it states algorithm -1, and its
// certificate, its one CA bundle entry and its signature are 64 zero bytes
// each. All four must hold. A document that departs from this in any way
// claims a signature and a chain, and is verified as such.
func (document *document) unsigned() bool {
	zero := make([]byte, 64)
	return document.algorithm == algorithmEmulator &&
		bytes.Equal(document.signature, zero) &&
		bytes.Equal(document.certificate, zero) &&
		len(document.bundle) == 1 && bytes.Equal(document.bundle[0], zero)
}

// registers returns the indexes of the PCRs in order.
func (document *document) registers() []int {
	indexes := make([]int, 0, len(document.pcrs))
	for index := range document.pcrs {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	return indexes
}

// signedData is the Sig_structure of COSE_Sign1 (RFC 9052, section 4.4):
// ["Signature1", protected header, external data (none), payload].
func (document *document) signedData() []byte {
	data := appendHead(nil, majorArray, 4)
	data = appendText(data, "Signature1")
	data = appendBytes(data, document.protected)
	data = appendBytes(data, nil)
	return appendBytes(data, document.payload)
}

func registerNames(indexes []int) string {
	names := make([]string, 0, len(indexes))
	for _, index := range indexes {
		names = append(names, fmt.Sprintf("PCR%d", index))
	}
	return strings.Join(names, ", ")
}
