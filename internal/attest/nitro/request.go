package nitro

import (
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"github.com/shore-technologies/teesta/internal/attest"
)

// Sizes of the messages of the NSM (include/uapi/linux/nsm.h).
const (
	RequestMaxSize  = 0x1000
	ResponseMaxSize = 0x3000
)

// ErrIncompleteResponse says that a response of the NSM ends before its
// CBOR item does.
var ErrIncompleteResponse = errors.New("the response of the NSM is incomplete")

// AttestationRequest encodes the request of the NSM API for an attestation
// document that binds the evidence: public_key is the key hash, the first 32
// bytes of the binding, and nonce is its last 32 bytes, the SHA-256 of the
// nonce and the user data. user_data is not set. The encoding is that of the
// Request type of aws-nitro-enclaves-nsm-api:
// {"Attestation": {"user_data": null, "nonce": bytes, "public_key": bytes}}.
func AttestationRequest(binding [64]byte) []byte {
	request := appendHead(nil, majorMap, 1)
	request = appendText(request, "Attestation")
	request = appendHead(request, majorMap, 3)
	request = appendText(request, "user_data")
	request = append(request, cborNull)
	request = appendText(request, "nonce")
	request = appendBytes(request, binding[attest.KeyHashSize:])
	request = appendText(request, "public_key")
	return appendBytes(request, binding[:attest.KeyHashSize])
}

// AttestationResponse returns the attestation document of a response of the
// NSM, {"Attestation": {"document": bytes}}, or the error that the NSM
// answered with, {"Error": text}. It reads the first CBOR item of the
// response and ignores what follows it, as the buffer of a NitroTPM holds
// more than the response.
func AttestationResponse(response []byte) ([]byte, error) {
	fields, err := responseFields(response)
	if err != nil {
		return nil, err
	}
	attestation, err := decodeTextMap(fields["Attestation"])
	if err != nil {
		return nil, fmt.Errorf("the NSM answered an attestation request with %s", describeResponse(fields))
	}
	document, err := decodeBytes(attestation["document"])
	if err != nil {
		return nil, fmt.Errorf("the attestation response of the NSM has no document: %v", err)
	}
	if len(document) == 0 {
		return nil, errors.New("the NSM returned an empty attestation document")
	}
	return document, nil
}

// describeRequest is the request of the NSM API that changes nothing: it
// asks for the version and the state of the module.
func describeRequest() []byte {
	return appendText(nil, "DescribeNSM")
}

// describeModule checks the answer to describeRequest and returns the ID of
// the module.
func describeModule(response []byte) (string, error) {
	fields, err := responseFields(response)
	if err != nil {
		return "", err
	}
	description, err := decodeTextMap(fields["DescribeNSM"])
	if err != nil {
		return "", fmt.Errorf("the device answered a DescribeNSM request with %s", describeResponse(fields))
	}
	module, err := decodeText(description["module_id"])
	if err != nil {
		return "", fmt.Errorf("the DescribeNSM response has no module ID: %v", err)
	}
	return module, nil
}

// responseFields decodes the map that every response of the NSM is.
func responseFields(response []byte) (fields map[string]cbor.RawMessage, err error) {
	defer recovered(&err)
	if len(response) == 0 {
		return nil, ErrIncompleteResponse
	}
	var item cbor.RawMessage
	if _, err := decoder.UnmarshalFirst(response, &item); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return nil, ErrIncompleteResponse
		}
		return nil, fmt.Errorf("the response of the NSM is not CBOR: %v", err)
	}
	fields, err = decodeTextMap(item)
	if err != nil {
		return nil, fmt.Errorf("the response of the NSM %v", err)
	}
	return fields, nil
}

// describeResponse says what a response is when it is not the expected one.
func describeResponse(fields map[string]cbor.RawMessage) string {
	if code, err := decodeText(fields["Error"]); err == nil {
		return fmt.Sprintf("the error %s", code)
	}
	for name := range fields {
		return fmt.Sprintf("a %q response", name)
	}
	return "an empty response"
}
