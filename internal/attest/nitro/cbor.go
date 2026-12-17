package nitro

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// CBOR major types.
const (
	majorUnsigned = 0
	majorNegative = 1
	majorBytes    = 2
	majorText     = 3
	majorArray    = 4
	majorMap      = 5
)

// cborNull is the encoding of null.
const cborNull = 0xf6

// decoder accepts what an attestation document and the messages of the NSM
// consist of: definite lengths, no tags and no duplicate map keys.
var decoder = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  8,
		MaxArrayElements: 64,
		MaxMapPairs:      64,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func isNull(item cbor.RawMessage) bool {
	return len(item) == 1 && item[0] == cborNull
}

func typeName(item cbor.RawMessage) string {
	if len(item) == 0 {
		return "nothing"
	}
	if isNull(item) {
		return "null"
	}
	switch item[0] >> 5 {
	case majorUnsigned, majorNegative:
		return "an integer"
	case majorBytes:
		return "a byte string"
	case majorText:
		return "a text string"
	case majorArray:
		return "an array"
	case majorMap:
		return "a map"
	}
	return "a tag or simple value"
}

func expect(item cbor.RawMessage, major byte, name string) error {
	if len(item) == 0 || isNull(item) || item[0]>>5 != major {
		return fmt.Errorf("must be %s, got %s", name, typeName(item))
	}
	return nil
}

func decodeBytes(item cbor.RawMessage) ([]byte, error) {
	if err := expect(item, majorBytes, "a byte string"); err != nil {
		return nil, err
	}
	var value []byte
	if err := decoder.Unmarshal(item, &value); err != nil {
		return nil, err
	}
	if value == nil {
		value = []byte{}
	}
	return value, nil
}

func decodeText(item cbor.RawMessage) (string, error) {
	if err := expect(item, majorText, "a text string"); err != nil {
		return "", err
	}
	var value string
	if err := decoder.Unmarshal(item, &value); err != nil {
		return "", err
	}
	return value, nil
}

func decodeUnsigned(item cbor.RawMessage) (uint64, error) {
	if err := expect(item, majorUnsigned, "an unsigned integer"); err != nil {
		return 0, err
	}
	var value uint64
	if err := decoder.Unmarshal(item, &value); err != nil {
		return 0, err
	}
	return value, nil
}

func decodeInteger(item cbor.RawMessage) (int64, error) {
	if len(item) == 0 || (item[0]>>5 != majorUnsigned && item[0]>>5 != majorNegative) {
		return 0, fmt.Errorf("must be an integer, got %s", typeName(item))
	}
	var value int64
	if err := decoder.Unmarshal(item, &value); err != nil {
		return 0, err
	}
	return value, nil
}

func decodeArray(item cbor.RawMessage) ([]cbor.RawMessage, error) {
	if err := expect(item, majorArray, "an array"); err != nil {
		return nil, err
	}
	var value []cbor.RawMessage
	if err := decoder.Unmarshal(item, &value); err != nil {
		return nil, err
	}
	return value, nil
}

// decodeTextMap decodes a map whose keys are text strings.
func decodeTextMap(item cbor.RawMessage) (map[string]cbor.RawMessage, error) {
	if err := expect(item, majorMap, "a map"); err != nil {
		return nil, err
	}
	var value map[string]cbor.RawMessage
	if err := decoder.Unmarshal(item, &value); err != nil {
		return nil, err
	}
	return value, nil
}

// decodeIntegerMap decodes a map whose keys are integers.
func decodeIntegerMap(item cbor.RawMessage) (map[int64]cbor.RawMessage, error) {
	if err := expect(item, majorMap, "a map"); err != nil {
		return nil, err
	}
	var value map[int64]cbor.RawMessage
	if err := decoder.Unmarshal(item, &value); err != nil {
		return nil, err
	}
	return value, nil
}

// recovered turns a panic of the CBOR library into an error. No input is
// known to cause one in this decoding mode; malformed input must fail either
// way.
func recovered(err *error) {
	if cause := recover(); cause != nil {
		*err = fmt.Errorf("malformed CBOR (%v)", cause)
	}
}

// appendHead appends the head of a CBOR item in its shortest form.
func appendHead(buffer []byte, major byte, value uint64) []byte {
	major <<= 5
	switch {
	case value < 24:
		return append(buffer, major|byte(value))
	case value <= 0xff:
		return append(buffer, major|24, byte(value))
	case value <= 0xffff:
		return append(buffer, major|25, byte(value>>8), byte(value))
	case value <= 0xffffffff:
		return append(buffer, major|26, byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
	return append(buffer, major|27, byte(value>>56), byte(value>>48), byte(value>>40), byte(value>>32),
		byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
}

func appendText(buffer []byte, value string) []byte {
	return append(appendHead(buffer, majorText, uint64(len(value))), value...)
}

func appendBytes(buffer, value []byte) []byte {
	return append(appendHead(buffer, majorBytes, uint64(len(value))), value...)
}
