package attest

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	ConsoleBegin    = "-----BEGIN TEESTA EVIDENCE-----"
	ConsoleEnd      = "-----END TEESTA EVIDENCE-----"
	consoleLineSize = 76
)

// EncodeConsole frames an evidence document for a console: the JSON document
// in base64 lines between the evidence markers.
func EncodeConsole(evidence Evidence) ([]byte, error) {
	document, err := EncodeEvidence(evidence)
	if err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(document)
	var output bytes.Buffer
	output.WriteString(ConsoleBegin + "\n")
	for len(encoded) > 0 {
		size := consoleLineSize
		if len(encoded) < size {
			size = len(encoded)
		}
		output.WriteString(encoded[:size] + "\n")
		encoded = encoded[size:]
	}
	output.WriteString(ConsoleEnd + "\n")
	return output.Bytes(), nil
}

// ExtractEvidence decodes an evidence document, or the last complete one
// between the evidence markers of a console log. Lines of the log that are not
// base64, such as interleaved kernel messages, are skipped.
func ExtractEvidence(data []byte) (Evidence, error) {
	end := bytes.LastIndex(data, []byte(ConsoleEnd))
	if end < 0 {
		if bytes.Contains(data, []byte(ConsoleBegin)) {
			return Evidence{}, errors.New("console log ends before the evidence end marker")
		}
		return DecodeEvidence(data)
	}
	begin := bytes.LastIndex(data[:end], []byte(ConsoleBegin))
	if begin < 0 {
		return Evidence{}, errors.New("console log has an evidence end marker without a begin marker")
	}
	var encoded []byte
	for _, line := range bytes.Split(data[begin+len(ConsoleBegin):end], []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || !isBase64Line(line) {
			continue
		}
		encoded = append(encoded, line...)
	}
	document, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return Evidence{}, fmt.Errorf("decode evidence between the console markers: %w", err)
	}
	return DecodeEvidence(document)
}

func isBase64Line(line []byte) bool {
	for _, character := range line {
		switch {
		case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z',
			character >= '0' && character <= '9', character == '+', character == '/', character == '=':
		default:
			return false
		}
	}
	return true
}
