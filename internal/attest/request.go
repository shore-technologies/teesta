package attest

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// RequestMagic starts a request disk. The guest recognises the disk by it.
	RequestMagic = "TEESTA-REQUEST-1\n"
	// RequestDiskSize is the size of a request disk image.
	RequestDiskSize = 64 << 10
)

// Request is what a verifier hands to a guest: the nonce, and optionally the
// key hash and user data to bind into the report and the TEE whose evidence
// is wanted. Without a TEE the guest takes the first interface that it finds.
type Request struct {
	Nonce    []byte
	KeyHash  []byte
	UserData []byte
	TEE      string
}

type requestDocument struct {
	Nonce    string `json:"nonce"`
	KeyHash  string `json:"keyHash,omitempty"`
	UserData string `json:"userData,omitempty"`
	TEE      string `json:"tee,omitempty"`
}

// ValidTEEName reports whether a name can be the TEE of a request.
func ValidTEEName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, character := range name {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

// MarshalRequest encodes a request as the JSON document of a request disk.
func MarshalRequest(request Request) ([]byte, error) {
	if err := validateBindingInputs(request.Nonce, request.KeyHash, request.UserData); err != nil {
		return nil, err
	}
	if request.TEE != "" && !ValidTEEName(request.TEE) {
		return nil, fmt.Errorf("invalid TEE name %q", request.TEE)
	}
	document := requestDocument{Nonce: hex.EncodeToString(request.Nonce), TEE: request.TEE}
	if len(request.KeyHash) != 0 {
		document.KeyHash = hex.EncodeToString(request.KeyHash)
	}
	if len(request.UserData) != 0 {
		document.UserData = base64.StdEncoding.EncodeToString(request.UserData)
	}
	body, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	return body, nil
}

// UnmarshalRequest decodes the JSON document of a request.
func UnmarshalRequest(body []byte) (Request, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document requestDocument
	if err := decoder.Decode(&document); err != nil {
		return Request{}, fmt.Errorf("decode request: %w", err)
	}
	request := Request{TEE: document.TEE}
	var err error
	if request.Nonce, err = hex.DecodeString(document.Nonce); err != nil {
		return Request{}, fmt.Errorf("request nonce is not hexadecimal")
	}
	if document.KeyHash != "" {
		if request.KeyHash, err = hex.DecodeString(document.KeyHash); err != nil {
			return Request{}, fmt.Errorf("request key hash is not hexadecimal")
		}
	}
	if document.UserData != "" {
		if request.UserData, err = base64.StdEncoding.DecodeString(document.UserData); err != nil {
			return Request{}, fmt.Errorf("request user data is not base64")
		}
	}
	if err := validateBindingInputs(request.Nonce, request.KeyHash, request.UserData); err != nil {
		return Request{}, fmt.Errorf("request %w", err)
	}
	if request.TEE != "" && !ValidTEEName(request.TEE) {
		return Request{}, fmt.Errorf("request names an invalid TEE %q", request.TEE)
	}
	return request, nil
}

func EncodeRequest(request Request) ([]byte, error) {
	body, err := MarshalRequest(request)
	if err != nil {
		return nil, err
	}
	header := len(RequestMagic) + 4
	if header+len(body) > RequestDiskSize {
		return nil, fmt.Errorf("request exceeds the %d-byte request disk", RequestDiskSize)
	}
	image := make([]byte, RequestDiskSize)
	copy(image, RequestMagic)
	binary.BigEndian.PutUint32(image[len(RequestMagic):], uint32(len(body)))
	copy(image[header:], body)
	return image, nil
}

func DecodeRequest(reader io.Reader) (Request, error) {
	header := make([]byte, len(RequestMagic)+4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return Request{}, fmt.Errorf("read request header: %w", err)
	}
	if !bytes.Equal(header[:len(RequestMagic)], []byte(RequestMagic)) {
		return Request{}, errors.New("not a TEESTA request disk")
	}
	size := binary.BigEndian.Uint32(header[len(RequestMagic):])
	if size == 0 || int(size) > RequestDiskSize-len(header) {
		return Request{}, fmt.Errorf("request length %d is outside the request disk", size)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(reader, body); err != nil {
		return Request{}, fmt.Errorf("read request: %w", err)
	}
	return UnmarshalRequest(body)
}

func WriteRequestDisk(path string, request Request) error {
	image, err := EncodeRequest(request)
	if err != nil {
		return err
	}
	return writeFileAtomically(path, image, 0644)
}

// ReadRequest reads a request from a request disk image or block device.
func ReadRequest(path string) (Request, error) {
	file, err := os.Open(path)
	if err != nil {
		return Request{}, fmt.Errorf("open request: %w", err)
	}
	defer file.Close()
	return DecodeRequest(file)
}

// IsRequestDisk reports whether the file or block device starts with the
// request magic.
func IsRequestDisk(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	magic := make([]byte, len(RequestMagic))
	if _, err := io.ReadFull(file, magic); err != nil {
		return false
	}
	return bytes.Equal(magic, []byte(RequestMagic))
}
