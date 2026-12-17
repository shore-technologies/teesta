package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	EvidenceVersion = 1
	KeyHashSize     = 32
	maxEvidenceSize = 16 << 20
	maxUserDataSize = 16 << 10
	maxReportSize   = 8 << 20
	maxNonceSize    = 64
	minNonceSize    = 16
)

type Evidence struct {
	Version      int      `json:"version"`
	TEE          string   `json:"tee"`
	Nonce        []byte   `json:"nonce"`
	KeyHash      []byte   `json:"keyHash,omitempty"`
	UserData     []byte   `json:"userData,omitempty"`
	Report       []byte   `json:"report"`
	Endorsements [][]byte `json:"endorsements,omitempty"`
}

// Binding is the 64-byte value placed in the report data of a hardware
// report: keyHash || SHA-256(nonce || userData).
func Binding(keyHash [KeyHashSize]byte, nonce, userData []byte) [64]byte {
	hash := sha256.New()
	_, _ = hash.Write(nonce)
	_, _ = hash.Write(userData)
	var binding [64]byte
	copy(binding[:KeyHashSize], keyHash[:])
	copy(binding[KeyHashSize:], hash.Sum(nil))
	return binding
}

// NormalizeKeyHash returns the 32-byte key hash, which is all zero when none
// is bound.
func NormalizeKeyHash(keyHash []byte) ([KeyHashSize]byte, error) {
	var normalized [KeyHashSize]byte
	if len(keyHash) == 0 {
		return normalized, nil
	}
	if len(keyHash) != KeyHashSize {
		return normalized, fmt.Errorf("key hash must be %d bytes, got %d", KeyHashSize, len(keyHash))
	}
	copy(normalized[:], keyHash)
	return normalized, nil
}

func (evidence Evidence) Binding() ([64]byte, error) {
	keyHash, err := NormalizeKeyHash(evidence.KeyHash)
	if err != nil {
		return [64]byte{}, err
	}
	return Binding(keyHash, evidence.Nonce, evidence.UserData), nil
}

func validateBindingInputs(nonce, keyHash, userData []byte) error {
	if len(nonce) < minNonceSize || len(nonce) > maxNonceSize {
		return fmt.Errorf("nonce must be between %d and %d bytes", minNonceSize, maxNonceSize)
	}
	if _, err := NormalizeKeyHash(keyHash); err != nil {
		return err
	}
	if len(userData) > maxUserDataSize {
		return fmt.Errorf("user data exceeds %d bytes", maxUserDataSize)
	}
	return nil
}

func ValidateEvidence(evidence Evidence) error {
	if evidence.Version != EvidenceVersion {
		return fmt.Errorf("unsupported evidence version %d", evidence.Version)
	}
	if evidence.TEE == "" {
		return errors.New("evidence TEE is empty")
	}
	if err := validateBindingInputs(evidence.Nonce, evidence.KeyHash, evidence.UserData); err != nil {
		return fmt.Errorf("evidence %w", err)
	}
	if len(evidence.Report) == 0 || len(evidence.Report) > maxReportSize {
		return fmt.Errorf("evidence report must be between 1 and %d bytes", maxReportSize)
	}
	if len(evidence.Endorsements) > 32 {
		return errors.New("evidence contains more than 32 endorsements")
	}
	for index, endorsement := range evidence.Endorsements {
		if len(endorsement) == 0 || len(endorsement) > 1<<20 {
			return fmt.Errorf("evidence endorsement %d must be between 1 and 1048576 bytes", index)
		}
	}
	return nil
}

func CollectEvidence(ctx context.Context, collector Collector, request Request) (Evidence, error) {
	if collector == nil {
		return Evidence{}, errors.New("evidence collector is required")
	}
	if err := validateBindingInputs(request.Nonce, request.KeyHash, request.UserData); err != nil {
		return Evidence{}, err
	}
	keyHash, _ := NormalizeKeyHash(request.KeyHash)
	report, endorsements, err := collector.Collect(ctx, Binding(keyHash, request.Nonce, request.UserData))
	if err != nil {
		return Evidence{}, err
	}
	evidence := Evidence{
		Version:      EvidenceVersion,
		TEE:          collector.TEE(),
		Nonce:        append([]byte(nil), request.Nonce...),
		KeyHash:      append([]byte(nil), request.KeyHash...),
		UserData:     append([]byte(nil), request.UserData...),
		Report:       report,
		Endorsements: endorsements,
	}
	if err := ValidateEvidence(evidence); err != nil {
		return Evidence{}, err
	}
	return evidence, nil
}

// ReadEvidence reads an evidence document, or a console log that contains
// one between the evidence markers. The path "-" reads standard input.
func ReadEvidence(path string) (Evidence, error) {
	var reader io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return Evidence{}, fmt.Errorf("open evidence: %w", err)
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxEvidenceSize+1))
	if err != nil {
		return Evidence{}, fmt.Errorf("read evidence: %w", err)
	}
	if len(data) > maxEvidenceSize {
		return Evidence{}, fmt.Errorf("evidence exceeds %d bytes", maxEvidenceSize)
	}
	return ExtractEvidence(data)
}

func DecodeEvidence(data []byte) (Evidence, error) {
	if len(data) > maxEvidenceSize {
		return Evidence{}, fmt.Errorf("evidence exceeds %d bytes", maxEvidenceSize)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var evidence Evidence
	if err := decoder.Decode(&evidence); err != nil {
		return Evidence{}, fmt.Errorf("decode evidence: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Evidence{}, errors.New("evidence contains more than one JSON value")
		}
		return Evidence{}, fmt.Errorf("decode trailing evidence data: %w", err)
	}
	if err := ValidateEvidence(evidence); err != nil {
		return Evidence{}, err
	}
	return evidence, nil
}

func EncodeEvidence(evidence Evidence) ([]byte, error) {
	if err := ValidateEvidence(evidence); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode evidence: %w", err)
	}
	return append(data, '\n'), nil
}

func WriteEvidence(path string, evidence Evidence) error {
	data, err := EncodeEvidence(evidence)
	if err != nil {
		return err
	}
	return writeFileAtomically(path, data, 0644)
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create directory for %s: %w", filepath.Base(path), err)
	}
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", filepath.Base(path), err)
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set permissions of %s: %w", filepath.Base(path), err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync %s: %w", filepath.Base(path), err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}
