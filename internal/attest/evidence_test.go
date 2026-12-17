package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBindingIsKeyHashThenDigestOfNonceAndUserData(t *testing.T) {
	nonce := bytes.Repeat([]byte{1}, 32)
	userData := []byte("context")
	var keyHash [KeyHashSize]byte
	copy(keyHash[:], bytes.Repeat([]byte{0xab}, KeyHashSize))
	digest := sha256.Sum256(append(append([]byte(nil), nonce...), userData...))
	got := Binding(keyHash, nonce, userData)
	if !bytes.Equal(got[:32], keyHash[:]) || !bytes.Equal(got[32:], digest[:]) {
		t.Fatalf("Binding() = %x", got)
	}
	zero := Binding([KeyHashSize]byte{}, nonce, userData)
	if !bytes.Equal(zero[:32], make([]byte, 32)) || !bytes.Equal(zero[32:], digest[:]) {
		t.Fatalf("Binding() without a key = %x", zero)
	}
}

func TestNormalizeKeyHash(t *testing.T) {
	if keyHash, err := NormalizeKeyHash(nil); err != nil || keyHash != [KeyHashSize]byte{} {
		t.Fatalf("empty key hash = %x, %v", keyHash, err)
	}
	if _, err := NormalizeKeyHash([]byte{1, 2, 3}); err == nil {
		t.Fatal("a 3-byte key hash was accepted")
	}
}

type testCollector struct {
	tee     string
	got     [64]byte
	report  []byte
	problem error
}

func (collector *testCollector) TEE() string               { return collector.tee }
func (collector *testCollector) Available() (bool, string) { return true, "available" }
func (collector *testCollector) Collect(_ context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	collector.got = binding
	return collector.report, nil, collector.problem
}

func TestCollectEvidenceBindsKeyNonceAndUserData(t *testing.T) {
	request := Request{
		Nonce:    bytes.Repeat([]byte{0x42}, 32),
		KeyHash:  bytes.Repeat([]byte{0x07}, KeyHashSize),
		UserData: []byte("launch context"),
	}
	collector := &testCollector{tee: "test-tee", report: []byte("signed report")}
	evidence, err := CollectEvidence(context.Background(), collector, request)
	if err != nil {
		t.Fatal(err)
	}
	want, err := evidence.Binding()
	if err != nil {
		t.Fatal(err)
	}
	if collector.got != want || !bytes.Equal(collector.got[:32], request.KeyHash) {
		t.Fatalf("collector received binding %x", collector.got)
	}
	if !bytes.Equal(evidence.Nonce, request.Nonce) || !bytes.Equal(evidence.KeyHash, request.KeyHash) || !bytes.Equal(evidence.UserData, request.UserData) {
		t.Fatalf("evidence lost request data: %+v", evidence)
	}
	for name, bad := range map[string]Request{
		"short nonce":  {Nonce: []byte{1}},
		"bad key hash": {Nonce: request.Nonce, KeyHash: []byte{1}},
		"large data":   {Nonce: request.Nonce, UserData: make([]byte, maxUserDataSize+1)},
	} {
		if _, err := CollectEvidence(context.Background(), collector, bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func testEvidence() Evidence {
	return Evidence{
		Version:      EvidenceVersion,
		TEE:          "sev-snp",
		Nonce:        bytes.Repeat([]byte{0x2a}, 32),
		KeyHash:      bytes.Repeat([]byte{0x11}, KeyHashSize),
		UserData:     []byte("data"),
		Report:       bytes.Repeat([]byte{0, 1, 2, 3}, 400),
		Endorsements: [][]byte{{4, 5, 6}},
	}
}

func TestEvidenceJSONRoundTripAndWrite(t *testing.T) {
	evidence := testEvidence()
	data, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeEvidence(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Report, evidence.Report) || !bytes.Equal(decoded.Nonce, evidence.Nonce) || !bytes.Equal(decoded.KeyHash, evidence.KeyHash) || !bytes.Equal(decoded.Endorsements[0], evidence.Endorsements[0]) {
		t.Fatalf("decoded evidence differs: %#v", decoded)
	}
	path := filepath.Join(t.TempDir(), "nested", "evidence.json")
	if err := WriteEvidence(path, evidence); err != nil {
		t.Fatal(err)
	}
	written, err := ReadEvidence(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written.Report, evidence.Report) {
		t.Fatalf("written report = %x, want %x", written.Report, evidence.Report)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("evidence permissions = %v, %v", info, err)
	}
}

func TestDecodeEvidenceRejectsInvalidDocuments(t *testing.T) {
	for name, data := range map[string]string{
		"unknown field":   `{"version":1,"tee":"test","nonce":"AQ==","report":"AQ==","unknown":true}`,
		"multiple values": `{} {}`,
		"not json":        `evidence`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeEvidence([]byte(data)); err == nil {
				t.Fatal("DecodeEvidence accepted invalid input")
			}
		})
	}
}

func TestValidateEvidenceBoundsAndRequiredFields(t *testing.T) {
	valid := Evidence{Version: EvidenceVersion, TEE: "test", Nonce: bytes.Repeat([]byte{1}, 32), Report: []byte{1}}
	if err := ValidateEvidence(valid); err != nil {
		t.Fatalf("valid evidence: %v", err)
	}
	invalid := []Evidence{
		{TEE: "test", Nonce: valid.Nonce, Report: valid.Report},
		{Version: EvidenceVersion, Nonce: valid.Nonce, Report: valid.Report},
		{Version: EvidenceVersion, TEE: "test", Nonce: []byte{1}, Report: valid.Report},
		{Version: EvidenceVersion, TEE: "test", Nonce: valid.Nonce, KeyHash: []byte{1, 2}, Report: valid.Report},
		{Version: EvidenceVersion, TEE: "test", Nonce: valid.Nonce},
		{Version: EvidenceVersion, TEE: "test", Nonce: valid.Nonce, Report: make([]byte, maxReportSize+1)},
		{Version: EvidenceVersion, TEE: "test", Nonce: valid.Nonce, Report: valid.Report, Endorsements: [][]byte{{}}},
	}
	for index, evidence := range invalid {
		if err := ValidateEvidence(evidence); err == nil {
			t.Errorf("invalid evidence %d was accepted", index)
		}
	}
}

func TestConsoleFramingRoundTripInsideAConsoleLog(t *testing.T) {
	evidence := testEvidence()
	framed, err := EncodeConsole(evidence)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(framed), "\n"), "\n") {
		if len(line) > 76 {
			t.Fatalf("console line is %d characters long", len(line))
		}
	}
	lines := strings.Split(string(framed), "\n")
	// A kernel message lands in the middle of the document, and the console
	// uses CRLF line ends.
	noisy := append(append(append([]string{}, lines[:3]...), "[    1.234567] random: crng init done"), lines[3:]...)
	log := "[    0.000000] Linux version 6.8\r\n" + strings.Join(noisy, "\r\n") + "tee-guest: payload exited with 0\r\n"
	extracted, err := ExtractEvidence([]byte(log))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(extracted.Report, evidence.Report) || !bytes.Equal(extracted.Nonce, evidence.Nonce) {
		t.Fatalf("extracted evidence differs: %#v", extracted)
	}

	path := filepath.Join(t.TempDir(), "console.log")
	if err := os.WriteFile(path, []byte(log), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEvidence(path); err != nil {
		t.Fatalf("ReadEvidence on a console log: %v", err)
	}
}

func TestExtractEvidenceTakesTheLastCompleteDocumentAndRejectsBrokenLogs(t *testing.T) {
	first := testEvidence()
	second := testEvidence()
	second.Nonce = bytes.Repeat([]byte{0x77}, 32)
	firstFramed, _ := EncodeConsole(first)
	secondFramed, _ := EncodeConsole(second)
	extracted, err := ExtractEvidence(append(append([]byte{}, firstFramed...), secondFramed...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(extracted.Nonce, second.Nonce) {
		t.Fatalf("extracted nonce %x, want the last document", extracted.Nonce)
	}
	truncated := secondFramed[:len(secondFramed)-len(ConsoleEnd)-10]
	if _, err := ExtractEvidence(truncated); err == nil || !strings.Contains(err.Error(), "end marker") {
		t.Fatalf("truncated log error = %v", err)
	}
	if _, err := ExtractEvidence([]byte("noise\n" + ConsoleEnd + "\n")); err == nil {
		t.Fatal("end marker without a begin marker was accepted")
	}
	if _, err := ExtractEvidence([]byte(ConsoleBegin + "\nAAAA\n" + ConsoleEnd + "\n")); err == nil {
		t.Fatal("markers around a non-evidence document were accepted")
	}
}
