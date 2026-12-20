package provenance

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func FuzzDecodeStrictJSON(f *testing.F) {
	f.Add([]byte(`{"kind":"statement","items":[1,2,3]}`))
	f.Add([]byte(`{"kind":"statement","kind":"duplicate"}`))
	f.Add([]byte(`{"kind":"statement"} trailing`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var value map[string]any
		if err := decodeStrictJSON(data, &value); err != nil {
			return
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal decoded JSON: %v", err)
		}
		var roundTrip map[string]any
		if err := decodeStrictJSON(encoded, &roundTrip); err != nil {
			t.Fatalf("decode re-encoded JSON: %v", err)
		}
	})
}

func FuzzReadBundleStatement(f *testing.F) {
	payload, err := json.Marshal(Statement{Type: StatementType, PredicateType: PredicateType})
	if err != nil {
		f.Fatal(err)
	}
	bundle, err := json.Marshal(struct {
		DSSEEnvelope struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		} `json:"dsseEnvelope"`
	}{DSSEEnvelope: struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}{PayloadType: "application/vnd.in-toto+json", Payload: base64.StdEncoding.EncodeToString(payload)}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(bundle)
	f.Add([]byte(`{"dsseEnvelope":{"payloadType":"wrong","payload":"!"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "provenance.sigstore.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = ReadBundleStatement(path)
	})
}
