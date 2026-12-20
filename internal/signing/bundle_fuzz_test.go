package signing

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzInspectBundle(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{}`),
		[]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{"messageDigest":{"algorithm":"SHA2_256"}}}`),
		[]byte(`{"mediaType":"future","dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30="}}`),
		[]byte(`{"verificationMaterial":{"certificate":{"rawBytes":"%%%"}}}`),
		[]byte(`{"verificationMaterial":{"tlogEntries":[{"logId":{"keyId":"AQ=="}}]}}`),
		[]byte(`{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"` + testLogProof("log.example.test") + `"}},"payload":{"payloadType":"application/vnd.in-toto+json","payload":"e30="}}`),
		[]byte(`{"mediaType":"` + BundleV2MediaType + `","verificationMaterial":{"transparencyLogProof":{"proof":"YzJzcC5vcmcvdGxvZy1wcm9vZkB2MQo="}}}`),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "bundle.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		facts, err := InspectBundle(path)
		if err != nil && facts.Bundle != "" {
			t.Fatalf("unreadable bundle returned facts with an error: %#v, %v", facts, err)
		}
		if err == nil && facts.Format == "" {
			t.Fatalf("readable JSON returned no format result: %#v", facts)
		}
	})
}
