package anchor

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type testVerifier struct {
	kind string
	err  error
}

func (verifier testVerifier) Kind() string { return verifier.kind }
func (verifier testVerifier) Verify(context.Context, LogEntry, []byte) (Result, error) {
	return Result{Status: "pass"}, verifier.err
}

func TestDefaultRegistryIsEmpty(t *testing.T) {
	if kinds := Default.Kinds(); len(kinds) != 0 {
		t.Fatalf("default registry has verifiers: %v", kinds)
	}
	if results := Default.Verify(context.Background(), []LogEntry{{Bundle: "bundle"}}); results == nil || len(results) != 0 {
		t.Fatalf("empty registry returned %#v, want an empty list", results)
	}
	if err := Default.Require(nil); err != nil {
		t.Fatalf("no required anchor: %v", err)
	}
	if err := Default.Require([]string{"any"}); err == nil {
		t.Fatal("a required anchor without a verifier was accepted")
	}
}

func TestRegistryRejectsDuplicateKindsAndReportsFailures(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Register(testVerifier{kind: "good"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(testVerifier{kind: "good"}); err == nil {
		t.Fatal("duplicate verifier kind was accepted")
	}
	if err := registry.Register(testVerifier{}); err == nil {
		t.Fatal("verifier without a kind was accepted")
	}
	if err := registry.Register(testVerifier{kind: "bad", err: errors.New("no proof")}); err != nil {
		t.Fatal(err)
	}
	results := registry.Verify(context.Background(), []LogEntry{{Bundle: "a.sigstore.json"}})
	if len(results) != 2 || results[0].Kind != "bad" || results[0].Status != "fail" || results[0].Detail != "no proof" ||
		results[1].Kind != "good" || results[1].Status != "pass" || results[1].Bundle != "a.sigstore.json" {
		t.Fatalf("results = %#v", results)
	}
	if err := registry.Require([]string{"good", "bad"}); err != nil {
		t.Fatal(err)
	}
}

func TestEntriesFromBundle(t *testing.T) {
	root := base64.StdEncoding.EncodeToString([]byte("root hash"))
	hash := base64.StdEncoding.EncodeToString([]byte("sibling"))
	path := filepath.Join(t.TempDir(), "provenance.sigstore.json")
	bundle := `{"verificationMaterial":{"tlogEntries":[{"logIndex":"7","inclusionProof":{"logIndex":"5","rootHash":"` + root +
		`","treeSize":"9","hashes":["` + hash + `"],"checkpoint":{"envelope":"log.example/origin\n9\n` + root + `\n\n— log.example sig\n"}}}]}}`
	if err := os.WriteFile(path, []byte(bundle), 0644); err != nil {
		t.Fatal(err)
	}
	entries, err := EntriesFromBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %#v", entries)
	}
	entry := entries[0]
	if entry.Bundle != "provenance.sigstore.json" || entry.Origin != "log.example/origin" || entry.Index != 5 || entry.TreeSize != 9 ||
		string(entry.RootHash) != "root hash" || len(entry.Inclusion) != 1 || string(entry.Inclusion[0]) != "sibling" || len(entry.Checkpoint) == 0 {
		t.Fatalf("entry = %#v", entry)
	}
}

func TestEntriesFromBundleRejectsMalformedBundles(t *testing.T) {
	for name, bundle := range map[string]string{
		"not json":     `{`,
		"bad index":    `{"verificationMaterial":{"tlogEntries":[{"logIndex":"x"}]}}`,
		"bad root":     `{"verificationMaterial":{"tlogEntries":[{"logIndex":"1","inclusionProof":{"rootHash":"!"}}]}}`,
		"bad treesize": `{"verificationMaterial":{"tlogEntries":[{"logIndex":"1","inclusionProof":{"treeSize":"x"}}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle.json")
			if err := os.WriteFile(path, []byte(bundle), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := EntriesFromBundle(path); err == nil {
				t.Fatal("malformed bundle was accepted")
			}
		})
	}
	entries, err := EntriesFromBundle(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatalf("missing bundle returned %v", entries)
	}
}
