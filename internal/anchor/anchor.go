// Package anchor is the seam for verifiers that check a transparency-log
// entry against an anchor outside the log. No verifier is registered.
package anchor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// LogEntry is what a signature bundle states about its transparency-log
// entry: where the entry is and the signed checkpoint that includes it.
type LogEntry struct {
	Bundle     string
	Origin     string
	Index      uint64
	TreeSize   uint64
	RootHash   []byte
	Checkpoint []byte
	Inclusion  [][]byte
}

type Result struct {
	Kind   string `json:"kind"`
	Bundle string `json:"bundle,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type Verifier interface {
	Kind() string
	Verify(ctx context.Context, entry LogEntry, proof []byte) (Result, error)
}

type Registry struct {
	mu        sync.RWMutex
	verifiers map[string]Verifier
}

// Default is the registry that the CLI consults. It is empty.
var Default = NewRegistry()

func NewRegistry() *Registry {
	return &Registry{verifiers: make(map[string]Verifier)}
}

func (registry *Registry) Register(verifier Verifier) error {
	if verifier == nil || verifier.Kind() == "" {
		return fmt.Errorf("anchor verifier and kind are required")
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.verifiers[verifier.Kind()]; exists {
		return fmt.Errorf("anchor verifier %q is already registered", verifier.Kind())
	}
	registry.verifiers[verifier.Kind()] = verifier
	return nil
}

func (registry *Registry) Kinds() []string {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	kinds := make([]string, 0, len(registry.verifiers))
	for kind := range registry.verifiers {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
}

// Verify passes every entry to every registered verifier. With an empty
// registry the result is an empty list. A verifier error is a failed result.
func (registry *Registry) Verify(ctx context.Context, entries []LogEntry) []Result {
	results := []Result{}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	kinds := make([]string, 0, len(registry.verifiers))
	for kind := range registry.verifiers {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		for _, entry := range entries {
			result, err := registry.verifiers[kind].Verify(ctx, entry, nil)
			result.Kind = kind
			result.Bundle = entry.Bundle
			if err != nil {
				result.Status = "fail"
				result.Detail = err.Error()
			}
			results = append(results, result)
		}
	}
	return results
}

// Require reports an error when a required anchor kind has no verifier, so
// that a caller that demands an anchor fails closed.
func (registry *Registry) Require(kinds []string) error {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	for _, kind := range kinds {
		if _, exists := registry.verifiers[kind]; !exists {
			return fmt.Errorf("no verifier is available for required anchor %q", kind)
		}
	}
	return nil
}

// EntriesFromBundle reads the transparency-log entries of a Sigstore bundle.
// It parses the bundle and verifies nothing: call it only on a bundle that
// has been verified.
func EntriesFromBundle(path string) ([]LogEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open bundle: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	if len(data) > 16<<20 {
		return nil, fmt.Errorf("bundle exceeds 16 MiB")
	}
	var bundle struct {
		VerificationMaterial struct {
			TlogEntries []struct {
				LogIndex       string `json:"logIndex"`
				InclusionProof *struct {
					LogIndex   string   `json:"logIndex"`
					RootHash   string   `json:"rootHash"`
					TreeSize   string   `json:"treeSize"`
					Hashes     []string `json:"hashes"`
					Checkpoint struct {
						Envelope string `json:"envelope"`
					} `json:"checkpoint"`
				} `json:"inclusionProof"`
			} `json:"tlogEntries"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("parse bundle: %w", err)
	}
	name := filepath.Base(path)
	entries := make([]LogEntry, 0, len(bundle.VerificationMaterial.TlogEntries))
	for position, item := range bundle.VerificationMaterial.TlogEntries {
		entry := LogEntry{Bundle: name}
		index := item.LogIndex
		if proof := item.InclusionProof; proof != nil {
			if proof.LogIndex != "" {
				index = proof.LogIndex
			}
			if proof.TreeSize != "" {
				if entry.TreeSize, err = strconv.ParseUint(proof.TreeSize, 10, 64); err != nil {
					return nil, fmt.Errorf("log entry %d of %s has an invalid tree size", position, name)
				}
			}
			if entry.RootHash, err = base64.StdEncoding.DecodeString(proof.RootHash); err != nil {
				return nil, fmt.Errorf("log entry %d of %s has an invalid root hash", position, name)
			}
			for _, encoded := range proof.Hashes {
				hash, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					return nil, fmt.Errorf("log entry %d of %s has an invalid inclusion hash", position, name)
				}
				entry.Inclusion = append(entry.Inclusion, hash)
			}
			entry.Checkpoint = []byte(proof.Checkpoint.Envelope)
			entry.Origin, _, _ = strings.Cut(proof.Checkpoint.Envelope, "\n")
		}
		if index != "" {
			if entry.Index, err = strconv.ParseUint(index, 10, 64); err != nil {
				return nil, fmt.Errorf("log entry %d of %s has an invalid index", position, name)
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
