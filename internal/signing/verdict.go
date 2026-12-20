package signing

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ChecksumListFacts states what a verified checksum list covers.
type ChecksumListFacts struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Entries   int    `json:"entries"`
}

// VerifiedBundleFacts are the facts read from a bundle that cosign verified,
// and the keys of the trusted root that it was verified against.
type VerifiedBundleFacts struct {
	Status      string            `json:"verification"`
	Bundle      BundleFacts       `json:"bundle"`
	TrustedRoot *TrustedRootFacts `json:"trustedRoot,omitempty"`
}

// BuildFacts are the facts of a verified build output.
type BuildFacts struct {
	ChecksumLists []ChecksumListFacts   `json:"checksumLists"`
	Bundles       []VerifiedBundleFacts `json:"bundles"`
}

// VerdictLink is one check of a verdict and its outcome.
type VerdictLink struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// StatusPass is the status of a check that passed.
const StatusPass = "pass"

// BuildVerdict is the result of verifying a build output: the signatures of
// its checksum lists, its provenance attestation and its files.
type BuildVerdict struct {
	Version int           `json:"version"`
	Scope   string        `json:"scope"`
	Target  string        `json:"target"`
	Result  string        `json:"result"`
	Links   []VerdictLink `json:"links"`
	Build   BuildFacts    `json:"build"`
}

// NewBuildVerdict returns the verdict of a build output that passed
// verification.
func NewBuildVerdict(target string, facts BuildFacts) BuildVerdict {
	return BuildVerdict{
		Version: 1,
		Scope:   "build",
		Target:  target,
		Result:  StatusPass,
		Links:   []VerdictLink{{Name: "build-chain", Status: StatusPass, Detail: "cosign signatures, provenance and output checksums were verified"}},
		Build:   facts,
	}
}

// Write writes the verdict as JSON, replacing the file in one step.
func (verdict BuildVerdict) Write(path string) error {
	data, err := json.MarshalIndent(verdict, "", "  ")
	if err != nil {
		return fmt.Errorf("encode verdict: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".teesta-verdict-*")
	if err != nil {
		return fmt.Errorf("write verdict: %w", err)
	}
	name := temporary.Name()
	_, err = temporary.Write(append(data, '\n'))
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(name, 0644)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write verdict: %w", err)
	}
	return nil
}
