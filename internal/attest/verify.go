package attest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/shore-technologies/teesta/internal/anchor"
)

// Link statuses.
const (
	StatusPass       = "pass"
	StatusFail       = "fail"
	StatusNotChecked = "not-checked"
)

// Verdict scopes: an image verdict compares measurements, a platform verdict
// does not.
const (
	ScopeImage    = "image"
	ScopePlatform = "platform"
)

type Link struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type Verdict struct {
	Version      int                 `json:"version"`
	Scope        string              `json:"scope"`
	Target       string              `json:"target,omitempty"`
	TEE          string              `json:"tee"`
	Result       string              `json:"result"`
	Rooted       string              `json:"rooted"`
	Service      string              `json:"service,omitempty"`
	ImageLink    string              `json:"imageLink,omitempty"`
	DependsOn    []string            `json:"dependsOn,omitempty"`
	KeyType      string              `json:"keyType,omitempty"`
	KeyHash      string              `json:"keyHash,omitempty"`
	Debug        bool                `json:"debug"`
	TCB          map[string]string   `json:"tcb,omitempty"`
	Chain        []CertificateInfo   `json:"chain,omitempty"`
	Links        []Link              `json:"links"`
	Measurements []MeasurementResult `json:"measurements"`
	Transparency []TransparencyEntry `json:"transparency"`
	Anchors      []anchor.Result     `json:"anchors"`

	// serviceDependsOn is what the service of the verdict names as the
	// parties that its evidence rests on.
	serviceDependsOn []string
}

type TransparencyEntry struct {
	Bundle   string `json:"bundle"`
	Origin   string `json:"origin,omitempty"`
	Index    uint64 `json:"index"`
	TreeSize uint64 `json:"treeSize,omitempty"`
	RootHash string `json:"rootHash,omitempty"`
}

func newVerdict(scope, target string, evidence Evidence) Verdict {
	return Verdict{
		Version:      1,
		Scope:        scope,
		Target:       target,
		TEE:          evidence.TEE,
		Result:       StatusFail,
		Rooted:       RootedUnsigned,
		Links:        []Link{},
		Measurements: []MeasurementResult{},
		Transparency: []TransparencyEntry{},
		Anchors:      []anchor.Result{},
	}
}

func (verdict *Verdict) add(name, status, detail string) {
	verdict.Links = append(verdict.Links, Link{Name: name, Status: status, Detail: detail})
}

// appraise runs the checks shared by Verify and Inspect and reports whether
// every platform link passed.
func (verdict *Verdict) appraise(ctx context.Context, evidence Evidence, nonce []byte, options Options) (Claims, bool) {
	if err := ValidateEvidence(evidence); err != nil {
		verdict.add("evidence-format", StatusFail, err.Error())
		return Claims{}, false
	}
	keyHash, _ := NormalizeKeyHash(evidence.KeyHash)
	verdict.KeyHash = hex.EncodeToString(keyHash[:])
	if nonce != nil && !bytes.Equal(evidence.Nonce, nonce) {
		verdict.add("freshness", StatusFail, "evidence was produced for another nonce")
		return Claims{}, false
	}
	if len(options.KeyHash) != 0 && !bytes.Equal(options.KeyHash, keyHash[:]) {
		verdict.add("key-binding", StatusFail, fmt.Sprintf("evidence binds key hash %s, not the expected one", verdict.KeyHash))
		return Claims{}, false
	}
	appraiser, exists := AppraiserFor(evidence.TEE)
	if !exists {
		verdict.add("report-format", StatusFail, fmt.Sprintf("no appraiser is available for TEE %q", evidence.TEE))
		return Claims{}, false
	}
	claims, err := appraiser.Appraise(ctx, evidence, options)
	if claims.Rooted != "" {
		verdict.Rooted = claims.Rooted
	}
	verdict.DependsOn = dependsOn(verdict.Rooted, evidence.TEE, verdict.serviceDependsOn)
	verdict.KeyType = claims.KeyType
	verdict.Debug = claims.Debug
	verdict.TCB = claims.TCB
	verdict.Chain = claims.Chain
	passed := err == nil
	for _, link := range claims.Links {
		if link.Name == "freshness" && link.Status == StatusPass && nonce == nil {
			link.Status = StatusNotChecked
			link.Detail = "the report binds the nonce of the evidence document; no nonce was given to compare it with"
		}
		if link.Status == StatusFail {
			passed = false
		}
		verdict.Links = append(verdict.Links, link)
	}
	if err != nil && !hasFailedLink(claims.Links) {
		verdict.add("platform", StatusFail, err.Error())
	}
	if passed && len(options.KeyHash) != 0 {
		verdict.add("key-binding", StatusPass, "the report binds the expected key hash")
	}
	return claims, passed
}

func hasFailedLink(links []Link) bool {
	for _, link := range links {
		if link.Status == StatusFail {
			return true
		}
	}
	return false
}

// Verify appraises evidence and compares what it reports with the expected
// measurements of a build. The verdict passes only when every platform link
// passes and at least one measurement was compared and all compared ones match.
func Verify(ctx context.Context, evidence Evidence, expected MeasurementFile, nonce []byte, options Options) Verdict {
	verdict := newVerdict(ScopeImage, expected.Target, evidence)
	if nonce == nil {
		verdict.add("freshness", StatusFail, "a nonce is required to verify evidence")
		return verdict
	}
	if tee, exists := TEEForFamily(expected.Family); !exists {
		verdict.add("evidence-format", StatusFail, fmt.Sprintf("family %q has no runtime evidence", expected.Family))
		return verdict
	} else if tee != evidence.TEE {
		verdict.add("evidence-format", StatusFail, fmt.Sprintf("target %s expects %s evidence, got %s", expected.Target, tee, evidence.TEE))
		return verdict
	}
	claims, passed := verdict.appraise(ctx, evidence, nonce, options)
	if !passed {
		return verdict
	}
	var registers []string
	if appraiser, exists := AppraiserFor(evidence.TEE); exists {
		registers = appraiser.Registers()
	}
	verdict.compare(expected.Measurements, claims.Measurements, options.References, registers, "")
	return verdict
}

// Inspect appraises evidence without an image: every reported measurement is
// listed as not compared. A nil nonce leaves freshness unchecked.
func Inspect(ctx context.Context, evidence Evidence, nonce []byte, options Options) Verdict {
	verdict := newVerdict(ScopePlatform, "", evidence)
	claims, passed := verdict.appraise(ctx, evidence, nonce, options)
	names := make([]string, 0, len(claims.Measurements))
	for name := range claims.Measurements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		verdict.Measurements = append(verdict.Measurements, MeasurementResult{
			Name:     name,
			Reported: claims.Measurements[name],
			Status:   "not-compared",
			Detail:   "no image was given",
		})
	}
	if passed {
		verdict.Result = StatusPass
	}
	return verdict
}

// AddTransparency records the transparency-log entries of the build's
// signature bundles and what the anchor verifiers made of them. A failed
// anchor fails the verdict.
func (verdict *Verdict) AddTransparency(entries []anchor.LogEntry, anchors []anchor.Result) {
	for _, entry := range entries {
		verdict.Transparency = append(verdict.Transparency, TransparencyEntry{
			Bundle:   entry.Bundle,
			Origin:   entry.Origin,
			Index:    entry.Index,
			TreeSize: entry.TreeSize,
			RootHash: hex.EncodeToString(entry.RootHash),
		})
	}
	for _, result := range anchors {
		verdict.Anchors = append(verdict.Anchors, result)
		if result.Status != StatusPass {
			verdict.add("anchor", StatusFail, fmt.Sprintf("%s: %s", result.Kind, result.Detail))
			verdict.Result = StatusFail
		}
	}
}

func (verdict Verdict) Write(path string) error {
	data, err := verdict.JSON()
	if err != nil {
		return err
	}
	return writeFileAtomically(path, data, 0644)
}

func (verdict Verdict) Passed() bool {
	return verdict.Result == StatusPass
}

func (verdict Verdict) JSON() ([]byte, error) {
	data, err := json.MarshalIndent(verdict, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode verdict: %w", err)
	}
	return append(data, '\n'), nil
}

// Text renders one line per link and per measurement, then the result.
func (verdict Verdict) Text() string {
	var output bytes.Buffer
	for _, link := range verdict.Links {
		fmt.Fprintf(&output, "%s: %s", link.Name, link.Status)
		if link.Detail != "" {
			fmt.Fprintf(&output, " (%s)", link.Detail)
		}
		output.WriteByte('\n')
	}
	for _, certificate := range verdict.Chain {
		fmt.Fprintf(&output, "certificate: %s (sha256 %s)\n", certificate.Subject, certificate.Fingerprint)
	}
	if verdict.Service != "" {
		fmt.Fprintf(&output, "service: %s (image link: %s)\n", verdict.Service, verdict.ImageLink)
	}
	if len(verdict.DependsOn) != 0 {
		fmt.Fprintf(&output, "depends on: %s\n", strings.Join(verdict.DependsOn, ", "))
	}
	if verdict.KeyType != "" {
		fmt.Fprintf(&output, "signing key: %s\n", verdict.KeyType)
	}
	if verdict.KeyHash != "" {
		fmt.Fprintf(&output, "key hash: %s\n", verdict.KeyHash)
	}
	names := make([]string, 0, len(verdict.TCB))
	for name := range verdict.TCB {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&output, "tcb %s: %s\n", name, verdict.TCB[name])
	}
	for _, measurement := range verdict.Measurements {
		fmt.Fprintf(&output, "measurement %s: %s", measurement.Name, measurement.Status)
		switch {
		case measurement.Expected != "" && measurement.Status != "not-compared":
			fmt.Fprintf(&output, " (expected %s, reported %s)", measurement.Expected, measurement.Reported)
		case measurement.Reported != "":
			fmt.Fprintf(&output, " (reported %s)", measurement.Reported)
		}
		if measurement.Detail != "" {
			fmt.Fprintf(&output, " (%s)", measurement.Detail)
		}
		output.WriteByte('\n')
	}
	for _, entry := range verdict.Transparency {
		fmt.Fprintf(&output, "transparency %s: index %d in %s\n", entry.Bundle, entry.Index, entry.Origin)
	}
	rooted := "rooted in " + verdict.Rooted
	switch verdict.Rooted {
	case RootedEmulation:
		rooted = "NOT rooted in hardware: emulation"
	case RootedUnsigned:
		rooted = "NOT rooted in hardware: no trusted signature"
	}
	if verdict.Scope == ScopePlatform {
		fmt.Fprintf(&output, "platform: %s (%s); image: not checked\n", verdict.Result, rooted)
	} else {
		fmt.Fprintf(&output, "runtime: %s (%s)\n", verdict.Result, rooted)
	}
	return output.String()
}
