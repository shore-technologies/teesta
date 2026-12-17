package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/cca"
	"github.com/shore-technologies/teesta/internal/attest/cca/ccatest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
)

// attestFixture is SEV-SNP evidence from the library's fake guest device with
// the files that the commands take: the evidence, the test chain and an empty
// collateral directory that keeps appraisal against AMD's roots offline.
type attestFixture struct {
	sevsnptest.Fixture
	dir        string
	evidence   string
	root       string
	vcekRoot   string
	collateral string
	nonce      string
	keyHash    string
}

func newAttestFixture(t *testing.T, options sevsnptest.Options) attestFixture {
	t.Helper()
	dir := t.TempDir()
	fixture := attestFixture{
		Fixture:    sevsnptest.New(t, options),
		dir:        dir,
		evidence:   filepath.Join(dir, "evidence.json"),
		root:       filepath.Join(dir, "emulation-root.pem"),
		vcekRoot:   filepath.Join(dir, "emulation-root-vcek.pem"),
		collateral: filepath.Join(dir, "collateral"),
	}
	fixture.nonce = hex.EncodeToString(fixture.Request.Nonce)
	fixture.keyHash = hex.EncodeToString(fixture.Request.KeyHash)
	if err := attest.WriteEvidence(fixture.evidence, fixture.Evidence); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{fixture.root: fixture.Root, fixture.vcekRoot: fixture.VCEKRoot} {
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(fixture.collateral, 0755); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAttestRequestWritesARequestDisk(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "request.img")
	userData := filepath.Join(dir, "user-data")
	if err := os.WriteFile(userData, []byte("context"), 0644); err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("ab", 32)
	keyHash := strings.Repeat("01", 32)
	code, stdout, stderr := runCLI("attest", "request", "--nonce", nonce, "--key-hash", keyHash, "--user-data", userData, "--out", disk)
	if code != 0 || !strings.Contains(stdout, nonce) {
		t.Fatalf("attest request returned %d: %s%s", code, stdout, stderr)
	}
	request, err := attest.ReadRequest(disk)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(request.Nonce) != nonce || hex.EncodeToString(request.KeyHash) != keyHash || string(request.UserData) != "context" {
		t.Fatalf("request = %#v", request)
	}
	for name, args := range map[string][]string{
		"no nonce":       {"attest", "request", "--out", disk},
		"no out":         {"attest", "request", "--nonce", nonce},
		"short nonce":    {"attest", "request", "--nonce", "abcd", "--out", disk},
		"bad nonce":      {"attest", "request", "--nonce", "nonce", "--out", disk},
		"short key hash": {"attest", "request", "--nonce", nonce, "--key-hash", "0102", "--out", disk},
		"extra argument": {"attest", "request", "--nonce", nonce, "--out", disk, "extra"},
		"no command":     {"attest"},
		"other command":  {"attest", "serve"},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
}

func TestAttestEvidenceCollectsForARequestDisk(t *testing.T) {
	fixture := newAttestFixture(t, sevsnptest.Options{})
	previous := selectCollector
	selectCollector = func(string) (attest.Collector, error) {
		return sevsnp.NewCollectorWithProvider(fixture.Provider), nil
	}
	t.Cleanup(func() { selectCollector = previous })

	disk := filepath.Join(fixture.dir, "request.img")
	if err := attest.WriteRequestDisk(disk, fixture.Request); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI("attest", "evidence", "--request", disk)
	if code != 0 || !strings.HasPrefix(stdout, attest.ConsoleBegin+"\n") || !strings.HasSuffix(stdout, attest.ConsoleEnd+"\n") {
		t.Fatalf("attest evidence returned %d: %s%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Collecting sev-snp evidence") {
		t.Fatalf("stderr does not name the TEE interface: %s", stderr)
	}
	console := filepath.Join(fixture.dir, "console.log")
	if err := os.WriteFile(console, []byte("[    0.1] boot\r\n"+strings.ReplaceAll(stdout, "\n", "\r\n")+"tee-guest: done\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCLI("attest", "inspect", console, "--nonce", fixture.nonce, "--emulation-root", fixture.root); code != 0 {
		t.Fatalf("inspect of the console log returned %d: %s%s", code, stdout, stderr)
	}

	// The same request found among the block devices, written to a file.
	previousDevices := requestDevices
	t.Cleanup(func() { requestDevices = previousDevices })
	other := filepath.Join(fixture.dir, "other.img")
	if err := os.WriteFile(other, make([]byte, 4096), 0644); err != nil {
		t.Fatal(err)
	}
	requestDevices = func() []string { return []string{filepath.Join(fixture.dir, "missing"), other, disk} }
	out := filepath.Join(fixture.dir, "collected.json")
	if code, stdout, stderr := runCLI("attest", "evidence", "--request", "auto", "--out", out); code != 0 || stdout != "" {
		t.Fatalf("attest evidence --request auto returned %d: %s%s", code, stdout, stderr)
	}
	collected, err := attest.ReadEvidence(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(collected.Nonce, fixture.Request.Nonce) || !bytes.Equal(collected.KeyHash, fixture.Request.KeyHash) {
		t.Fatalf("collected evidence = %#v", collected)
	}

	// A request disk that appears while the tool waits is found.
	late := filepath.Join(fixture.dir, "late.img")
	looks := 0
	requestDevices = func() []string {
		if looks++; looks == 3 {
			if err := attest.WriteRequestDisk(late, fixture.Request); err != nil {
				t.Error(err)
			}
		}
		return []string{other, late}
	}
	previousInterval := requestPollInterval
	requestPollInterval = time.Millisecond
	t.Cleanup(func() { requestPollInterval = previousInterval })
	if code, stdout, stderr := runCLI("attest", "evidence", "--request", "auto", "--wait", "5s"); code != 0 || !strings.Contains(stdout, attest.ConsoleBegin) || looks < 3 {
		t.Fatalf("attest evidence --wait returned %d after %d looks: %s%s", code, looks, stdout, stderr)
	}
	for name, args := range map[string][]string{
		"wait without auto": {"attest", "evidence", "--request", disk, "--wait", "1s"},
		"wait with a nonce": {"attest", "evidence", "--nonce", fixture.nonce, "--wait", "1s"},
		"negative wait":     {"attest", "evidence", "--request", "auto", "--wait", "-1s"},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}

	requestDevices = func() []string { return []string{other} }
	if code, _, stderr := runCLI("attest", "evidence", "--request", "auto", "--wait", "20ms"); code != 0 || !strings.Contains(stderr, "No request disk is attached") {
		t.Fatalf("waiting without a request disk returned %d: %s", code, stderr)
	}
	code, stdout, stderr = runCLI("attest", "evidence", "--request", "auto")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "No request disk is attached") {
		t.Fatalf("without a request disk: %d, %q, %q", code, stdout, stderr)
	}

	if code, _, stderr := runCLI("attest", "evidence", "--request", disk, "--key-hash", strings.Repeat("ff", 32)); code != 1 || !strings.Contains(stderr, "differs from the key hash of the request") {
		t.Fatalf("conflicting key hash returned %d: %s", code, stderr)
	}
	if code, _, stderr := runCLI("attest", "evidence", "--request", other); code != 1 || !strings.Contains(stderr, "not a TEESTA request disk") {
		t.Fatalf("a disk without a request returned %d: %s", code, stderr)
	}
	// The fake device has no report for another nonce: the collection error surfaces.
	if code, _, stderr := runCLI("attest", "evidence", "--nonce", strings.Repeat("00", 32)); code != 1 || !strings.Contains(stderr, "collect sev-snp evidence") {
		t.Fatalf("collection failure returned %d: %s", code, stderr)
	}
	for name, args := range map[string][]string{
		"neither":             {"attest", "evidence"},
		"both":                {"attest", "evidence", "--nonce", fixture.nonce, "--request", disk},
		"request and data":    {"attest", "evidence", "--request", disk, "--user-data", disk},
		"missing user data":   {"attest", "evidence", "--nonce", fixture.nonce, "--user-data", filepath.Join(fixture.dir, "missing")},
		"unexpected argument": {"attest", "evidence", "--nonce", fixture.nonce, "extra"},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
}

func TestAttestEvidenceReportsWhyNoTEEInterfaceIsUsable(t *testing.T) {
	if _, err := attest.AvailableCollector(); err == nil {
		t.Skip("this machine has a TEE guest interface")
	}
	code, stdout, stderr := runCLI("attest", "evidence", "--nonce", strings.Repeat("ab", 32))
	if code != 1 || stdout != "" || !strings.Contains(stderr, "no TEE interface is usable") || !strings.Contains(stderr, "sev-snp:") {
		t.Fatalf("attest evidence returned %d: %q %q", code, stdout, stderr)
	}
}

func TestAttestInspectAppraisesThePlatformOnly(t *testing.T) {
	fixture := newAttestFixture(t, sevsnptest.Options{})
	result := filepath.Join(fixture.dir, "verdict.json")
	code, stdout, stderr := runCLI("attest", "inspect", fixture.evidence, "--nonce", fixture.nonce, "--key-hash", fixture.keyHash, "--emulation-root", fixture.root, "--result", result)
	if code != 0 {
		t.Fatalf("inspect returned %d: %s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"vendor-chain: pass", "report-signature: pass", "freshness: pass", "appraisal-policy: pass", "key-binding: pass",
		"signing key: VCEK", "certificate: ", "tcb reported: 0x0a04000000000302",
		"measurement LAUNCH_DIGEST: not-compared (reported " + hex.EncodeToString(fixture.Measurement) + ")",
		"platform: pass (NOT rooted in hardware: emulation); image: not checked",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("inspect output does not contain %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "runtime:") || strings.Contains(stdout, ": match") {
		t.Fatalf("inspect printed an image verdict:\n%s", stdout)
	}
	var verdict attest.Verdict
	data, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &verdict); err != nil {
		t.Fatal(err)
	}
	if verdict.Scope != attest.ScopePlatform || verdict.Result != "pass" || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "VCEK" || verdict.KeyHash != fixture.keyHash {
		t.Fatalf("verdict = %#v", verdict)
	}

	code, stdout, _ = runCLI("attest", "inspect", fixture.evidence, "--emulation-root", fixture.root)
	if code != 0 || !strings.Contains(stdout, "freshness: not-checked") {
		t.Fatalf("inspect without a nonce returned %d:\n%s", code, stdout)
	}

	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"test chain without the emulation root": {[]string{fixture.evidence, "--nonce", fixture.nonce, "--collateral", fixture.collateral}, "vendor-chain: fail"},
		"another nonce":                         {[]string{fixture.evidence, "--nonce", strings.Repeat("00", 32), "--emulation-root", fixture.root}, "freshness: fail"},
		"another key hash":                      {[]string{fixture.evidence, "--key-hash", strings.Repeat("00", 32), "--emulation-root", fixture.root}, "key-binding: fail"},
		"TCB below the minimum":                 {[]string{fixture.evidence, "--min-tcb", "0x0b04000000000302", "--emulation-root", fixture.root}, "appraisal-policy: fail"},
	} {
		code, stdout, stderr := runCLI(append([]string{"attest", "inspect"}, item.args...)...)
		if code != 1 || !strings.Contains(stdout, item.want) || !strings.Contains(stdout, "platform: fail") {
			t.Errorf("%s returned %d:\n%s%s", name, code, stdout, stderr)
		}
	}
	if code, _, stderr := runCLI("attest", "inspect", filepath.Join(fixture.dir, "missing.json")); code != 1 || !strings.Contains(stderr, "open evidence") {
		t.Errorf("missing evidence returned %d: %s", code, stderr)
	}
	for name, args := range map[string][]string{
		"no evidence":        {"attest", "inspect"},
		"two files":          {"attest", "inspect", fixture.evidence, fixture.evidence},
		"bad nonce":          {"attest", "inspect", fixture.evidence, "--nonce", "xyz"},
		"missing root":       {"attest", "inspect", fixture.evidence, "--emulation-root", filepath.Join(fixture.dir, "missing.pem")},
		"missing collateral": {"attest", "inspect", fixture.evidence, "--collateral", filepath.Join(fixture.dir, "missing")},
		"verify-only option": {"attest", "inspect", fixture.evidence, "--reference", "LAUNCH_DIGEST=00"},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
}

func TestAttestInspectNamesTheKeyTypeOfAVLEKReport(t *testing.T) {
	fixture := newAttestFixture(t, sevsnptest.Options{VLEK: true})
	code, stdout, stderr := runCLI("attest", "inspect", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", fixture.root)
	if code != 0 || !strings.Contains(stdout, "signing key: VLEK") || !strings.Contains(stdout, "CN=SEV-VLEK-") {
		t.Fatalf("VLEK inspect returned %d:\n%s%s", code, stdout, stderr)
	}
	code, stdout, _ = runCLI("attest", "inspect", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", fixture.vcekRoot)
	if code != 1 || !strings.Contains(stdout, "vendor-chain: fail") {
		t.Fatalf("VLEK report against the VCEK chain returned %d:\n%s", code, stdout)
	}
}

// writeSignedOutput creates a signed output directory with the given
// measurements, whose bundles carry transparency-log entries.
func writeSignedOutput(t *testing.T, dir, target, family, measurements string) {
	t.Helper()
	writeSignedOutputWithFiles(t, dir, target, family, measurements, nil)
}

// writeSignedOutputWithFiles is writeSignedOutput with further files that
// SHA256SUMS lists, in the order of their names.
func writeSignedOutputWithFiles(t *testing.T, dir, target, family, measurements string, extra map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	artifact := []byte("artifact")
	artifactDigest := sha256.Sum256(artifact)
	manifest, err := json.Marshal(map[string]any{
		"target": target, "family": family, "payload": map[string]string{"kind": "dir", "reference": "fixture"},
		"inputs": []any{}, "tools": map[string]string{"packer": "1.99.0"},
		"artifacts":    []map[string]any{{"name": "artifact.bin", "sha256": hex.EncodeToString(artifactDigest[:]), "size": len(artifact)}},
		"measurements": "measurements.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"artifact.bin":      artifact,
		"measurements.json": []byte(`{"target":"` + target + `","family":"` + family + `","measurements":` + measurements + "}\n"),
		"manifest.json":     append(manifest, '\n'),
	}
	names := []string{"artifact.bin", "measurements.json", "manifest.json"}
	extraNames := make([]string, 0, len(extra))
	for name, content := range extra {
		files[name] = []byte(content)
		extraNames = append(extraNames, name)
	}
	sort.Strings(extraNames)
	var checksums strings.Builder
	for _, name := range append(names, extraNames...) {
		if err := os.WriteFile(filepath.Join(dir, name), files[name], 0644); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(files[name])
		checksums.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(checksums.String()), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := provenance.Create(dir, provenance.Options{TeestaVersion: "test"}); err != nil {
		t.Fatal(err)
	}
	statement, err := os.ReadFile(filepath.Join(dir, provenance.StatementFilename))
	if err != nil {
		t.Fatal(err)
	}
	logEntry := func(index string) string {
		root := base64.StdEncoding.EncodeToString([]byte("root-" + index))
		return `"verificationMaterial":{"tlogEntries":[{"logIndex":"` + index + `","inclusionProof":{"logIndex":"` + index +
			`","rootHash":"` + root + `","treeSize":"40","hashes":[],"checkpoint":{"envelope":"log.example/fixture\n40\n` + root + `\n"}}}]}`
	}
	bundles := map[string]string{
		signing.BundleFilename:    `{` + logEntry("11") + `}`,
		provenance.BundleFilename: `{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString(statement) + `","signatures":[]},` + logEntry("12") + `}`,
	}
	for name, bundle := range bundles {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(bundle+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyComparesEvidenceWithTheSignedMeasurements(t *testing.T) {
	commands := newCommandFixture(t)
	fixture := newAttestFixture(t, sevsnptest.Options{})
	digest := hex.EncodeToString(fixture.Measurement)
	dir := filepath.Join(commands.root, "out", "sev-snp")
	// Like a real build, the file also records digests that are not part of
	// SEV-SNP evidence.
	writeSignedOutput(t, dir, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"`+digest+`","method":"fixture"},`+
		`"kernel_sha256":{"status":"computed","algorithm":"sha256","value":"`+strings.Repeat("ab", 32)+`","method":"SHA-256 of vmlinuz"}}`)
	identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(extra ...string) (int, string, string) {
		return commands.run(append(append([]string{"verify", dir}, identity...), extra...)...)
	}

	// Without the evidence options the command verifies the build chain only.
	code, stdout, stderr := verify()
	if code != 0 || strings.Contains(stdout, "runtime:") || strings.Contains(stdout, "vendor-chain") {
		t.Fatalf("verify without evidence returned %d: %s%s", code, stdout, stderr)
	}

	result := filepath.Join(commands.root, "verdict.json")
	code, stdout, stderr = verify("--evidence", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", fixture.root, "--result", result)
	if code != 0 {
		t.Fatalf("verify with evidence returned %d: %s%s", code, stdout, stderr)
	}
	buildChain := strings.Index(stdout, "Verified "+dir+" with cosign")
	runtime := strings.Index(stdout, "vendor-chain: pass")
	if buildChain < 0 || runtime < buildChain {
		t.Fatalf("the runtime links did not follow the build chain:\n%s", stdout)
	}
	for _, want := range []string{
		"report-signature: pass", "freshness: pass", "appraisal-policy: pass", "measurements: pass (1 of 2 measurements compared, all match)",
		"measurement kernel_sha256: not-compared (not a value that the evidence reports)",
		"measurement LAUNCH_DIGEST: match (expected " + digest + ", reported " + digest + ")",
		"transparency SHA256SUMS.sigstore.json: index 11 in log.example/fixture",
		"transparency provenance.sigstore.json: index 12 in log.example/fixture",
		"runtime: pass (NOT rooted in hardware: emulation)",
		"Verified sev-snp evidence against " + dir,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify output does not contain %q:\n%s", want, stdout)
		}
	}
	data, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	var verdict attest.Verdict
	if err := json.Unmarshal(data, &verdict); err != nil {
		t.Fatal(err)
	}
	if verdict.Target != "sev-snp" || verdict.TEE != "sev-snp" || verdict.Result != "pass" || verdict.Rooted != attest.RootedEmulation || verdict.Scope != attest.ScopeImage {
		t.Fatalf("verdict = %#v", verdict)
	}
	if len(verdict.Transparency) != 2 || verdict.Transparency[0].Bundle != signing.BundleFilename || verdict.Transparency[0].Index != 11 ||
		verdict.Transparency[1].Bundle != provenance.BundleFilename || verdict.Transparency[1].TreeSize != 40 || verdict.Transparency[1].RootHash != hex.EncodeToString([]byte("root-12")) {
		t.Fatalf("transparency = %#v", verdict.Transparency)
	}
	if !bytes.Contains(data, []byte(`"anchors": []`)) {
		t.Fatalf("verdict has no empty anchors list:\n%s", data)
	}

	// A console log is accepted in place of the evidence document, and the
	// bound key hash can be required.
	framed, err := attest.EncodeConsole(fixture.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	console := filepath.Join(commands.root, "console.log")
	if err := os.WriteFile(console, append([]byte("boot messages\n"), framed...), 0644); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := verify("--evidence", console, "--nonce", fixture.nonce, "--key-hash", fixture.keyHash, "--emulation-root", fixture.root); code != 0 || !strings.Contains(stdout, "key-binding: pass") {
		t.Fatalf("verify with a console log returned %d: %s%s", code, stdout, stderr)
	}

	modified := fixture.Evidence
	modified.Report = append([]byte(nil), fixture.Evidence.Report...)
	modified.Report[0x90] ^= 0x01
	modifiedPath := filepath.Join(commands.root, "modified.json")
	if err := attest.WriteEvidence(modifiedPath, modified); err != nil {
		t.Fatal(err)
	}
	otherBuild := filepath.Join(commands.root, "out", "other-build")
	writeSignedOutput(t, otherBuild, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"`+strings.Repeat("00", 48)+`","method":"fixture"}}`)
	notComputed := filepath.Join(commands.root, "out", "not-computed")
	writeSignedOutput(t, notComputed, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"not-computed","reason":"fixture"},"note":{"status":"not-computed","reason":"fixture"},`+
		`"kernel_sha256":{"status":"computed","algorithm":"sha256","value":"`+strings.Repeat("ab", 32)+`","method":"SHA-256 of vmlinuz"}}`)
	otherTarget := filepath.Join(commands.root, "out", "tdx")
	writeSignedOutput(t, otherTarget, "tdx", "tdx", `{"MRTD":{"status":"computed","algorithm":"sha384","value":"`+digest+`","method":"fixture"}}`)

	evidence := []string{"--evidence", fixture.evidence, "--nonce", fixture.nonce}
	for name, item := range map[string]struct {
		dir  string
		args []string
		want string
	}{
		"no emulation root":       {dir, append(evidence, "--collateral", fixture.collateral), "vendor-chain: fail"},
		"replayed evidence":       {dir, []string{"--evidence", fixture.evidence, "--nonce", strings.Repeat("00", 32), "--emulation-root", fixture.root}, "freshness: fail"},
		"modified report":         {dir, []string{"--evidence", modifiedPath, "--nonce", fixture.nonce, "--emulation-root", fixture.root}, "report-signature: fail"},
		"another key hash":        {dir, append(evidence, "--emulation-root", fixture.root, "--key-hash", strings.Repeat("00", 32)), "key-binding: fail"},
		"TCB below the minimum":   {dir, append(evidence, "--emulation-root", fixture.root, "--min-tcb", "0x0b04000000000302"), "appraisal-policy: fail"},
		"another build":           {otherBuild, append(evidence, "--emulation-root", fixture.root), "measurement LAUNCH_DIGEST: mismatch"},
		"reference for computed":  {dir, append(evidence, "--emulation-root", fixture.root, "--reference", "LAUNCH_DIGEST="+digest), "may only replace a not-computed measurement"},
		"reference for a digest":  {notComputed, append(evidence, "--emulation-root", fixture.root, "--reference", "note=00"), "not a value that the evidence reports"},
		"nothing to compare":      {notComputed, append(evidence, "--emulation-root", fixture.root), "no measurements were compared"},
		"evidence of another TEE": {otherTarget, append(evidence, "--emulation-root", fixture.root), "target tdx expects tdx evidence, got sev-snp"},
	} {
		code, stdout, stderr := commands.run(append(append([]string{"verify", item.dir}, identity...), item.args...)...)
		if code != 1 || !strings.Contains(stdout, item.want) || !strings.Contains(stdout, "runtime: fail") || !strings.Contains(stderr, "runtime verification failed") {
			t.Errorf("%s returned %d:\n%s%s", name, code, stdout, stderr)
		}
		if strings.Contains(stdout, "Verified sev-snp evidence") {
			t.Errorf("%s printed a success line:\n%s", name, stdout)
		}
	}

	// A value that the build did not compute is compared only with a reference.
	if code, stdout, stderr := commands.run(append(append([]string{"verify", notComputed}, identity...), append(evidence, "--emulation-root", fixture.root, "--reference", "LAUNCH_DIGEST="+digest)...)...); code != 0 || !strings.Contains(stdout, "measurement LAUNCH_DIGEST: match") {
		t.Fatalf("verify with a reference returned %d: %s%s", code, stdout, stderr)
	}

	before := len(commands.cosignCommands(t))
	for name, args := range map[string][]string{
		"nonce without evidence": {"--nonce", fixture.nonce},
		"root without evidence":  {"--emulation-root", fixture.root},
		"evidence without nonce": {"--evidence", fixture.evidence},
		"bad nonce":              {"--evidence", fixture.evidence, "--nonce", "abc"},
		"bad key hash":           {"--evidence", fixture.evidence, "--nonce", fixture.nonce, "--key-hash", "0102"},
		"bad reference":          {"--evidence", fixture.evidence, "--nonce", fixture.nonce, "--reference", "LAUNCH_DIGEST"},
		"missing root":           {"--evidence", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", filepath.Join(commands.root, "missing.pem")},
	} {
		if code, _, stderr := verify(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if after := len(commands.cosignCommands(t)); after != before {
		t.Fatalf("usage errors ran cosign %d times", after-before)
	}

	// A broken build chain stops the command before the runtime links.
	if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), []byte("modified"), 0644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = verify("--evidence", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", fixture.root)
	if code != 1 || !strings.Contains(stderr, "digest mismatch") || strings.Contains(stdout, "vendor-chain") {
		t.Fatalf("verify of a modified output returned %d: %s%s", code, stdout, stderr)
	}
}

func TestUsageListsTheAttestCommandAndRuntimeOptions(t *testing.T) {
	var usage bytes.Buffer
	printUsage(&usage)
	for _, want := range []string{"attest <evidence|request|inspect>", "--evidence FILE --service NAME --nonce HEX", "--emulation-root FILE", "--reference NAME=HEX", "--result FILE"} {
		if !strings.Contains(usage.String(), want) {
			t.Errorf("usage does not contain %q:\n%s", want, usage.String())
		}
	}
	code, stdout, _ := runCLI("attest", "--help")
	if code != 0 || !strings.Contains(stdout, "teesta attest <evidence|request|inspect>") {
		t.Fatalf("attest --help returned %d: %s", code, stdout)
	}
}

func TestCCAEvidenceIsAppraisedUnderASuppliedPlatformKeyOnly(t *testing.T) {
	commands := newCommandFixture(t)
	fixture := ccatest.New(t, ccatest.Options{RealmProfile: ccatest.RealmProfileV2})
	nonce := hex.EncodeToString(fixture.Request.Nonce)
	rim := hex.EncodeToString(fixture.RIM)
	evidencePath := filepath.Join(commands.root, "cca-evidence.json")
	keyPath := filepath.Join(commands.root, "platform.pub")
	if err := attest.WriteEvidence(evidencePath, fixture.Evidence); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, fixture.PlatformKey, 0644); err != nil {
		t.Fatal(err)
	}

	// The realm tool collects through the injected TSM report interface.
	previous := selectCollector
	selectCollector = func(string) (attest.Collector, error) { return cca.NewCollectorWithProvider(fixture.Provider), nil }
	t.Cleanup(func() { selectCollector = previous })
	disk := filepath.Join(commands.root, "request.img")
	if err := attest.WriteRequestDisk(disk, fixture.Request); err != nil {
		t.Fatal(err)
	}
	collected := filepath.Join(commands.root, "collected.json")
	if code, stdout, stderr := runCLI("attest", "evidence", "--request", disk, "--out", collected); code != 0 || !strings.Contains(stderr, "Collecting cca evidence") {
		t.Fatalf("attest evidence returned %d: %s%s", code, stdout, stderr)
	}

	code, stdout, stderr := runCLI("attest", "inspect", collected, "--nonce", nonce, "--emulation-root", keyPath)
	if code != 0 {
		t.Fatalf("inspect returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"vendor-chain: pass", "report-signature: pass", "freshness: pass", "appraisal-policy: pass",
		"measurement RIM: not-compared (reported " + rim + ")",
		"platform: pass (NOT rooted in hardware: emulation); image: not checked",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("inspect output does not contain %q:\n%s", want, stdout)
		}
	}
	// No Arm root is pinned: without a platform key the token is not trusted.
	code, stdout, _ = runCLI("attest", "inspect", evidencePath, "--nonce", nonce)
	if code != 1 || !strings.Contains(stdout, "vendor-chain: fail") || !strings.Contains(stdout, "--emulation-root FILE") || !strings.Contains(stdout, "no trusted signature") {
		t.Fatalf("inspect without a platform key returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := runCLI("attest", "inspect", evidencePath, "--emulation-root", keyPath, "--min-tcb", "0x0a04000000000302"); code != 1 || !strings.Contains(stdout, "appraisal-policy: fail") {
		t.Fatalf("inspect with a minimum TCB returned %d:\n%s", code, stdout)
	}

	// cca-emu records RIM as not computed: it is compared only with a reference.
	dir := filepath.Join(commands.root, "out", "cca-emu")
	writeSignedOutput(t, dir, "cca-emu", "cca", `{"RIM":{"status":"not-computed","reason":"the realm initial measurement is not calculated offline"}}`)
	identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(extra ...string) (int, string, string) {
		return commands.run(append(append([]string{"verify", dir, "--evidence", evidencePath, "--nonce", nonce, "--emulation-root", keyPath}, identity...), extra...)...)
	}
	if code, stdout, stderr := verify("--reference", "RIM="+rim); code != 0 || !strings.Contains(stdout, "measurement RIM: match") || !strings.Contains(stdout, "runtime: pass (NOT rooted in hardware: emulation)") {
		t.Fatalf("verify with a RIM reference returned %d:\n%s%s", code, stdout, stderr)
	}
	if code, stdout, _ := verify(); code != 1 || !strings.Contains(stdout, "no measurements were compared") {
		t.Fatalf("verify without a reference returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := verify("--reference", "RIM="+strings.Repeat("00", 32)); code != 1 || !strings.Contains(stdout, "measurement RIM: mismatch") {
		t.Fatalf("verify with another reference returned %d:\n%s", code, stdout)
	}
	// CCA evidence is not accepted for a target of another TEE.
	sev := filepath.Join(commands.root, "out", "sev-snp")
	writeSignedOutput(t, sev, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"`+strings.Repeat("ab", 48)+`","method":"fixture"}}`)
	if code, stdout, _ := commands.run(append([]string{"verify", sev, "--evidence", evidencePath, "--nonce", nonce, "--emulation-root", keyPath}, identity...)...); code != 1 || !strings.Contains(stdout, "target sev-snp expects sev-snp evidence, got cca") {
		t.Fatalf("CCA evidence against a sev-snp output returned %d:\n%s", code, stdout)
	}
}

// pipeVsock replaces the vsock sockets of the CLI with an in-process
// connection: what `attest evidence --vsock` dials is what `attest request
// --serve-vsock` accepts. It returns the address that was dialled.
type pipeAcceptor struct {
	connections chan io.ReadWriteCloser
}

func (acceptor pipeAcceptor) Accept(ctx context.Context) (io.ReadWriteCloser, uint32, error) {
	select {
	case connection := <-acceptor.connections:
		return connection, 16, nil
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
}

func (pipeAcceptor) Close() error { return nil }

func pipeVsock(t *testing.T) *[2]uint32 {
	t.Helper()
	acceptor := pipeAcceptor{connections: make(chan io.ReadWriteCloser, 1)}
	dialled := &[2]uint32{}
	previousDial, previousListen := dialVsock, listenVsock
	dialVsock = func(_ context.Context, cid, port uint32) (io.ReadWriteCloser, error) {
		guest, launcher := net.Pipe()
		dialled[0], dialled[1] = cid, port
		acceptor.connections <- launcher
		return guest, nil
	}
	listenVsock = func(uint32) (vsockAcceptor, error) { return acceptor, nil }
	t.Cleanup(func() { dialVsock, listenVsock = previousDial, previousListen })
	return dialled
}

func TestAttestEvidenceOverVsockAnswersAServedRequest(t *testing.T) {
	fixture := newAttestFixture(t, sevsnptest.Options{})
	var selected []string
	previous := selectCollector
	selectCollector = func(tee string) (attest.Collector, error) {
		selected = append(selected, tee)
		return sevsnp.NewCollectorWithProvider(fixture.Provider), nil
	}
	t.Cleanup(func() { selectCollector = previous })
	dialled := pipeVsock(t)
	userData := filepath.Join(fixture.dir, "user-data")
	if err := os.WriteFile(userData, fixture.Request.UserData, 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(fixture.dir, "from-guest.json")

	type result struct {
		code           int
		stdout, stderr string
	}
	served := make(chan result, 1)
	go func() {
		code, stdout, stderr := runCLI("attest", "request", "--nonce", fixture.nonce, "--key-hash", fixture.keyHash, "--user-data", userData,
			"--tee", "sev-snp", "--serve-vsock", "9100", "--timeout", "30s", "--out", out)
		served <- result{code, stdout, stderr}
	}()
	code, stdout, stderr := runCLI("attest", "evidence", "--vsock", "3:9100", "--wait", "5s")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "Sent sev-snp evidence to vsock 3:9100") {
		t.Fatalf("attest evidence --vsock returned %d: %q %q", code, stdout, stderr)
	}
	parent := <-served
	if parent.code != 0 || !strings.Contains(parent.stdout, "Wrote sev-snp evidence of the guest with CID 16 to "+out) ||
		!strings.Contains(parent.stderr, "Waiting on vsock port 9100") {
		t.Fatalf("attest request --serve-vsock returned %d: %q %q", parent.code, parent.stdout, parent.stderr)
	}
	if *dialled != [2]uint32{3, 9100} {
		t.Fatalf("dialled %v", *dialled)
	}
	// The request named the TEE, so that collector was asked for.
	if len(selected) != 1 || selected[0] != "sev-snp" {
		t.Fatalf("collectors selected: %q", selected)
	}
	if code, stdout, stderr := runCLI("attest", "inspect", out, "--nonce", fixture.nonce, "--key-hash", fixture.keyHash, "--emulation-root", fixture.root); code != 0 {
		t.Fatalf("inspect of the evidence from the guest returned %d: %s%s", code, stdout, stderr)
	}

	// A guest that cannot collect says why, and the launcher reports it.
	selectCollector = func(string) (attest.Collector, error) { return nil, errors.New("no TEE interface is usable: stand-in") }
	go func() {
		code, stdout, stderr := runCLI("attest", "request", "--nonce", fixture.nonce, "--serve-vsock", "9100", "--out", out+".none")
		served <- result{code, stdout, stderr}
	}()
	if code, _, stderr := runCLI("attest", "evidence", "--vsock", "3:9100"); code != 1 || !strings.Contains(stderr, "no TEE interface is usable: stand-in") {
		t.Fatalf("guest without a TEE returned %d: %s", code, stderr)
	}
	parent = <-served
	if parent.code != 1 || !strings.Contains(parent.stderr, "the guest produced no evidence: no TEE interface is usable: stand-in") {
		t.Fatalf("launcher of a guest without a TEE returned %d: %q", parent.code, parent.stderr)
	}
	if _, err := os.Stat(out + ".none"); err == nil {
		t.Fatal("an evidence file was written without evidence")
	}

	// A conflicting --tee of the guest is refused and reported to both sides.
	selectCollector = func(string) (attest.Collector, error) { return sevsnp.NewCollectorWithProvider(fixture.Provider), nil }
	go func() {
		code, stdout, stderr := runCLI("attest", "request", "--nonce", fixture.nonce, "--tee", "nitro", "--serve-vsock", "9100", "--out", out+".none")
		served <- result{code, stdout, stderr}
	}()
	if code, _, stderr := runCLI("attest", "evidence", "--vsock", "3:9100", "--tee", "sev-snp"); code != 1 || !strings.Contains(stderr, "--tee sev-snp differs from the TEE of the request, nitro") {
		t.Fatalf("conflicting --tee returned %d: %s", code, stderr)
	}
	if parent = <-served; parent.code != 1 {
		t.Fatalf("launcher after a conflicting --tee returned %d", parent.code)
	}

	// No guest connects.
	code, _, stderr = runCLI("attest", "request", "--nonce", fixture.nonce, "--serve-vsock", "9100", "--timeout", "100ms", "--out", out+".none")
	if code != 1 || !strings.Contains(stderr, "no guest connected to vsock port 9100 within 100ms") {
		t.Fatalf("launcher without a guest returned %d: %s", code, stderr)
	}
}

func TestAttestVsockAndTEEUsage(t *testing.T) {
	nonce := strings.Repeat("ab", 32)
	disk := filepath.Join(t.TempDir(), "request.img")
	for name, args := range map[string][]string{
		"nonce and vsock":          {"attest", "evidence", "--nonce", nonce, "--vsock", "3:9100"},
		"request and vsock":        {"attest", "evidence", "--request", "auto", "--vsock", "3:9100"},
		"vsock and out":            {"attest", "evidence", "--vsock", "3:9100", "--out", disk},
		"vsock and user data":      {"attest", "evidence", "--vsock", "3:9100", "--user-data", disk},
		"vsock without a port":     {"attest", "evidence", "--vsock", "3"},
		"vsock with a bad CID":     {"attest", "evidence", "--vsock", "parent:9100"},
		"vsock with port zero":     {"attest", "evidence", "--vsock", "3:0"},
		"bad TEE name":             {"attest", "evidence", "--nonce", nonce, "--tee", "SEV SNP"},
		"wait without a source":    {"attest", "evidence", "--nonce", nonce, "--wait", "5s"},
		"bad serve port":           {"attest", "request", "--nonce", nonce, "--serve-vsock", "port", "--out", disk},
		"zero timeout":             {"attest", "request", "--nonce", nonce, "--serve-vsock", "9100", "--timeout", "0s", "--out", disk},
		"bad TEE in a request":     {"attest", "request", "--nonce", nonce, "--tee", "../x", "--out", disk},
		"unknown TEE":              {"attest", "evidence", "--nonce", nonce, "--tee", "sevsnp"},
		"unknown TEE in a request": {"attest", "request", "--nonce", nonce, "--tee", "sgx", "--out", disk},
		"unsigned and a root":      {"attest", "inspect", disk, "--allow-unsigned", "--emulation-root", disk},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}

	// A request disk carries the TEE, and the guest tool asks for that collector.
	if code, _, stderr := runCLI("attest", "request", "--nonce", nonce, "--tee", "sev-snp", "--out", disk); code != 0 {
		t.Fatalf("attest request --tee returned %d: %s", code, stderr)
	}
	request, err := attest.ReadRequest(disk)
	if err != nil || request.TEE != "sev-snp" {
		t.Fatalf("request = %#v, %v", request, err)
	}
	var selected string
	previous := selectCollector
	selectCollector = func(tee string) (attest.Collector, error) {
		selected = tee
		return nil, errors.New("stand-in")
	}
	t.Cleanup(func() { selectCollector = previous })
	if code, _, _ := runCLI("attest", "evidence", "--request", disk); code != 1 || selected != "sev-snp" {
		t.Fatalf("the collector of the request was not selected: %d, %q", code, selected)
	}
	if code, _, stderr := runCLI("attest", "evidence", "--request", disk, "--tee", "cca"); code != 1 || !strings.Contains(stderr, "--tee cca differs from the TEE of the request, sev-snp") {
		t.Fatalf("conflicting --tee returned %d: %s", code, stderr)
	}
	if code, _, _ := runCLI("attest", "evidence", "--nonce", nonce, "--tee", "cca"); code != 1 || selected != "cca" {
		t.Fatalf("--tee was not passed to the collector selection: %d, %q", code, selected)
	}
	// Without vsock sockets, the real commands say so.
	if !attest.VsockAvailable() {
		selectCollector = previous
		if code, _, stderr := runCLI("attest", "evidence", "--vsock", "3:9100"); code != 1 || !strings.Contains(stderr, "no vsock sockets") {
			t.Errorf("attest evidence --vsock without vsock returned %d: %s", code, stderr)
		}
		if code, _, stderr := runCLI("attest", "request", "--nonce", nonce, "--serve-vsock", "9100", "--out", disk+".none"); code != 1 || !strings.Contains(stderr, "no vsock sockets") {
			t.Errorf("attest request --serve-vsock without vsock returned %d: %s", code, stderr)
		}
	}
}
