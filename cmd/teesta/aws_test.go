package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/nitro"
	"github.com/shore-technologies/teesta/internal/attest/nitro/nitrotest"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm/nitrotpmtest"
)

// writeEvidenceFiles writes the evidence and the root of its chain, and
// returns their paths.
func writeEvidenceFiles(t *testing.T, dir, name string, evidence attest.Evidence, root []byte) (string, string) {
	t.Helper()
	evidencePath := filepath.Join(dir, name+".json")
	rootPath := filepath.Join(dir, name+"-root.pem")
	if err := attest.WriteEvidence(evidencePath, evidence); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, root, 0644); err != nil {
		t.Fatal(err)
	}
	return evidencePath, rootPath
}

func computedPCRs(registers map[string]string, names ...string) string {
	entries := make([]string, 0, len(names))
	for _, name := range names {
		entries = append(entries, `"`+name+`":{"status":"computed","algorithm":"sha384","value":"`+registers[name[strings.LastIndex(name, ".")+1:]]+`","method":"fixture"}`)
	}
	return "{" + strings.Join(entries, ",") + "}"
}

func TestVerifyComparesAnEnclaveDocumentWithTheSignedPCRs(t *testing.T) {
	commands := newCommandFixture(t)
	fixture := nitrotest.New(t, nitrotest.Options{})
	nonce := hex.EncodeToString(fixture.Request.Nonce)
	keyHash := hex.EncodeToString(fixture.Request.KeyHash)
	evidence, root := writeEvidenceFiles(t, commands.root, "enclave", fixture.Evidence, fixture.Root)
	dir := filepath.Join(commands.root, "out", "nitro")
	writeSignedOutput(t, dir, "nitro", "nitro", computedPCRs(fixture.PCRs, "PCR0", "PCR1", "PCR2"))
	identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(output string, extra ...string) (int, string, string) {
		return commands.run(append(append([]string{"verify", output}, identity...), extra...)...)
	}

	code, stdout, stderr := verify(dir, "--evidence", evidence, "--nonce", nonce, "--key-hash", keyHash, "--emulation-root", root)
	if code != 0 {
		t.Fatalf("verify of an enclave document returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"vendor-chain: pass", "report-signature: pass", "freshness: pass", "appraisal-policy: pass", "key-binding: pass",
		"measurement PCR0: match", "measurement PCR1: match", "measurement PCR2: match",
		"measurements: pass (3 of 3 measurements compared, all match)",
		"runtime: pass (NOT rooted in hardware: emulation)", "Verified nitro evidence against " + dir,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output does not contain %q:\n%s", want, stdout)
		}
	}

	// The fixture chain is not AWS's: without the emulation root the document
	// is checked against the pinned root.
	if code, stdout, _ := verify(dir, "--evidence", evidence, "--nonce", nonce); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") || !strings.Contains(stdout, "runtime: fail (NOT rooted in hardware") {
		t.Fatalf("a fixture chain passed against the AWS root: %d\n%s", code, stdout)
	}
	if code, stdout, _ := verify(dir, "--evidence", evidence, "--nonce", strings.Repeat("00", 32), "--emulation-root", root); code != 1 || !strings.Contains(stdout, "freshness: fail") {
		t.Fatalf("a replayed enclave document returned %d:\n%s", code, stdout)
	}
	other := filepath.Join(commands.root, "out", "other-nitro")
	changed := map[string]string{"PCR0": strings.Repeat("ab", 48), "PCR1": fixture.PCRs["PCR1"], "PCR2": fixture.PCRs["PCR2"]}
	writeSignedOutput(t, other, "nitro", "nitro", computedPCRs(changed, "PCR0", "PCR1", "PCR2"))
	if code, stdout, _ := verify(other, "--evidence", evidence, "--nonce", nonce, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "measurement PCR0: mismatch") {
		t.Fatalf("an enclave document of another build returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := verify(dir, "--evidence", evidence, "--nonce", nonce, "--emulation-root", root, "--min-tcb", "0x0000000000000001"); code != 1 || !strings.Contains(stdout, "appraisal-policy: fail") {
		t.Fatalf("--min-tcb for an enclave document returned %d:\n%s", code, stdout)
	}

	// An enclave in debug mode reports zeros in PCR0 to PCR2: its document is
	// rejected by the policy, also against a build whose PCRs it cannot match.
	debug := nitrotest.New(t, nitrotest.Options{Debug: true, Chain: fixture.Chain})
	debugEvidence, _ := writeEvidenceFiles(t, commands.root, "enclave-debug", debug.Evidence, debug.Root)
	code, stdout, _ = verify(dir, "--evidence", debugEvidence, "--nonce", nonce, "--emulation-root", root)
	if code != 1 || !strings.Contains(stdout, "appraisal-policy: fail") || strings.Contains(stdout, "measurement PCR0") {
		t.Fatalf("a debug-mode document returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := runCLI("attest", "inspect", debugEvidence, "--nonce", nonce, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "appraisal-policy: fail") || !strings.Contains(stdout, "platform: fail") {
		t.Fatalf("inspect of a debug-mode document returned %d:\n%s", code, stdout)
	}

	// The document of an emulator that does not sign: refused, unless the
	// verifier accepts unsigned evidence, and then rooted in nothing.
	unsigned := nitrotest.New(t, nitrotest.Options{Unsigned: true})
	unsignedEvidence, _ := writeEvidenceFiles(t, commands.root, "enclave-unsigned", unsigned.Evidence, unsigned.Root)
	if code, stdout, _ := verify(dir, "--evidence", unsignedEvidence, "--nonce", nonce); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") {
		t.Fatalf("an unsigned document returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := verify(dir, "--evidence", unsignedEvidence, "--nonce", nonce, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") {
		t.Fatalf("an unsigned document under an emulation root returned %d:\n%s", code, stdout)
	}
	code, stdout, stderr = verify(dir, "--evidence", unsignedEvidence, "--nonce", nonce, "--allow-unsigned")
	if code != 0 || !strings.Contains(stdout, "vendor-chain: not-checked") || !strings.Contains(stdout, "report-signature: not-checked") ||
		!strings.Contains(stdout, "measurement PCR0: match") || !strings.Contains(stdout, "runtime: pass (NOT rooted in hardware: no trusted signature)") {
		t.Fatalf("an unsigned document with --allow-unsigned returned %d:\n%s%s", code, stdout, stderr)
	}
	// --allow-unsigned does not excuse a signed document with a chain that
	// the verifier does not trust.
	if code, stdout, _ := verify(dir, "--evidence", evidence, "--nonce", nonce, "--allow-unsigned"); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") {
		t.Fatalf("a signed document of an untrusted chain passed with --allow-unsigned: %d\n%s", code, stdout)
	}

	// An enclave document is not the evidence of another target.
	sev := filepath.Join(commands.root, "out", "sev-snp")
	writeSignedOutput(t, sev, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"`+strings.Repeat("11", 48)+`","method":"fixture"}}`)
	if code, stdout, _ := verify(sev, "--evidence", evidence, "--nonce", nonce, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "target sev-snp expects sev-snp evidence, got nitro") {
		t.Fatalf("an enclave document for a sev-snp build returned %d:\n%s", code, stdout)
	}

	code, stdout, _ = runCLI("attest", "inspect", evidence, "--nonce", nonce, "--emulation-root", root)
	if code != 0 || !strings.Contains(stdout, "measurement PCR0: not-compared (reported "+fixture.PCRs["PCR0"]+")") || !strings.Contains(stdout, "image: not checked") {
		t.Fatalf("inspect of an enclave document returned %d:\n%s", code, stdout)
	}
}

func TestVerifyComparesANitroTPMDocumentWithTheMeasurementsOfItsService(t *testing.T) {
	commands := newCommandFixture(t)
	fixture := nitrotpmtest.New(t, nitrotpmtest.Options{})
	nonce := hex.EncodeToString(fixture.Request.Nonce)
	evidence, root := writeEvidenceFiles(t, commands.root, "instance", fixture.Evidence, fixture.Root)
	services := `{"version":1,"disk":"disk.raw","uki":"guest.efi","services":{
 "aws-ec2":{"evidence":"nitrotpm","imageLink":"measured","measurements":["aws-ec2.PCR4","aws-ec2.PCR12"],"dependsOn":["AWS Nitro"]},
 "aws-snp":{"evidence":"sev-snp","imageLink":"none","measurements":["aws-snp.MEASUREMENT"],"dependsOn":["AMD","AWS firmware"]},
 "azure-snp":{"evidence":"azure-vtpm","imageLink":"via-vtpm","measurements":["azure-snp.PCR11"],"dependsOn":["AMD","Microsoft paravisor"]}}}`
	others := `,"aws-snp.MEASUREMENT":{"status":"not-computed","reason":"the firmware of AWS"},"azure-snp.PCR11":{"status":"computed","algorithm":"sha256","value":"` + strings.Repeat("22", 32) + `","method":"fixture"}}`
	measurements := strings.TrimSuffix(computedPCRs(fixture.PCRs, "aws-ec2.PCR4", "aws-ec2.PCR12"), "}") + others
	dir := filepath.Join(commands.root, "out", "cvm")
	writeSignedOutputWithFiles(t, dir, "cvm", "cvm", measurements, map[string]string{attest.ServicesFilename: services})
	identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(output string, extra ...string) (int, string, string) {
		return commands.run(append(append([]string{"verify", output, "--evidence", evidence, "--nonce", nonce}, identity...), extra...)...)
	}

	code, stdout, stderr := verify(dir, "--service", "aws-ec2", "--emulation-root", root)
	if code != 0 {
		t.Fatalf("verify --service aws-ec2 returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"service: aws-ec2 (image link: measured)", "vendor-chain: pass", "report-signature: pass", "freshness: pass",
		"measurement aws-ec2.PCR4: match", "measurement aws-ec2.PCR12: match", "measurements: pass (2 of 2 measurements compared, all match)",
		"runtime: pass (NOT rooted in hardware: emulation)", "Verified aws-ec2 evidence against " + dir,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output does not contain %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "azure-snp.PCR11") || strings.Contains(stdout, "aws-snp.MEASUREMENT") {
		t.Errorf("the verdict lists measurements of other services:\n%s", stdout)
	}

	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"pinned AWS root":           {[]string{"--service", "aws-ec2"}, "vendor-chain: fail"},
		"unsigned is no excuse":     {[]string{"--service", "aws-ec2", "--allow-unsigned"}, "vendor-chain: fail"},
		"service of other evidence": {[]string{"--service", "aws-snp", "--emulation-root", root}, "service aws-snp issues sev-snp evidence, got nitrotpm"},
		"service of a vTPM":         {[]string{"--service", "azure-snp", "--emulation-root", root}, "service azure-snp issues azure-vtpm evidence, got nitrotpm"},
	} {
		if code, stdout, stderr := verify(dir, item.args...); code != 1 || !strings.Contains(stdout, item.want) || !strings.Contains(stdout, "runtime: fail") {
			t.Errorf("%s returned %d:\n%s%s", name, code, stdout, stderr)
		}
	}

	// An instance that booted another image reports other registers.
	changed := map[string]string{"PCR4": strings.Repeat("cd", 48), "PCR12": fixture.PCRs["PCR12"]}
	other := filepath.Join(commands.root, "out", "other-cvm")
	writeSignedOutputWithFiles(t, other, "cvm", "cvm", strings.TrimSuffix(computedPCRs(changed, "aws-ec2.PCR4", "aws-ec2.PCR12"), "}")+others, map[string]string{attest.ServicesFilename: services})
	if code, stdout, _ := verify(other, "--service", "aws-ec2", "--emulation-root", root); code != 1 || !strings.Contains(stdout, "measurement aws-ec2.PCR4: mismatch") || !strings.Contains(stdout, "measurement aws-ec2.PCR12: match") {
		t.Fatalf("a document of an instance of another image returned %d:\n%s", code, stdout)
	}

	// A NitroTPM document is not the evidence of an enclave target.
	enclave := filepath.Join(commands.root, "out", "nitro")
	writeSignedOutput(t, enclave, "nitro", "nitro", computedPCRs(fixture.PCRs, "PCR0", "PCR1", "PCR2"))
	if code, stdout, _ := verify(enclave, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "target nitro expects nitro evidence, got nitrotpm") {
		t.Fatalf("a NitroTPM document for an enclave build returned %d:\n%s", code, stdout)
	}

	code, stdout, _ = runCLI("attest", "inspect", evidence, "--nonce", nonce, "--emulation-root", root)
	if code != 0 || !strings.Contains(stdout, "measurement PCR4: not-compared (reported "+fixture.PCRs["PCR4"]+")") || !strings.Contains(stdout, "measurement PCR23: not-compared") {
		t.Fatalf("inspect of a NitroTPM document returned %d:\n%s", code, stdout)
	}
}

func TestAttestEvidenceCollectsFromTheAWSInterfaces(t *testing.T) {
	enclave := nitrotest.New(t, nitrotest.Options{})
	instance := nitrotpmtest.New(t, nitrotpmtest.Options{})
	previous := selectCollector
	t.Cleanup(func() { selectCollector = previous })
	var selected []string
	selectCollector = func(tee string) (attest.Collector, error) {
		selected = append(selected, tee)
		if tee == "nitrotpm" {
			return nitrotpm.NewCollectorWithTransport(instance.TPM.Open), nil
		}
		return nitro.NewCollectorWithDevice(enclave.Device), nil
	}
	dir := t.TempDir()
	nonce := strings.Repeat("9c", 32)
	keyHash := strings.Repeat("5e", 32)

	for tee, root := range map[string][]byte{"nitro": enclave.Root, "nitrotpm": instance.Root} {
		out := filepath.Join(dir, tee+".json")
		rootPath := filepath.Join(dir, tee+"-root.pem")
		if err := os.WriteFile(rootPath, root, 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLI("attest", "evidence", "--nonce", nonce, "--key-hash", keyHash, "--tee", tee, "--out", out)
		if code != 0 || !strings.Contains(stderr, "Collecting "+tee+" evidence") {
			t.Fatalf("attest evidence --tee %s returned %d: %s%s", tee, code, stdout, stderr)
		}
		code, stdout, stderr = runCLI("attest", "inspect", out, "--nonce", nonce, "--key-hash", keyHash, "--emulation-root", rootPath)
		if code != 0 || !strings.Contains(stdout, "key-binding: pass") || !strings.Contains(stdout, "freshness: pass") {
			t.Fatalf("inspect of collected %s evidence returned %d:\n%s%s", tee, code, stdout, stderr)
		}
		if code, stdout, _ := runCLI("attest", "inspect", out, "--nonce", nonce, "--key-hash", strings.Repeat("00", 32), "--emulation-root", rootPath); code != 1 || !strings.Contains(stdout, "key-binding: fail") {
			t.Fatalf("collected %s evidence passed for another key hash: %d\n%s", tee, code, stdout)
		}
	}
	if len(selected) != 2 {
		t.Fatalf("collectors selected: %q", selected)
	}
	// The request path of the instance leaves no index behind in its TPM.
	if leaked := instance.TPM.Leaked(); len(leaked) != 0 {
		t.Fatalf("the collection left NV indexes behind: %v", leaked)
	}
	if violations := instance.TPM.Violations(); len(violations) != 0 {
		t.Fatalf("the collection sent malformed commands: %v", violations)
	}
}
