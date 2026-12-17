package main

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/azurevtpm"
	"github.com/shore-technologies/teesta/internal/attest/azurevtpm/azurevtpmtest"
)

// azureServices is services.json of an output with the two Azure services,
// and azureMeasurements what a build records for them with the given PCR 11.
const azureServices = `{"version":1,"disk":"disk.raw","uki":"guest.efi","services":{
 "azure-snp":{"evidence":"azure-vtpm","hardware":"sev-snp","imageLink":"via-vtpm","measurements":["azure-snp.PCR11","azure-snp.PARAVISOR"],"dependsOn":["AMD","Microsoft paravisor"]},
 "azure-tdx":{"evidence":"azure-vtpm","hardware":"tdx","imageLink":"via-vtpm","measurements":["azure-tdx.PCR11","azure-tdx.PARAVISOR"],"dependsOn":["Intel","Microsoft paravisor"]}}}`

func azureMeasurements(pcr11 string) string {
	entries := make([]string, 0, 4)
	for _, service := range []string{"azure-snp", "azure-tdx"} {
		entries = append(entries,
			`"`+service+`.PCR11":{"status":"computed","algorithm":"sha256","value":"`+pcr11+`","method":"fixture"}`,
			`"`+service+`.PARAVISOR":{"status":"not-computed","reason":"the build has no reference value for the paravisor"}`)
	}
	return "{" + strings.Join(entries, ",") + "}"
}

func TestVerifyComparesAzureEvidenceWithThePCRThatItsVirtualTPMQuotes(t *testing.T) {
	for hardware, service := range map[string]string{"sev-snp": "azure-snp", "tdx": "azure-tdx"} {
		t.Run(service, func(t *testing.T) {
			commands := newCommandFixture(t)
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			nonce := hex.EncodeToString(fixture.Request.Nonce)
			evidence, root := writeEvidenceFiles(t, commands.root, "azure", fixture.Evidence, fixture.Root)
			dir := filepath.Join(commands.root, "out", "cvm")
			writeSignedOutputWithFiles(t, dir, "cvm", "cvm", azureMeasurements(fixture.PCRs["PCR11"]), map[string]string{attest.ServicesFilename: azureServices})
			identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
			verify := func(output string, extra ...string) (int, string, string) {
				return commands.run(append(append([]string{"verify", output, "--evidence", evidence, "--nonce", nonce}, identity...), extra...)...)
			}

			code, stdout, stderr := verify(dir, "--service", service, "--emulation-root", root)
			if code != 0 {
				t.Fatalf("verify --service %s returned %d:\n%s%s", service, code, stdout, stderr)
			}
			for _, want := range []string{
				"service: " + service + " (image link: via-vtpm)", "vendor-chain: pass", "report-signature: pass", "vtpm-binding: pass", "vtpm-quote: pass",
				"freshness: pass", "appraisal-policy: pass",
				// The verdict says that nothing vouches for the code that runs the virtual TPM.
				"paravisor: not-checked", "compared with no reference", fixture.Paravisor,
				"measurement " + service + ".PCR11: match", "measurement " + service + ".PARAVISOR: not-compared",
				"measurements: pass (1 of 2 measurements compared, all match)",
				"runtime: pass (NOT rooted in hardware: emulation)", "Verified " + service + " evidence against " + dir,
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("output does not contain %q:\n%s", want, stdout)
				}
			}

			// With a reference for the paravisor its measurement is compared too.
			code, stdout, stderr = verify(dir, "--service", service, "--emulation-root", root, "--reference", service+".PARAVISOR="+fixture.Paravisor)
			if code != 0 || !strings.Contains(stdout, "measurement "+service+".PARAVISOR: match") || strings.Contains(stdout, "paravisor: not-checked") ||
				!strings.Contains(stdout, "measurements: pass (2 of 2 measurements compared, all match)") {
				t.Fatalf("verify with a reference for the paravisor returned %d:\n%s%s", code, stdout, stderr)
			}
			if code, stdout, _ := verify(dir, "--service", service, "--emulation-root", root, "--reference", service+".PARAVISOR="+strings.Repeat("00", 48)); code != 1 ||
				!strings.Contains(stdout, "measurement "+service+".PARAVISOR: mismatch") || !strings.Contains(stdout, "runtime: fail") {
				t.Fatalf("verify with the measurement of another paravisor returned %d:\n%s", code, stdout)
			}

			// The same virtual TPM evidence is not evidence of the service of
			// the other hardware, although both report the same PCR.
			other := map[string]string{"azure-snp": "azure-tdx", "azure-tdx": "azure-snp"}[service]
			if code, stdout, _ := verify(dir, "--service", other, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "report-format: fail") ||
				!strings.Contains(stdout, "not of "+map[string]string{"sev-snp": "tdx", "tdx": "sev-snp"}[hardware]+" as expected") || strings.Contains(stdout, "measurement ") {
				t.Fatalf("evidence presented for %s returned %d:\n%s", other, code, stdout)
			}
			// The fixture chain is not the vendor's.
			if code, stdout, _ := verify(dir, "--service", service, "--collateral", t.TempDir()); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") ||
				!strings.Contains(stdout, "runtime: fail (NOT rooted in hardware") || strings.Contains(stdout, "measurement ") {
				t.Fatalf("a fixture chain passed against the pinned root: %d\n%s", code, stdout)
			}
			if code, stdout, _ := commands.run(append([]string{"verify", dir, "--evidence", evidence, "--nonce", strings.Repeat("00", 32), "--service", service, "--emulation-root", root}, identity...)...); code != 1 ||
				!strings.Contains(stdout, "freshness: fail") {
				t.Fatalf("replayed evidence returned %d:\n%s", code, stdout)
			}
			// An instance that booted another image extends another value into PCR 11.
			otherImage := filepath.Join(commands.root, "out", "other-cvm")
			writeSignedOutputWithFiles(t, otherImage, "cvm", "cvm", azureMeasurements(strings.Repeat("5a", 32)), map[string]string{attest.ServicesFilename: azureServices})
			if code, stdout, _ := verify(otherImage, "--service", service, "--emulation-root", root); code != 1 || !strings.Contains(stdout, "measurement "+service+".PCR11: mismatch") {
				t.Fatalf("evidence of an instance of another image returned %d:\n%s", code, stdout)
			}

			code, stdout, _ = runCLI("attest", "inspect", evidence, "--nonce", nonce, "--emulation-root", root)
			if code != 0 || !strings.Contains(stdout, "measurement PCR11: not-compared (reported "+fixture.PCRs["PCR11"]+")") ||
				!strings.Contains(stdout, "measurement PARAVISOR: not-compared (reported "+fixture.Paravisor+")") ||
				!strings.Contains(stdout, "paravisor: not-checked") || !strings.Contains(stdout, "image: not checked") {
				t.Fatalf("inspect of Azure evidence returned %d:\n%s", code, stdout)
			}
		})
	}
}

func TestAttestEvidenceCollectsFromTheVirtualTPMOfAzure(t *testing.T) {
	for _, hardware := range []string{"sev-snp", "tdx"} {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			previous := selectCollector
			t.Cleanup(func() { selectCollector = previous })
			var selected []string
			selectCollector = func(tee string) (attest.Collector, error) {
				selected = append(selected, tee)
				return azurevtpm.NewCollectorWith(fixture.TPM.Open, fixture.IMDS), nil
			}
			dir := t.TempDir()
			nonce := strings.Repeat("7b", 32)
			keyHash := strings.Repeat("3d", 32)
			_, root := writeEvidenceFiles(t, dir, "fixture", fixture.Evidence, fixture.Root)
			out := filepath.Join(dir, "collected.json")

			code, stdout, stderr := runCLI("attest", "evidence", "--nonce", nonce, "--key-hash", keyHash, "--tee", "azure-vtpm", "--out", out)
			if code != 0 || !strings.Contains(stderr, "Collecting azure-vtpm evidence") {
				t.Fatalf("attest evidence returned %d: %s%s", code, stdout, stderr)
			}
			if len(selected) != 1 || selected[0] != "azure-vtpm" {
				t.Fatalf("collectors selected: %q", selected)
			}
			code, stdout, stderr = runCLI("attest", "inspect", out, "--nonce", nonce, "--key-hash", keyHash, "--emulation-root", root)
			if code != 0 || !strings.Contains(stdout, "key-binding: pass") || !strings.Contains(stdout, "vtpm-quote: pass") || !strings.Contains(stdout, "freshness: pass") {
				t.Fatalf("inspect of collected evidence returned %d:\n%s%s", code, stdout, stderr)
			}
			if code, stdout, _ := runCLI("attest", "inspect", out, "--nonce", strings.Repeat("00", 32), "--emulation-root", root); code != 1 || !strings.Contains(stdout, "freshness: fail") {
				t.Fatalf("collected evidence passed for another nonce: %d\n%s", code, stdout)
			}
			// The collection reads the TPM and writes nothing to it.
			if writes := fixture.TPM.Writes(); len(writes) != 0 {
				t.Fatalf("the collection wrote to the TPM: %v", writes)
			}
			if violations := fixture.TPM.Violations(); len(violations) != 0 {
				t.Fatalf("the collection sent malformed commands: %v", violations)
			}
			// Only a TD needs the instance metadata service, for its quote.
			if hardware == "tdx" && len(fixture.IMDS.Requests()) == 0 {
				t.Fatal("a TD collected without asking for its quote")
			}
		})
	}
}
