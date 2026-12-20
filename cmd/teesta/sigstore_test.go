package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
)

var testIdentity = []string{"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test"}

const testIdentityArgs = "--certificate-identity builder@example.test --certificate-oidc-issuer https://issuer.example.test"

func TestSignAndVerifyUseProductionByDefault(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv("TUF_MIRROR", "https://mirror.example.test")
	t.Setenv("TUF_ROOT_JSON", "/trust/root.json")
	dir := fixture.outputDir(t, false)
	checksums, bundle := filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "SHA256SUMS.sigstore.json")

	code, stdout, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--identity-token", "job-token")
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr)
	}
	code, verifyStdout, stderr := fixture.run(append([]string{"verify", dir, "--cosign", fixture.cosign}, testIdentity...)...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	production := filepath.Join(fixture.cache, "sigstore") + "|https://mirror.example.test|/trust/root.json|"
	want := []string{
		production + "sign-blob --yes --bundle " + bundle + " --identity-token job-token " + checksums,
		production + "attest-blob --yes --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --statement " + filepath.Join(dir, "provenance.json") + " --type slsaprovenance1 --identity-token job-token " + checksums,
		production + "verify-blob --bundle " + bundle + " " + testIdentityArgs + " " + checksums,
		production + "verify-blob-attestation --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --type slsaprovenance1 --use-signed-timestamps " + testIdentityArgs + " " + checksums,
	}
	if got := fixture.cosignCommands(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cosign commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if strings.Contains(want[0], "--signing-algorithm") {
		t.Fatalf("the default checksum signature should leave algorithm selection to cosign: %s", want[0])
	}
	if output := stdout + verifyStdout; strings.Contains(output, "not production") || strings.Contains(output, "Sigstore") {
		t.Fatalf("production output mentions an instance: %s", output)
	}
	if !strings.Contains(stdout, "Signed SHA256SUMS -> "+bundle+"\n") || !strings.Contains(verifyStdout, "Verified "+dir+" with cosign\n") {
		t.Fatalf("production messages changed: %q %q", stdout, verifyStdout)
	}
}

func TestSignPassesSigningAlgorithmOnlyToBlobSignature(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)

	code, _, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--identity-token", "job-token", "--signing-algorithm", "ecdsa-sha2-256-nistp256")
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 2 {
		t.Fatalf("cosign commands = %#v, want signature and provenance commands", commands)
	}
	if !strings.Contains(commands[0], "sign-blob --yes --bundle ") || !strings.Contains(commands[0], "--signing-algorithm ecdsa-sha2-256-nistp256") {
		t.Errorf("blob signing did not receive the requested algorithm: %s", commands[0])
	}
	if strings.Contains(commands[1], "--signing-algorithm") {
		t.Errorf("provenance attestation received the sign-blob-only option: %s", commands[1])
	}
}

func TestExperimentalPQCIsPassedToCosignOnlyOnRequest(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	pqc := []string{"--cosign", fixture.cosign, "--allow-unpinned-cosign"}

	code, _, stderr := fixture.run(append([]string{"sign", dir, "--identity-token", "job-token", "--checksums", "sha384", "--experimental-pqc"}, pqc...)...)
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "Warning: --experimental-pqc is passed to cosign") {
		t.Errorf("sign did not warn about the experimental option: %s", stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 3 {
		t.Fatalf("cosign commands = %#v, want two signatures and the attestation", commands)
	}
	for index, prefix := range []string{"sign-blob --experimental-pqc --yes ", "sign-blob --experimental-pqc --yes ", "attest-blob --experimental-pqc --yes "} {
		if !strings.Contains(commands[index], "|"+prefix) {
			t.Errorf("cosign command %d = %s, want %s", index, commands[index], prefix)
		}
		if strings.Contains(commands[index], "--signing-algorithm") {
			t.Errorf("cosign command %d names a classical key type next to the experimental option: %s", index, commands[index])
		}
	}

	code, _, stderr = fixture.run(append(append([]string{"verify", dir, "--checksums", "sha384", "--experimental-pqc-only"}, pqc...), testIdentity...)...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	commands = fixture.cosignCommands(t)[3:]
	if len(commands) != 3 {
		t.Fatalf("verification commands = %#v", commands)
	}
	for index, prefix := range []string{"verify-blob --experimental-pqc-only --bundle ", "verify-blob --experimental-pqc-only --bundle ", "verify-blob-attestation --experimental-pqc-only --bundle "} {
		if !strings.Contains(commands[index], "|"+prefix) {
			t.Errorf("cosign command %d = %s, want %s", index, commands[index], prefix)
		}
		if strings.Contains(commands[index], "--use-signed-timestamps") {
			t.Errorf("cosign command %d requires a signed timestamp, which the experimental bundle does not carry: %s", index, commands[index])
		}
	}
}

func TestExperimentalPQCNeedsAnUnpinnedCosign(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"sign with the pinned cosign":    {[]string{"sign", dir, "--experimental-pqc"}, "--experimental-pqc requires --cosign PATH with --allow-unpinned-cosign"},
		"sign without the opt-in":        {[]string{"sign", dir, "--experimental-pqc", "--cosign", fixture.cosign}, "--experimental-pqc requires --cosign PATH with --allow-unpinned-cosign"},
		"sign with a classical key type": {[]string{"sign", dir, "--experimental-pqc", "--cosign", fixture.cosign, "--allow-unpinned-cosign", "--signing-algorithm", "ecdsa-sha2-384-nistp384"}, "--experimental-pqc cannot be combined with --signing-algorithm"},
		"verify with the pinned cosign":  {append([]string{"verify", dir, "--experimental-pqc-only"}, testIdentity...), "--experimental-pqc-only requires --cosign PATH with --allow-unpinned-cosign"},
		"build without signing":          {[]string{"build", "tdx", "--experimental-pqc", "--cosign", fixture.cosign, "--allow-unpinned-cosign"}, "--experimental-pqc requires --sign"},
		"build with the pinned cosign":   {[]string{"build", "tdx", "--sign", "--experimental-pqc"}, "--experimental-pqc requires --cosign PATH with --allow-unpinned-cosign"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := fixture.run(test.args...)
			if code != 2 || !strings.Contains(stderr, test.want) {
				t.Fatalf("returned %d and %q, want exit 2 and %q", code, stderr, test.want)
			}
		})
	}
	if commands := fixture.cosignCommands(t); len(commands) != 0 {
		t.Fatalf("cosign ran for a rejected command line: %#v", commands)
	}
	for _, args := range [][]string{{"sign", dir, "--experimental-pqc-only"}, append([]string{"verify", dir, "--experimental-pqc"}, testIdentity...)} {
		if code, _, stderr := fixture.run(args...); code != 2 || !strings.Contains(stderr, "unknown flag") {
			t.Errorf("%v returned %d and %q, want an unknown flag", args, code, stderr)
		}
	}
}

func TestSignAndVerifySHA384ChecksumList(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	code, _, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--identity-token", "job-token", "--checksums", "sha384")
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr)
	}
	if !fileExists(filepath.Join(dir, signing.SHA384SumsFilename)) || !fileExists(filepath.Join(dir, signing.SHA384BundleFilename)) {
		t.Fatal("sign did not write SHA384SUMS and its bundle")
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 3 || !strings.Contains(commands[0], "sign-blob") || !strings.Contains(commands[1], "SHA384SUMS.sigstore.json") || !strings.Contains(commands[2], "attest-blob") {
		t.Fatalf("sign commands = %#v", commands)
	}
	code, _, stderr = fixture.run("verify", dir, "--cosign", fixture.cosign, "--checksums", "sha384", "--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test")
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	commands = fixture.cosignCommands(t)
	if len(commands) != 6 || !strings.Contains(commands[4], "SHA384SUMS.sigstore.json") {
		t.Fatalf("sign and verify commands = %#v", commands)
	}
}

func TestVerifyUsesDifferentPayloadAndOutputInstances(t *testing.T) {
	fixture := newCommandFixture(t)
	dir, payload := outputWithPayloadVerification(t, fixture, "staging")

	args := append([]string{"verify", dir, "--cosign", fixture.cosign, "--payload", payload, "--payload-sigstore-instance", "staging", "--payload-certificate-identity", "payload@example.test", "--payload-certificate-oidc-issuer", "https://issuer.example.test"}, testIdentity...)
	code, _, stderr := fixture.run(args...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 4 {
		t.Fatalf("cosign commands = %#v, want output checks, staging initialization, and payload verification", commands)
	}
	productionRoot := filepath.Join(fixture.cache, "sigstore") + "|unset|unset|"
	stagingRoot := filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|"
	if !strings.HasPrefix(commands[0], productionRoot+"verify-blob ") || !strings.HasPrefix(commands[1], productionRoot+"verify-blob-attestation ") {
		t.Fatalf("output verification did not use production trust: %#v", commands[:2])
	}
	if commands[2] != stagingRoot+"initialize --staging" || !strings.HasPrefix(commands[3], stagingRoot+"verify-blob --bundle ") {
		t.Fatalf("payload verification did not use staging trust: %#v", commands[2:])
	}
}

func TestPayloadInstanceDefaultsToOutputInstance(t *testing.T) {
	fixture := newCommandFixture(t)
	dir, payload := outputWithPayloadVerification(t, fixture, "staging")
	args := append([]string{"verify", dir, "--cosign", fixture.cosign, "--payload", payload, "--payload-certificate-identity", "payload@example.test", "--payload-certificate-oidc-issuer", "https://issuer.example.test"}, testIdentity...)
	code, _, stderr := fixture.run(args...)
	if code != 1 || !strings.Contains(stderr, "payload was verified against staging") {
		t.Fatalf("verify returned %d and %q; want instance mismatch", code, stderr)
	}
}

func TestVerifyWritesBuildScopedResultWithoutEvidence(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	resultPath := filepath.Join(fixture.root, "build-result.json")
	args := append([]string{"verify", dir, "--cosign", fixture.cosign, "--result", resultPath}, testIdentity...)
	code, stdout, stderr := fixture.run(args...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "build: pass") {
		t.Fatalf("verify did not print a build-scoped result: %s", stdout)
	}
	var result map[string]any
	data, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result["scope"] != "build" || result["result"] != "pass" || result["build"] == nil || result["tee"] != nil {
		t.Fatalf("result = %s", data)
	}
}

func outputWithPayloadVerification(t *testing.T, fixture commandFixture, payloadInstance string) (string, string) {
	t.Helper()
	dir := fixture.outputDir(t, true)
	payload := filepath.Join(fixture.root, "payload.bin")
	payloadBytes := []byte("signed payload")
	if err := os.WriteFile(payload, payloadBytes, 0755); err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payloadBytes)
	manifestPath := filepath.Join(dir, "manifest.json")
	var manifest map[string]any
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["payload"] = map[string]any{"kind": "binary", "reference": "payload.bin"}
	manifest["inputs"] = []any{map[string]any{
		"name": "payload", "kind": "binary", "reference": "payload.bin",
		"digest": "sha256:" + hex.EncodeToString(payloadDigest[:]),
	}}
	manifestData, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(manifestData, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, provenance.PayloadBundle)
	writePayloadBundle(t, bundlePath, "payload@example.test", "https://issuer.example.test")
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	bundleDigest := sha256.Sum256(bundleBytes)
	if err := signing.AddFileToChecksums(dir, "manifest.json"); err != nil {
		t.Fatal(err)
	}
	if err := signing.AddFileToChecksums(dir, provenance.PayloadBundle); err != nil {
		t.Fatal(err)
	}
	verification := &provenance.PayloadVerification{
		Verified:         true,
		PayloadDigest:    "sha256:" + hex.EncodeToString(payloadDigest[:]),
		BundleDigest:     "sha256:" + hex.EncodeToString(bundleDigest[:]),
		Bundle:           provenance.PayloadBundle,
		Instance:         payloadInstance,
		SignerIdentity:   "payload@example.test",
		SignerOIDCIssuer: "https://issuer.example.test",
	}
	if _, err := provenance.Create(dir, provenance.Options{TeestaVersion: "test", Payload: verification}); err != nil {
		t.Fatal(err)
	}
	statement, err := os.ReadFile(filepath.Join(dir, provenance.StatementFilename))
	if err != nil {
		t.Fatal(err)
	}
	attestationBundle, err := json.Marshal(map[string]any{"dsseEnvelope": map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []any{},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, provenance.BundleFilename), attestationBundle, 0644); err != nil {
		t.Fatal(err)
	}
	return dir, payload
}

func TestStagingIsSelectedExplicitlyAndUsesItsOwnTrustCache(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		env  string
	}{
		{name: "flag", args: []string{"--sigstore-instance", "staging"}},
		{name: "environment", env: "staging"},
		{name: "flag over environment", args: []string{"--sigstore-instance", "staging"}, env: "production"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			t.Setenv("TEESTA_SIGSTORE_INSTANCE", test.env)
			t.Setenv("TUF_MIRROR", "https://mirror.example.test")
			t.Setenv("TUF_ROOT_JSON", "/trust/root.json")
			dir := fixture.outputDir(t, false)
			checksums, bundle := filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "SHA256SUMS.sigstore.json")

			code, stdout, stderr := fixture.run(append([]string{"sign", dir, "--cosign", fixture.cosign, "--identity-token", "job-token"}, test.args...)...)
			if code != 0 {
				t.Fatalf("sign returned %d: %s", code, stderr)
			}
			verifyArgs := append([]string{"verify", dir, "--cosign", fixture.cosign}, testIdentity...)
			code, verifyStdout, stderr := fixture.run(append(verifyArgs, test.args...)...)
			if code != 0 {
				t.Fatalf("verify returned %d: %s", code, stderr)
			}
			staging := filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|"
			want := []string{
				staging + "initialize --staging",
				staging + "sign-blob --yes --bundle " + bundle + " --identity-token job-token " + checksums,
				staging + "initialize --staging",
				staging + "attest-blob --yes --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --statement " + filepath.Join(dir, "provenance.json") + " --type slsaprovenance1 --identity-token job-token " + checksums,
				staging + "initialize --staging",
				staging + "verify-blob --bundle " + bundle + " " + testIdentityArgs + " " + checksums,
				staging + "initialize --staging",
				staging + "verify-blob-attestation --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --type slsaprovenance1 --use-signed-timestamps " + testIdentityArgs + " " + checksums,
			}
			if got := fixture.cosignCommands(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("cosign commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			for _, output := range []string{stdout, verifyStdout} {
				if !strings.Contains(output, "Using the Sigstore staging instance, not production") {
					t.Errorf("output does not announce the staging instance: %s", output)
				}
			}
			if !strings.Contains(stdout, "Signed SHA256SUMS -> "+bundle+" (the Sigstore staging instance)") ||
				!strings.Contains(verifyStdout, "Verified "+dir+" with cosign (the Sigstore staging instance)") {
				t.Errorf("results do not name the staging instance: %q %q", stdout, verifyStdout)
			}
		})
	}
}

func TestProductionFlagOverridesStagingEnvironment(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv("TEESTA_SIGSTORE_INSTANCE", "staging")
	dir := fixture.outputDir(t, true)
	code, stdout, stderr := fixture.run(append([]string{"verify", dir, "--cosign", fixture.cosign, "--sigstore-instance", "production"}, testIdentity...)...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 2 || !strings.HasPrefix(commands[0], filepath.Join(fixture.cache, "sigstore")+"|unset|unset|verify-blob ") || !strings.HasPrefix(commands[1], filepath.Join(fixture.cache, "sigstore")+"|unset|unset|verify-blob-attestation ") {
		t.Fatalf("cosign commands = %q, want production checksum and provenance verification", commands)
	}
	if strings.Contains(stdout, "staging") {
		t.Fatalf("production verification mentions staging: %s", stdout)
	}
}

func TestUnknownInstanceIsRejectedBeforeCosignRuns(t *testing.T) {
	for _, test := range []struct {
		name, flagValue, envValue, want string
	}{
		{"flag", "stagin", "", `unknown Sigstore instance "stagin" in --sigstore-instance`},
		{"environment", "", "stage", `unknown Sigstore instance "stage" in TEESTA_SIGSTORE_INSTANCE`},
	} {
		for _, command := range []string{"sign", "verify"} {
			t.Run(test.name+" "+command, func(t *testing.T) {
				fixture := newCommandFixture(t)
				t.Setenv("TEESTA_SIGSTORE_INSTANCE", test.envValue)
				dir := fixture.outputDir(t, true)
				args := append([]string{command, dir, "--cosign", fixture.cosign}, testIdentity...)
				if command == "sign" {
					args = []string{command, dir, "--cosign", fixture.cosign}
				}
				if test.flagValue != "" {
					args = append(args, "--sigstore-instance", test.flagValue)
				}
				code, _, stderr := fixture.run(args...)
				if code != 2 || !strings.Contains(stderr, test.want) {
					t.Fatalf("%s returned %d and %q", command, code, stderr)
				}
				if commands := fixture.cosignCommands(t); commands != nil {
					t.Fatalf("cosign ran for an unknown instance: %q", commands)
				}
			})
		}
	}
}

func TestFailedStagingInitializationStopsSigning(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv("COSIGN_INITIALIZE_EXIT", "23")
	dir := fixture.outputDir(t, false)
	code, _, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--sigstore-instance", "staging")
	if code != 23 || !strings.Contains(stderr, "initialize trust data of the Sigstore staging instance") {
		t.Fatalf("sign returned %d and %q", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 1 || !strings.HasSuffix(commands[0], "|initialize --staging") {
		t.Fatalf("cosign commands = %q, want only the failed initialization", commands)
	}
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS.sigstore.json")); !os.IsNotExist(err) {
		t.Fatalf("a bundle was written although staging could not be initialized: %v", err)
	}
}

func TestPrivateInstanceFilesArePassedToCosign(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv("TUF_MIRROR", "https://mirror.example.test")
	dir := fixture.outputDir(t, false)
	checksums, bundle := filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "SHA256SUMS.sigstore.json")
	trustedRoot := filepath.Join(fixture.root, "trusted_root.json")
	signingConfig := filepath.Join(fixture.root, "signing_config.json")
	for _, file := range []string{trustedRoot, signingConfig} {
		if err := os.WriteFile(file, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--identity-token", "job-token", "--trusted-root", trustedRoot, "--signing-config", signingConfig)
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "Using the private Sigstore instance of "+trustedRoot+", not production") {
		t.Errorf("sign does not announce the private instance: %s", stdout)
	}
	code, _, stderr = fixture.run(append([]string{"verify", dir, "--cosign", fixture.cosign, "--trusted-root", trustedRoot}, testIdentity...)...)
	if code != 0 {
		t.Fatalf("verify returned %d: %s", code, stderr)
	}
	// The trust data directory of a private instance is named after the
	// digest of its trusted root.
	rootDigest := sha256.Sum256([]byte("{}\n"))
	private := filepath.Join(fixture.cache, "sigstore-private-"+hex.EncodeToString(rootDigest[:])[:16]) + "|unset|unset|"
	want := []string{
		private + "sign-blob --yes --bundle " + bundle + " --signing-config " + signingConfig + " --trusted-root " + trustedRoot + " --identity-token job-token " + checksums,
		private + "attest-blob --yes --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --statement " + filepath.Join(dir, "provenance.json") + " --type slsaprovenance1 --signing-config " + signingConfig + " --trusted-root " + trustedRoot + " --identity-token job-token " + checksums,
		private + "verify-blob --bundle " + bundle + " --trusted-root " + trustedRoot + " " + testIdentityArgs + " " + checksums,
		private + "verify-blob-attestation --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --type slsaprovenance1 --use-signed-timestamps --trusted-root " + trustedRoot + " " + testIdentityArgs + " " + checksums,
	}
	if got := fixture.cosignCommands(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cosign commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"sign without a signing config", []string{"sign", dir, "--trusted-root", trustedRoot}, "requires --signing-config together with --trusted-root"},
		{"sign with only a signing config", []string{"sign", dir, "--signing-config", signingConfig}, "--signing-config requires --trusted-root"},
		{"sign with staging", []string{"sign", dir, "--sigstore-instance", "staging", "--trusted-root", trustedRoot, "--signing-config", signingConfig}, "cannot be combined with --sigstore-instance=staging"},
		{"verify with a signing config", append([]string{"verify", dir, "--trusted-root", trustedRoot, "--signing-config", signingConfig}, testIdentity...), "unknown flag: --signing-config"},
		{"verify with a missing trusted root", append([]string{"verify", dir, "--trusted-root", filepath.Join(fixture.root, "absent.json")}, testIdentity...), "is not a readable file"},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := len(fixture.cosignCommands(t))
			code, _, stderr := fixture.run(append(test.args, "--cosign", fixture.cosign)...)
			if code != 2 || !strings.Contains(stderr, test.want) {
				t.Fatalf("returned %d and %q, want 2 and %q", code, stderr, test.want)
			}
			if after := len(fixture.cosignCommands(t)); after != before {
				t.Fatalf("cosign ran for a rejected configuration")
			}
		})
	}
}

func TestBuildSigstoreOptionsNeedSigningOrVerification(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"instance without signing", []string{"build", "tdx", "--sigstore-instance", "staging"}, "require --sign or --verify-payload"},
		{"trusted root without signing", []string{"build", "tdx", "--trusted-root", "trusted_root.json"}, "require --sign or --verify-payload"},
		{"signing config for verification only", append([]string{"build", "tdx", "--verify-payload", "--trusted-root", "trusted_root.json", "--signing-config", "signing_config.json"}, testIdentity...), "--signing-config requires --sign"},
		{"private signing without a signing config", []string{"build", "tdx", "--sign", "--trusted-root", "trusted_root.json"}, "requires --signing-config together with --trusted-root"},
		{"unknown instance", []string{"build", "tdx", "--sign", "--sigstore-instance", "test"}, "unknown Sigstore instance"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			for _, file := range []string{"trusted_root.json", "signing_config.json"} {
				if err := os.WriteFile(file, []byte("{}\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			code, _, stderr := fixture.run(append(test.args, "--payload", "./payload", "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest")...)
			if code != 2 || !strings.Contains(stderr, test.want) {
				t.Fatalf("returned %d and %q, want 2 and %q", code, stderr, test.want)
			}
			if fixture.packerCommands(t) != nil || fixture.cosignCommands(t) != nil {
				t.Fatalf("Packer or cosign ran for a rejected configuration")
			}
		})
	}
}

func TestBuildVerifiesAndSignsAgainstTheSelectedInstance(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv("TEESTA_SIGSTORE_INSTANCE", "staging")
	t.Setenv("FAKE_PACKER_OUTPUT", filepath.Join("out", "tdx"))
	if err := os.WriteFile("app.bin", []byte("signed payload"), 0755); err != nil {
		t.Fatal(err)
	}
	writePayloadBundle(t, "app.bin.sigstore.json", "https://builder.example.test", "https://issuer.example.test")
	args := append([]string{"build", "tdx", "--payload", "app.bin", "--payload-kind", "binary", "--verify-payload", "--sign", "--identity-token", "job-token", "--output", "out"}, testIdentity...)
	code, stdout, stderr := fixture.run(append(args, "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest")...)
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	snapshot := packerVarValue(t, fixture.packerBuild(t), "payload_source")
	staging := filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|"
	bundle := filepath.Join("out", "tdx", "SHA256SUMS.sigstore.json")
	want := []string{
		staging + "initialize --staging",
		staging + "verify-blob --bundle app.bin.sigstore.json " + testIdentityArgs + " " + snapshot,
		staging + "initialize --staging",
		staging + "sign-blob --yes --bundle " + bundle + " --identity-token job-token " + filepath.Join("out", "tdx", "SHA256SUMS"),
		staging + "initialize --staging",
		staging + "attest-blob --yes --bundle " + filepath.Join("out", "tdx", "provenance.sigstore.json") + " --statement " + filepath.Join("out", "tdx", "provenance.json") + " --type slsaprovenance1 --identity-token job-token " + filepath.Join("out", "tdx", "SHA256SUMS"),
	}
	if got := fixture.cosignCommands(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cosign commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(stdout, "Signed SHA256SUMS -> "+bundle+" (the Sigstore staging instance)") {
		t.Fatalf("build did not name the instance it signed with: %s", stdout)
	}
}
