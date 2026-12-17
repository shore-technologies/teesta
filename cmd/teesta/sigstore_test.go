package main

import (
	"debug/elf"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	production := filepath.Join(".tools", "sigstore") + "|https://mirror.example.test|/trust/root.json|"
	want := []string{
		production + "sign-blob --yes --bundle " + bundle + " --identity-token job-token " + checksums,
		production + "attest-blob --yes --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --statement " + filepath.Join(dir, "provenance.json") + " --type slsaprovenance1 --identity-token job-token " + checksums,
		production + "verify-blob --bundle " + bundle + " " + testIdentityArgs + " " + checksums,
		production + "verify-blob-attestation --bundle " + filepath.Join(dir, "provenance.sigstore.json") + " --type slsaprovenance1 --use-signed-timestamps " + testIdentityArgs + " " + checksums,
	}
	if got := fixture.cosignCommands(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cosign commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if output := stdout + verifyStdout; strings.Contains(output, "not production") || strings.Contains(output, "Sigstore") {
		t.Fatalf("production output mentions an instance: %s", output)
	}
	if !strings.Contains(stdout, "Signed SHA256SUMS -> "+bundle+"\n") || !strings.Contains(verifyStdout, "Verified "+dir+" with cosign\n") {
		t.Fatalf("production messages changed: %q %q", stdout, verifyStdout)
	}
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
			staging := filepath.Join(".tools", "sigstore-staging") + "|unset|unset|"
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
	if len(commands) != 2 || !strings.HasPrefix(commands[0], filepath.Join(".tools", "sigstore")+"|unset|unset|verify-blob ") || !strings.HasPrefix(commands[1], filepath.Join(".tools", "sigstore")+"|unset|unset|verify-blob-attestation ") {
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
	private := filepath.Join(".tools", "sigstore-private") + "|unset|unset|"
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
		{"verify with a signing config", append([]string{"verify", dir, "--trusted-root", trustedRoot, "--signing-config", signingConfig}, testIdentity...), "flag provided but not defined: -signing-config"},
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
		{"builder", []string{"builder", "tdx", "--sigstore-instance", "staging"}, "signing options are only valid for build"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
			for _, file := range []string{"trusted_root.json", "signing_config.json"} {
				if err := os.WriteFile(file, []byte("{}\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			code, _, stderr := fixture.run(append(test.args, "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest")...)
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
	useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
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
	staging := filepath.Join(".tools", "sigstore-staging") + "|unset|unset|"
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
