package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/hosttools"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
)

func TestSetupAndCheckAreUnknownCommands(t *testing.T) {
	for _, command := range []string{"setup", "check"} {
		t.Run(command, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{command}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "unknown command") {
				t.Fatalf("%s returned %d and %q", command, code, stderr.String())
			}
			if strings.Contains(stderr.String(), "teesta "+command) {
				t.Fatalf("usage still advertises removed command %q: %s", command, stderr.String())
			}
		})
	}
}

func TestBuildPreflightReportsAllMissingRequirements(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH fixture uses POSIX shell conventions")
	}
	root := t.TempDir()
	path := filepath.Join(root, "empty-path")
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)
	cacheDir := useCacheDir(t)

	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "tdx", "--packer", "missing-packer"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("build returned %d, want 1: %s", code, stderr.String())
	}
	for _, want := range []string{"Docker:", "Packer:", "install Docker and start its daemon", `the Packer executable "missing-packer" was not found`} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("preflight output %q does not contain %q", stderr.String(), want)
		}
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("preflight created the cache directory before reporting missing requirements: %v", err)
	}
}

func TestListCommandListsEmbeddedTargets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"list"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "\ntdx             profiles: qemu\n") || !strings.HasPrefix(stdout.String(), "cca             profiles: qemu\n") {
		t.Fatalf("list output is missing expected targets:\n%s", stdout.String())
	}
}

func TestVerifyCommandRequiresIdentityAndBundle(t *testing.T) {
	// The stand-in cosign of the fixture: a verification looks at its files
	// once its tool is there.
	newCommandFixture(t)
	dir := filepath.Join(t.TempDir(), "output", "tdx")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("checksum data\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"verify", dir}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "certificate identity and OIDC issuer") {
		t.Fatalf("verify without identity returned %d and %q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"verify", dir,
		"--certificate-identity", "builder@example.test",
		"--certificate-oidc-issuer", "https://issuer.example.test",
	}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "read cosign bundle") {
		t.Fatalf("verify without bundle returned %d and %q", code, stderr.String())
	}
}

func TestBuildSignsOutputAndRemovesStaleBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "payload"), 0755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '29.0.0\\n'\n")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then printf 'Packer v1.99.0\n'; exit 0; fi`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))
	cosign := filepath.Join(binDir, "cosign")
	writeCosignFixture(t, cosign, hosttools.DefaultCosignVersion)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cosignLog := filepath.Join(root, "cosign.log")
	t.Setenv("TEESTA_COSIGN_LOG", cosignLog)
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldDir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	outputDir := filepath.Join("out", "tdx")
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(outputDir, signing.BundleFilename)
	if err := os.WriteFile(bundlePath, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"build", "tdx", "--payload", "./payload", "--packer", packer, "--output", "out",
		"--cosign", cosign, "--builder-image", "custom/builder:v1", "--sign", "--identity-token", "job-token",
		"--signing-algorithm", "ecdsa-sha2-384-nistp384", "--checksums", "sha384",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("signed build returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Signed SHA256SUMS") {
		t.Fatalf("signed build did not report bundle output: %s", stdout.String())
	}
	log, err := os.ReadFile(cosignLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "sign-blob --yes --bundle out/tdx/"+signing.BundleFilename+" --signing-algorithm ecdsa-sha2-384-nistp384 --identity-token job-token out/tdx/SHA256SUMS") {
		t.Fatalf("unexpected cosign invocation: %s", log)
	}
	for _, line := range strings.Split(string(log), "\n") {
		if strings.Contains(line, "attest-blob") && strings.Contains(line, "--signing-algorithm") {
			t.Fatalf("provenance attestation received the sign-blob-only option: %s", line)
		}
	}
	if _, err := os.Stat(bundlePath); err != nil {
		t.Fatalf("cosign did not write the replacement bundle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, signing.SHA384SumsFilename)); err != nil {
		t.Fatalf("build did not write SHA384SUMS: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, signing.SHA384BundleFilename)); err != nil {
		t.Fatalf("build did not sign SHA384SUMS: %v", err)
	}
	if !strings.Contains(string(log), "SHA384SUMS.sigstore.json") {
		t.Fatalf("cosign was not asked to sign SHA384SUMS: %s", log)
	}
}

func TestBuildSigningAlgorithmRequiresSignAndValidName(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"build", "sev-snp", "--signing-algorithm", "ecdsa-sha2-384-nistp384"}, want: "--signing-algorithm requires --sign"},
		{args: []string{"build", "sev-snp", "--sign", "--signing-algorithm", "bad name"}, want: "invalid signing algorithm"},
		{args: []string{"build", "sev-snp", "--sign", "--signing-algorithm="}, want: "signing algorithm must not be empty"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(test.args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), test.want) {
			t.Errorf("run(%v) = %d, stderr %q; want usage error containing %q", test.args, code, stderr.String(), test.want)
		}
	}
}

func TestBuildSigningLeavesDefaultAlgorithmToCosign(t *testing.T) {
	fixture := newCommandFixture(t)
	args := []string{
		"build", "tdx", "--payload", "./payload", "--packer", fixture.packer,
		"--output", "out",
		"--builder-image", "custom/builder:v1", "--cosign", fixture.cosign, "--sign",
	}
	code, _, stderr := fixture.run(args...)
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 2 {
		t.Fatalf("cosign commands = %#v, want checksum and provenance signing", commands)
	}
	if !strings.Contains(commands[0], "sign-blob --yes --bundle ") || strings.Contains(commands[0], "--signing-algorithm") {
		t.Errorf("default build signing did not defer algorithm selection to cosign: %s", commands[0])
	}
	if strings.Contains(commands[1], "--signing-algorithm") {
		t.Errorf("provenance signing received a checksum-only option: %s", commands[1])
	}
}

func TestSignAndVerifyFilesAndImages(t *testing.T) {
	fixture := newCommandFixture(t)
	file := filepath.Join(fixture.root, "teesta-linux-amd64")
	if err := os.WriteFile(file, []byte("binary"), 0755); err != nil {
		t.Fatal(err)
	}
	digestImage := "ghcr.io/shore-technologies/teesta/builder-sev-snp@sha256:" + strings.Repeat("a", 64)
	var stdout, stderr bytes.Buffer
	code := run([]string{"sign", file, digestImage, "--cosign", fixture.cosign, "--identity-token", "job-token"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sign returned %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(file + signing.BlobBundleSuffix); err != nil {
		t.Fatalf("file signature bundle was not written: %v", err)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 2 || !strings.Contains(commands[0], "sign-blob --yes --bundle "+file+signing.BlobBundleSuffix) || !strings.Contains(commands[1], "sign --yes --identity-token job-token ghcr.io/shore-technologies/teesta/builder-sev-snp@sha256:") {
		t.Fatalf("unexpected cosign invocations: %#v", commands)
	}
	if !strings.Contains(commands[1], strings.Repeat("a", 64)) {
		t.Fatalf("image signature did not use the digest reference: %s", commands[1])
	}

	stdout.Reset()
	stderr.Reset()
	identityArgs := []string{"--certificate-identity", "release@example.test", "--certificate-oidc-issuer", "https://issuer.example.test", "--cosign", fixture.cosign}
	code = run(append([]string{"verify", file}, identityArgs...), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("file verify returned %d: %s", code, stderr.String())
	}
	code = run(append([]string{"verify", digestImage}, identityArgs...), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("image verify returned %d: %s", code, stderr.String())
	}
	commands = fixture.cosignCommands(t)
	if len(commands) != 4 || !strings.Contains(commands[2], "verify-blob --bundle "+file+signing.BlobBundleSuffix) || !strings.Contains(commands[3], "verify --certificate-identity release@example.test") {
		t.Fatalf("unexpected verification invocations: %#v", commands)
	}
}

func TestSignAndVerifyRejectUnsupportedInputCombinations(t *testing.T) {
	fixture := newCommandFixture(t)
	digestImage := "ghcr.io/shore-technologies/teesta/builder-sev-snp@sha256:" + strings.Repeat("a", 64)
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"sign", "ghcr.io/example/image:latest"}, "requires an image digest"},
		{[]string{"sign", digestImage, "--signing-algorithm", "ecdsa-p384"}, "applies to file signatures"},
		{[]string{"verify", digestImage, "--bundle", "detached.json", "--certificate-identity", "id", "--certificate-oidc-issuer", "issuer"}, "does not accept --bundle"},
		{[]string{"sign", "registry.example.test/one@sha256:" + strings.Repeat("a", 64), "registry.example.test/two@sha256:" + strings.Repeat("b", 64), "--bundle", "one.json"}, "one file or image reference at a time"},
		{[]string{"sign", "sev-snp", "--bundle", "one.json"}, "not a build output"},
	} {
		_, _, stderr := fixture.run(test.args...)
		if !strings.Contains(stderr, test.want) {
			t.Errorf("run(%v) stderr = %q; want %q", test.args, stderr, test.want)
		}
	}
}

func TestBuildAllowsAndRecordsUnpinnedCosignOnlyWhenRequested(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker, Packer, and cosign commands use POSIX shell scripts")
	}
	fixture := newCommandFixture(t)
	unPinned := filepath.Join(fixture.root, "bin", "cosign-pqc")
	writeCosignFixture(t, unPinned, "3.1.7-ml-dsa-dev")

	args := []string{"build", "tdx", "--payload", "./payload", "--packer", fixture.packer, "--output", "out", "--builder-image", "custom/builder:v1", "--cosign", unPinned, "--sign", "--identity-token", "job-token"}
	if code, _, stderr := fixture.run(args...); code != 1 || !strings.Contains(stderr, "reports no cosign release version; --cosign PATH with --allow-unpinned-cosign accepts any cosign") {
		t.Fatalf("unpinned build without opt-in returned %d and %q", code, stderr)
	}
	args = append(args, "--allow-unpinned-cosign")
	code, _, stderr := fixture.run(args...)
	if code != 0 {
		t.Fatalf("unpinned build returned %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "Warning: using unpinned cosign version 3.1.7-ml-dsa-dev") {
		t.Fatalf("unpinned cosign warning missing: %s", stderr)
	}
	statement, err := os.ReadFile(filepath.Join(fixture.root, "out", "tdx", "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statement), "pkg:generic/cosign@3.1.7-ml-dsa-dev") {
		t.Fatalf("provenance does not record the reported cosign version: %s", statement)
	}
}

func TestSnapshotPayloadIsExecutableAndIndependentOfSourceChanges(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "payload")
	original := []byte("signed payload bytes")
	if err := os.WriteFile(source, original, 0755); err != nil {
		t.Fatal(err)
	}
	snapshot, cleanup, err := snapshotPayload(source, filepath.Join(root, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := os.WriteFile(source, []byte("changed after snapshot"), 0755); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, original) {
		t.Fatalf("snapshot content = %q, want original payload %q", contents, original)
	}
	info, err := os.Stat(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Fatalf("snapshot is not executable: mode %s", info.Mode())
	}
	cleanup()
	if _, err := os.Stat(snapshot); !os.IsNotExist(err) {
		t.Fatalf("snapshot still exists after cleanup: %v", err)
	}
}

func TestBuildVerifiesPayloadBeforePacker(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker, Packer, and cosign commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "payload"), 0755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '29.0.0\\n'\n")
	packerLog := filepath.Join(root, "packer.log")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, "#!/bin/sh\nif [ \"$1\" = version ]; then printf 'Packer v1.99.0\\n'; exit 0; fi\nprintf '%s\\n' \"$*\" >> \"$TEESTA_PACKER_LOG\"\n")
	cosign := filepath.Join(binDir, "cosign")
	writeCosignFixture(t, cosign, hosttools.DefaultCosignVersion)
	cosignLog := filepath.Join(root, "cosign.log")
	t.Setenv("PATH", binDir)
	t.Setenv("TEESTA_PACKER_LOG", packerLog)
	t.Setenv("TEESTA_COSIGN_LOG", cosignLog)
	t.Setenv("COSIGN_EXIT", "19")
	cacheDir := useCacheDir(t)
	if err := os.WriteFile(filepath.Join(root, "payload.bin"), []byte("signed payload"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "payload.bin.sigstore.json"), []byte("bundle"), 0644); err != nil {
		t.Fatal(err)
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"build", "tdx", "--payload", "payload.bin", "--payload-kind", "binary", "--verify-payload",
		"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
		"--packer", packer, "--cosign", cosign, "--builder-image", "custom:latest",
	}, &stdout, &stderr)
	if code != 19 {
		t.Fatalf("payload verification returned %d, want cosign exit code 19: %s", code, stderr.String())
	}
	if _, err := os.Stat(packerLog); !os.IsNotExist(err) {
		t.Fatalf("Packer ran despite payload verification failure: %v", err)
	}
	log, err := os.ReadFile(cosignLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "verify-blob --bundle payload.bin.sigstore.json") {
		t.Fatalf("cosign did not verify the payload's default bundle: %s", log)
	}
	if !strings.Contains(string(log), ".payload-snapshot-") {
		t.Fatalf("cosign did not verify the staged snapshot: %s", log)
	}
	if left, err := filepath.Glob(filepath.Join(cacheDir, ".payload-*")); err != nil || len(left) != 0 {
		t.Errorf("the snapshot of the payload was not removed after the failed verification: %v, %v", left, err)
	}
}

func TestBuildUsesSeparatePayloadAndOutputInstances(t *testing.T) {
	fixture := newCommandFixture(t)
	payload := filepath.Join(fixture.root, "payload.bin")
	if err := os.WriteFile(payload, []byte("signed payload"), 0755); err != nil {
		t.Fatal(err)
	}
	writePayloadBundle(t, payload+".sigstore.json", "builder@example.test", "https://issuer.example.test")
	var stdout, stderr bytes.Buffer
	args := []string{
		"build", "tdx", "--payload", payload, "--payload-kind", "binary", "--verify-payload", "--sign",
		"--payload-sigstore-instance", "staging", "--sigstore-instance", "production",
		"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
		"--identity-token", "job-token", "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest",
	}
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr.String())
	}
	commands, err := os.ReadFile(fixture.cosignLog)
	if err != nil {
		t.Fatal(err)
	}
	log := string(commands)
	for _, want := range []string{
		filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|initialize --staging",
		filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|verify-blob --bundle ",
		filepath.Join(fixture.cache, "sigstore") + "|unset|unset|sign-blob --yes --bundle output/tdx/" + signing.BundleFilename,
		filepath.Join(fixture.cache, "sigstore") + "|unset|unset|attest-blob --yes --bundle output/tdx/provenance.sigstore.json",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("cosign log does not contain %q:\n%s", want, log)
		}
	}
	if left, err := filepath.Glob(filepath.Join(fixture.cache, ".payload-*")); err != nil || len(left) != 0 {
		t.Errorf("the snapshot of the payload was not removed after the build: %v, %v", left, err)
	}
	statement, err := provenance.ReadStatement(filepath.Join("output", "tdx", provenance.StatementFilename))
	if err != nil {
		t.Fatal(err)
	}
	payloadRecord, err := provenance.PayloadRecord(statement)
	if err != nil {
		t.Fatal(err)
	}
	if payloadRecord == nil || payloadRecord.Instance != "staging" {
		t.Fatalf("provenance payload verification record = %#v", payloadRecord)
	}
}

func TestBuildRejectsImagePayloadVerification(t *testing.T) {
	newCommandFixture(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"build", "tdx", "--payload", "registry.example.test/app:latest", "--verify-payload", "--payload-kind", "image",
		"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
	}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "requires a binary payload") {
		t.Fatalf("image payload verification returned %d and %q", code, stderr.String())
	}
}

func TestDirectoryPayloadVerificationBuildAndReverify(t *testing.T) {
	fixture := newCommandFixture(t)
	payload := filepath.Join(fixture.root, "payload")
	if err := os.MkdirAll(payload, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(payload, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bin/helloctl", "hellod"} {
		file := filepath.Join(payload, name)
		if err := os.WriteFile(file, []byte("binary-"+name), 0755); err != nil {
			t.Fatal(err)
		}
		writePayloadBundle(t, file+signing.BlobBundleSuffix, "https://github.com/example/project", "https://token.actions.githubusercontent.com")
	}
	if err := os.WriteFile(filepath.Join(payload, "run"), []byte("#!/bin/sh\nexec /payload/bin/helloctl boot\n"), 0755); err != nil {
		t.Fatal(err)
	}
	identity := "https://github.com/example/project"
	issuer := "https://token.actions.githubusercontent.com"
	args := []string{
		"build", "tdx", payload, "--verify-payload", "--sign",
		"--certificate-identity", identity, "--certificate-oidc-issuer", issuer,
		"--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest",
	}
	code, _, stderr := fixture.run(args...)
	if code != 0 {
		t.Fatalf("directory build returned %d: %s", code, stderr)
	}
	output := filepath.Join(fixture.root, "output", "tdx")
	statement, err := provenance.ReadStatement(filepath.Join(output, provenance.StatementFilename))
	if err != nil {
		t.Fatal(err)
	}
	verification, err := provenance.PayloadRecord(statement)
	if err != nil {
		t.Fatal(err)
	}
	if verification == nil || verification.Instance != "production" || len(verification.Components) != 2 {
		t.Fatalf("directory payload verification = %#v; want two components", verification)
	}
	for _, component := range verification.Components {
		if component.Path != "bin/helloctl" && component.Path != "hellod" {
			t.Errorf("unexpected verified path %q", component.Path)
		}
		if _, err := os.Stat(filepath.Join(output, filepath.FromSlash(component.Bundle))); err != nil {
			t.Errorf("verified bundle %q was not copied: %v", component.Bundle, err)
		}
	}
	checksums, err := os.ReadFile(filepath.Join(output, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(checksums), "payload-bundles/bin/helloctl.sigstore.json") || !strings.Contains(string(checksums), "payload-bundles/hellod.sigstore.json") {
		t.Fatalf("payload bundles are not covered by SHA256SUMS:\n%s", checksums)
	}
	assertPayloadProvenanceRejected := func(name string, mutate func(*provenance.PayloadComponentVerification)) {
		t.Helper()
		encoded, err := json.Marshal(statement)
		if err != nil {
			t.Fatal(err)
		}
		var malformed provenance.Statement
		if err := json.Unmarshal(encoded, &malformed); err != nil {
			t.Fatal(err)
		}
		record, err := provenance.PayloadRecord(malformed)
		if err != nil || record == nil || len(record.Components) == 0 {
			t.Fatalf("read cloned payload record: %#v, %v", record, err)
		}
		mutate(&record.Components[0])
		annotations := malformed.Predicate.RunDetails.Byproducts[0].Annotations[provenance.AnnotationsURI].(map[string]any)
		annotations["payloadVerification"] = record
		_, err = provenance.Validate(output, malformed, malformed)
		if err == nil {
			t.Fatalf("Validate accepted malformed payload provenance %q", name)
		}
	}
	assertPayloadProvenanceRejected("component path", func(component *provenance.PayloadComponentVerification) {
		component.Path = "../outside"
	})
	assertPayloadProvenanceRejected("bundle digest", func(component *provenance.PayloadComponentVerification) {
		component.BundleDigest = "sha256:" + strings.Repeat("0", 64)
	})
	verifyArgs := []string{
		"verify", output, "--payload", payload,
		"--certificate-identity", identity, "--certificate-oidc-issuer", issuer,
		"--cosign", fixture.cosign,
	}
	code, _, stderr = fixture.run(verifyArgs...)
	if code != 0 {
		t.Fatalf("directory payload reverify returned %d: %s", code, stderr)
	}
	if err := os.WriteFile(filepath.Join(payload, "hellod"), []byte("tampered"), 0755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = fixture.run(verifyArgs...)
	if code != 1 || !strings.Contains(stderr, "payload digest does not match") {
		t.Fatalf("modified directory reverify returned %d: %s", code, stderr)
	}
}

func TestDirectoryPayloadVerificationRejectsMissingBundlesAndWrongIdentityBeforePacker(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker, Packer, and cosign commands use POSIX shell scripts")
	}
	for _, test := range []struct {
		name       string
		bundle     bool
		identity   string
		wantCode   int
		wantError  string
		cosignExit bool
	}{
		{name: "missing bundle", wantCode: 2, wantError: "found no regular files with adjacent"},
		{name: "wrong identity", bundle: true, identity: "wrong@example.test", wantCode: 23, cosignExit: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			payload := filepath.Join(fixture.root, "payload")
			binary := filepath.Join(payload, "app")
			if err := os.WriteFile(binary, []byte("signed app"), 0755); err != nil {
				t.Fatal(err)
			}
			if test.bundle {
				writePayloadBundle(t, binary+signing.BlobBundleSuffix, "builder@example.test", "https://issuer.example.test")
				t.Setenv("TEESTA_TEST_EXPECTED_IDENTITY", "builder@example.test")
			}
			args := []string{
				"build", "tdx", payload, "--verify-payload",
				"--certificate-identity", test.identity,
				"--certificate-oidc-issuer", "https://issuer.example.test",
				"--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest",
			}
			code, _, stderr := fixture.run(args...)
			if code != test.wantCode {
				t.Fatalf("build returned %d, want %d: %s", code, test.wantCode, stderr)
			}
			if test.wantError != "" && !strings.Contains(stderr, test.wantError) {
				t.Fatalf("build error %q does not contain %q", stderr, test.wantError)
			}
			if commands := fixture.packerCommands(t); len(commands) != 0 {
				t.Fatalf("Packer ran before payload verification finished: %q", commands)
			}
			if test.cosignExit && len(fixture.cosignCommands(t)) == 0 {
				t.Fatal("cosign was not called for the signed component")
			}
		})
	}
}

func TestDirectoryPayloadVerificationBuildsFromVerifiedSnapshot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker, Packer, and cosign commands use POSIX shell scripts")
	}
	fixture := newCommandFixture(t)
	payload := filepath.Join(fixture.root, "payload")
	binary := filepath.Join(payload, "app")
	original := []byte("original app")
	if err := os.WriteFile(binary, original, 0755); err != nil {
		t.Fatal(err)
	}
	writePayloadBundle(t, binary+signing.BlobBundleSuffix, "builder@example.test", "https://issuer.example.test")
	t.Setenv("TEESTA_TEST_EXPECTED_IDENTITY", "builder@example.test")
	t.Setenv("TEESTA_TEST_MUTATE_PAYLOAD", binary)
	wantDigest, err := payloadTreeDigest(payload)
	if err != nil {
		t.Fatal(err)
	}
	identity := []string{"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test"}
	args := append([]string{"build", "tdx", payload, "--verify-payload", "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest"}, identity...)
	if code, _, stderr := fixture.run(args...); code != 0 {
		t.Fatalf("build from verified snapshot returned %d: %s", code, stderr)
	}
	if mutated, err := os.ReadFile(binary); err != nil || string(mutated) == string(original) {
		t.Fatalf("fake cosign did not mutate the source after verification: %q, %v", mutated, err)
	}
	output := filepath.Join(fixture.root, "output", "tdx")
	manifest, err := os.ReadFile(filepath.Join(output, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Inputs []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(manifest, &recorded); err != nil {
		t.Fatal(err)
	}
	for _, input := range recorded.Inputs {
		if input.Name == "payload" {
			if input.Digest != "sha256:"+wantDigest {
				t.Fatalf("payload digest = %s, want snapshot digest sha256:%s", input.Digest, wantDigest)
			}
			return
		}
	}
	t.Fatalf("manifest has no payload input: %s", manifest)
}

func TestVerifyChecksOutputAfterCosign(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake cosign command uses a POSIX shell script")
	}
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := fixture.run(
		"verify", dir, "--cosign", fixture.cosign,
		"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
	)
	if code != 1 || !strings.Contains(stderr, "digest mismatch") {
		t.Fatalf("modified output returned %d and %q", code, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) == 0 || !strings.Contains(commands[0], "verify-blob --bundle") {
		t.Fatalf("cosign verification was not invoked before checksum validation: %q", commands)
	}
}

func TestBuildRunsPipelineAndHandlesBuilderImage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	tests := []struct {
		name         string
		imagePresent string
		builderImage string
		wantBuilds   int
		wantInspect  bool
	}{
		{name: "missing builder", wantBuilds: 2, wantInspect: true},
		{name: "existing builder", imagePresent: "yes", wantBuilds: 1, wantInspect: true},
		{name: "explicit builder image", imagePresent: "yes", builderImage: "custom/builder:v1", wantBuilds: 1, wantInspect: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			outputDir := filepath.Join(root, "out", "tdx")
			if err := os.MkdirAll(outputDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(outputDir, signing.BundleFilename), []byte("stale"), 0644); err != nil {
				t.Fatal(err)
			}
			binDir := filepath.Join(root, "bin")
			if err := os.MkdirAll(binDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(root, "payload"), 0755); err != nil {
				t.Fatal(err)
			}
			packerLog := filepath.Join(root, "packer.log")
			dockerLog := filepath.Join(root, "docker.log")
			writeExecutable(t, filepath.Join(binDir, "docker"), strings.Join([]string{
				"#!/bin/sh",
				`printf '%s\n' "$*" >> "$DOCKER_LOG"`,
				`if [ "$1" = info ]; then printf '29.0.0\n'; exit 0; fi`,
				`if [ "$1" = image ] && [ "$2" = inspect ]; then`,
				// The daemon has the image from the start, or once the
				// stand-in Packer has run the builder template.
				`  if [ "$DOCKER_IMAGE_PRESENT" = yes ] || [ -e "$DOCKER_IMAGE_BUILT" ]; then printf 'sha256:example\n'; exit 0; fi`,
				`  printf 'Error: No such image: %s\n' "$5" >&2`,
				`  exit 1`,
				"fi",
				"exit 2",
			}, "\n"))
			packer := filepath.Join(binDir, "packer")
			writeExecutable(t, packer, strings.Join([]string{
				"#!/bin/sh",
				`if [ "$1" = version ]; then printf 'Packer v1.99.0\n'; exit 0; fi`,
				`printf '%s|%s|%s\n' "$PWD" "$PACKER_CONFIG_DIR" "$*" >> "$TEESTA_PACKER_LOG"`,
				`if [ "$1" = build ] && [ -n "$PACKER_BUILD_EXIT" ]; then exit "$PACKER_BUILD_EXIT"; fi`,
				`for template in "$@"; do :; done`,
				`if [ "$1" = build ]; then case "$template" in */images/builder) : > "$DOCKER_IMAGE_BUILT" ;; esac; fi`,
				fakePackerOutputScript(),
			}, "\n"))
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("DOCKER_IMAGE_BUILT", filepath.Join(root, "builder-image-built"))
			t.Setenv("DOCKER_LOG", dockerLog)
			t.Setenv("DOCKER_IMAGE_PRESENT", test.imagePresent)
			t.Setenv("TEESTA_PACKER_LOG", packerLog)
			oldDir, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(root); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chdir(oldDir); err != nil {
					t.Errorf("restore working directory: %v", err)
				}
			})

			cacheDir := useCacheDir(t)
			args := []string{"build", "tdx", "--payload", "./payload", "--packer", packer, "--output", "out", "--setting", `message=hello "seed"`, "--mount", "source=../source", "--cache-volume", "source-cache", "--privileged", "--device", "/dev/test-device"}
			if test.builderImage != "" {
				args = append(args, "--builder-image", test.builderImage)
			}
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr.String())
			}
			log, err := os.ReadFile(packerLog)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(log)), "\n")
			if got, want := len(lines), 2+test.wantBuilds; got != want {
				t.Fatalf("got %d Packer commands, want %d:\n%s", got, want, log)
			}
			if !strings.Contains(lines[0], "|init ") || !strings.Contains(lines[1], "|init ") {
				t.Fatalf("Packer init commands were not first: %s", log)
			}
			buildCommands := strings.Join(lines[2:], "\n")
			if test.imagePresent == "" && test.builderImage == "" && !strings.Contains(lines[2], "/images/builder") {
				t.Fatalf("missing builder image did not trigger builder build: %s", log)
			}
			if !strings.Contains(buildCommands, `settings_override={"message" = "hello \"seed\""}`) {
				t.Fatalf("settings were not encoded as HCL: %s", buildCommands)
			}
			if !strings.Contains(buildCommands, `mounts={"source" = "../source"}`) || !strings.Contains(buildCommands, `cache_volume=source-cache`) {
				t.Fatalf("mount or cache options were not passed: %s", buildCommands)
			}
			if !strings.Contains(buildCommands, `privileged=true`) || !strings.Contains(buildCommands, `devices=["/dev/test-device"]`) {
				t.Fatalf("explicit host device access was not passed: %s", buildCommands)
			}
			if !strings.Contains(buildCommands, "payload_source=./payload ") || !strings.Contains(buildCommands, `output_dir=out`) {
				t.Fatalf("payload or output scalar variables were not passed correctly: %s", buildCommands)
			}
			if test.builderImage != "" && !strings.Contains(buildCommands, `builder_image=custom/builder:v1`) {
				t.Fatalf("explicit builder image was not passed: %s", buildCommands)
			}
			for _, line := range lines {
				if !strings.HasPrefix(line, root+"|"+filepath.Join(cacheDir, "packer.d")+"|") {
					t.Errorf("Packer did not run in caller directory with isolated config: %s", line)
				}
			}
			if _, err := os.Stat(filepath.Join(root, "out", "tdx")); err != nil {
				t.Fatalf("target output directory was not created: %v", err)
			}
			if _, err := os.Stat(filepath.Join(outputDir, signing.BundleFilename)); !os.IsNotExist(err) {
				t.Fatalf("non-signing build left a stale bundle behind: %v", err)
			}
			if test.wantInspect {
				dockerCalls, err := os.ReadFile(dockerLog)
				if err != nil || !strings.Contains(string(dockerCalls), "image inspect") {
					t.Fatalf("expected Docker image inspection, got %q (%v)", dockerCalls, err)
				}
			}
		})
	}
}

func TestTargetExtensionCanListAndBuild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	extensionDir := filepath.Join(root, "custom-target")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '29.0.0\\n'\n")
	packerLog := filepath.Join(root, "packer.log")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_PACKER_LOG"`,
		fakePackerOutputScript(),
	}, "\n"))
	writeExtensionTestFile(t, extensionDir, "builder.sh", "#!/bin/sh\n")
	writeExtensionTestFile(t, extensionDir, "pipeline.sh", "#!/bin/sh\n")
	writeExtensionTestFile(t, extensionDir, "builder.pkrvars.hcl", "target = \"custom-target\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	writeExtensionTestFile(t, extensionDir, "target.pkrvars.hcl", "target = \"custom-target\"\npayload_kind = \"dir\"\npayload_source = \"./app\"\n")
	addonDir := filepath.Join(root, "addon")
	writeExtensionTestFile(t, addonDir, "rootfs/etc/custom", "customized\n")

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TEESTA_PACKER_LOG", packerLog)
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })

	var stdout, stderr bytes.Buffer
	if code := run([]string{"list", "--extension", extensionDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "custom-target") {
		t.Fatalf("list omitted the target of the extension: %s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"build", "custom-target", "--extension", extensionDir, "--extension", addonDir,
		"--packer", packer, "--builder-image", "custom/custom-builder:dev", "--output", "out",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("build of the extension target returned %d: %s", code, stderr.String())
	}
	log, err := os.ReadFile(packerLog)
	if err != nil {
		t.Fatal(err)
	}
	commands := string(log)
	if !strings.Contains(commands, "pipeline=custom-target -var target_dir="+extensionDir+" ") || !strings.Contains(commands, `extensions={"02-addon" = "`+addonDir+`"}`) {
		t.Fatalf("the target extension or add-on paths were not passed to Packer: %s", commands)
	}
	if _, err := os.Stat(filepath.Join(root, "out", "custom-target", "provenance.json")); err != nil {
		t.Fatalf("the build of the extension target wrote no record: %v", err)
	}
}

func TestListPrintsTargetsAndTheirProfiles(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"list"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr.String())
	}
	want := strings.Join([]string{
		"cca             profiles: qemu",
		"cvm             profiles: aws-ec2 aws-snp gcp-tdx gcp-snp azure-snp azure-tdx qemu",
		"nitro           profiles: qemu",
		"optee           profiles: qemu",
		"sev-snp         profiles: qemu",
		"tdx             profiles: qemu",
		"trusty          profiles: imx95 qemu",
		"",
	}, "\n")
	if stdout.String() != want {
		t.Fatalf("list output:\n%s\nwant:\n%s", stdout.String(), want)
	}
}

func TestBuildFromACustomTargetFileUsesItsPipeline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(filepath.Join(root, "app"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	dockerLog := filepath.Join(root, "docker.log")
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \""+dockerLog+"\"\nprintf '29.0.0\\n'\n")
	packerLog := filepath.Join(root, "packer.log")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_PACKER_LOG"`,
		fakePackerOutputScript(),
	}, "\n"))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TEESTA_PACKER_LOG", packerLog)
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })

	writeExtensionTestFile(t, root, "mine.pkrvars.hcl", "target = \"mine\"\npipeline = \"sev-snp\"\npayload_kind = \"dir\"\npayload_source = \"\"\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "mine.pkrvars.hcl", "app", "--packer", packer, "--output", "out"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr.String())
	}
	log, err := os.ReadFile(packerLog)
	if err != nil {
		t.Fatal(err)
	}
	commands := string(log)
	if !strings.Contains(commands, "-var-file="+filepath.Join(root, "mine.pkrvars.hcl")) || !strings.Contains(commands, "-var pipeline=sev-snp -var target_dir=") || !strings.Contains(commands, "extensions/sev-snp -var") {
		t.Fatalf("the pipeline of the target file was not passed to Packer: %s", commands)
	}
	docker, err := os.ReadFile(dockerLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docker), "image inspect --format {{.Id}} tee-builder-sev-snp:") || strings.Contains(string(docker), "latest") {
		t.Fatalf("the builder image of the pipeline was not looked up: %s", docker)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "out", "mine", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `"target":"mine"`) || !strings.Contains(string(manifest), `"pipeline":"sev-snp"`) {
		t.Fatalf("the record does not name the target and its pipeline: %s", manifest)
	}
	statement, err := os.ReadFile(filepath.Join(root, "out", "mine", "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statement), `"pipeline": "sev-snp"`) {
		t.Fatalf("the provenance does not name the pipeline: %s", statement)
	}

	for contents, want := range map[string]string{
		"target = \"mine\"\n":                         "names no pipeline",
		"target = \"mine\"\npipeline = \"missing\"\n": `unknown pipeline "missing"`,
		"target = \"tdx\"\npipeline = \"sev-snp\"\n":  "named like the built-in target tdx",
	} {
		writeExtensionTestFile(t, root, "bad.pkrvars.hcl", contents)
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"build", "bad.pkrvars.hcl", "app", "--packer", packer, "--output", "out"}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), want) {
			t.Errorf("build of %q returned %d: %s; want exit 2 mentioning %q", contents, code, stderr.String(), want)
		}
	}
}

func writeExtensionTestFile(t *testing.T, root, name, contents string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBuildPropagatesPackerExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "payload"), 0755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nif [ \"$1\" = info ]; then echo 29.0.0; exit 0; fi\necho sha256:present\n")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Packer v1.99.0'; exit 0; fi\nif [ \"$1\" = build ]; then exit 17; fi\n")
	t.Setenv("PATH", binDir)
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "tdx", "--payload", "./payload", "--packer", packer, "--builder-image", "custom:latest"}, &stdout, &stderr)
	if code != 17 {
		t.Fatalf("build returned %d, want Packer exit code 17; stderr: %s", code, stderr.String())
	}
}

func TestBuildRejectsBadSettingSyntax(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "tdx", "--setting", "missing-separator"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "expected KEY=VALUE") {
		t.Fatalf("expected setting syntax error, got code %d and %q", code, stderr.String())
	}
}

func writeExecutable(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0755); err != nil {
		t.Fatal(err)
	}
}

func writeCosignFixture(t *testing.T, path, version string) {
	t.Helper()
	writeExecutable(t, path, strings.Join([]string{
		"#!/bin/sh",
		"if [ \"$1\" = version ]; then printf 'GitVersion: v" + version + "\\n'; exit 0; fi",
		`printf '%s\n' "$*" >> "$TEESTA_COSIGN_LOG"`,
		`if [ "$1" = sign-blob ]; then while [ $# -gt 0 ]; do if [ "$1" = --bundle ]; then shift; printf 'cosign bundle\n' > "$1"; break; fi; shift; done; fi`,
		`if [ "$1" = attest-blob ]; then bundle=; statement=; while [ $# -gt 0 ]; do case "$1" in --bundle) shift; bundle=$1 ;; --statement) shift; statement=$1 ;; esac; shift; done; payload=$(base64 -w0 "$statement"); printf '{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"%s","signatures":[]}}\n' "$payload" > "$bundle"; fi`,
		`if [ -n "$COSIGN_EXIT" ]; then exit "$COSIGN_EXIT"; fi`,
		"exit 0",
	}, "\n"))
}
