package main

import (
	"bytes"
	"debug/elf"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/ciutil"
	"github.com/shore-technologies/teesta/internal/pipeline/pipelinetest"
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

func TestBuilderPreflightReportsAllMissingRequirements(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH fixture uses POSIX shell conventions")
	}
	root := t.TempDir()
	path := filepath.Join(root, "empty-path")
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)
	toolsDir := filepath.Join(root, ".tools")

	var stdout, stderr bytes.Buffer
	code := run([]string{"builder", "tdx", "--packer", "missing-packer", "--tools-dir", toolsDir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("builder returned %d, want 1: %s", code, stderr.String())
	}
	for _, want := range []string{"Docker:", "Packer:", "install Docker and start its daemon", "omit --packer"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("preflight output %q does not contain %q", stderr.String(), want)
		}
	}
	if _, err := os.Stat(toolsDir); !os.IsNotExist(err) {
		t.Fatalf("preflight created tools directory before reporting missing requirements: %v", err)
	}
}

func TestListCommandListsEmbeddedTargets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"list"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "tdx            tdx") || !strings.Contains(stdout.String(), "nitro-emu      nitro") {
		t.Fatalf("list output is missing expected targets:\n%s", stdout.String())
	}
}

func TestVerifyCommandRequiresIdentityAndBundle(t *testing.T) {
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
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '29.0.0\\n'\n")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then printf 'Packer v1.99.0\n'; exit 0; fi`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))
	cosign := filepath.Join(binDir, "cosign")
	writeCosignFixture(t, cosign, ciutil.DefaultCosignVersion)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cosignLog := filepath.Join(root, "cosign.log")
	t.Setenv("TEESTA_COSIGN_LOG", cosignLog)
	useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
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
		"build", "tdx", "--packer", packer, "--tools-dir", ".tools", "--output", "out",
		"--cosign", cosign, "--builder-image", "custom/builder:v1", "--sign", "--identity-token", "job-token",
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
	if !strings.Contains(string(log), "sign-blob --yes --bundle out/tdx/"+signing.BundleFilename+" --identity-token job-token out/tdx/SHA256SUMS") {
		t.Fatalf("unexpected cosign invocation: %s", log)
	}
	if _, err := os.Stat(bundlePath); err != nil {
		t.Fatalf("cosign did not write the replacement bundle: %v", err)
	}
}

func TestSnapshotPayloadIsExecutableAndIndependentOfSourceChanges(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "payload")
	original := []byte("signed payload bytes")
	if err := os.WriteFile(source, original, 0755); err != nil {
		t.Fatal(err)
	}
	snapshot, cleanup, err := snapshotPayload(source, filepath.Join(root, ".tools"))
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
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nprintf '29.0.0\\n'\n")
	packerLog := filepath.Join(root, "packer.log")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, "#!/bin/sh\nif [ \"$1\" = version ]; then printf 'Packer v1.99.0\\n'; exit 0; fi\nprintf '%s\\n' \"$*\" >> \"$TEESTA_PACKER_LOG\"\n")
	cosign := filepath.Join(binDir, "cosign")
	writeCosignFixture(t, cosign, ciutil.DefaultCosignVersion)
	cosignLog := filepath.Join(root, "cosign.log")
	t.Setenv("PATH", binDir)
	t.Setenv("TEESTA_PACKER_LOG", packerLog)
	t.Setenv("TEESTA_COSIGN_LOG", cosignLog)
	t.Setenv("COSIGN_EXIT", "19")
	useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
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
}

func TestBuildRejectsUnsupportedPayloadKindsForVerification(t *testing.T) {
	for _, kind := range []string{"dir", "image"} {
		t.Run(kind, func(t *testing.T) {
			useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"build", "tdx", "--verify-payload", "--payload-kind", kind,
				"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
			}, &stdout, &stderr)
			if code != 2 || !strings.Contains(stderr.String(), "requires a binary payload") {
				t.Fatalf("payload kind %q returned %d and %q", kind, code, stderr.String())
			}
		})
	}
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
		{name: "explicit builder image", builderImage: "custom/builder:v1", wantBuilds: 1},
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
			packerLog := filepath.Join(root, "packer.log")
			dockerLog := filepath.Join(root, "docker.log")
			writeExecutable(t, filepath.Join(binDir, "docker"), strings.Join([]string{
				"#!/bin/sh",
				`printf '%s\n' "$*" >> "$DOCKER_LOG"`,
				`if [ "$1" = info ]; then printf '29.0.0\n'; exit 0; fi`,
				`if [ "$1" = image ] && [ "$2" = inspect ]; then`,
				`  if [ "$DOCKER_IMAGE_PRESENT" = yes ]; then printf 'sha256:example\n'; exit 0; fi`,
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
				fakePackerOutputScript(),
			}, "\n"))
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("DOCKER_LOG", dockerLog)
			t.Setenv("DOCKER_IMAGE_PRESENT", test.imagePresent)
			t.Setenv("TEESTA_PACKER_LOG", packerLog)
			executable := useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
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

			args := []string{"build", "tdx", "--packer", packer, "--tools-dir", ".tools", "--output", "out", "--setting", `message=hello "seed"`, "--mount", "source=../source", "--cache-volume", "source-cache", "--privileged", "--device", "/dev/test-device"}
			if test.builderImage != "" {
				args = append(args, "--builder-image", test.builderImage)
			}
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "Guest tool: "+executable) || !strings.Contains(stdout.String(), "No payload: the image only runs the guest tool") {
				t.Fatalf("build did not select the running executable as the guest tool: %s", stdout.String())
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
			if test.imagePresent == "" && test.builderImage == "" && !strings.Contains(lines[2], "/packer/builder") {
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
			if !strings.Contains(buildCommands, `guest_tool_path=`) || strings.Contains(buildCommands, `guest_tool_path="`) || !strings.Contains(buildCommands, `output_dir=out`) {
				t.Fatalf("guest tool or output scalar variables were not passed correctly: %s", buildCommands)
			}
			if got := packerVarValue(t, buildCommands, "guest_tool_path"); got != executable || strings.Contains(buildCommands, "payload_source=") || strings.Contains(buildCommands, "payload_kind=") || strings.Contains(buildCommands, "demo") {
				t.Fatalf("the running executable was not passed as the guest tool of a build without a payload: %s", buildCommands)
			}
			if test.builderImage != "" && !strings.Contains(buildCommands, `builder_image=custom/builder:v1`) {
				t.Fatalf("explicit builder image was not passed: %s", buildCommands)
			}
			for _, line := range lines {
				if !strings.HasPrefix(line, root+"|.tools/packer.d|") {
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

func TestBuilderCommandPassesFamilyFeatures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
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
	extensionDir := filepath.Join(root, "builder-addon")
	writeExtensionTestFile(t, extensionDir, "builder.sh", "#!/bin/sh\n")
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
	code := run([]string{"builder", "--family", "tdx", "--extension", extensionDir, "--packer", packer, "--tools-dir", ".tools", "--feature", "feature_tdx_measure=false"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("builder returned %d: %s", code, stderr.String())
	}
	log, err := os.ReadFile(packerLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), `features={"feature_tdx_measure" = "false"}`) || !strings.Contains(string(log), `builder_extensions=["`+filepath.Join(extensionDir, "builder.sh")+`"]`) {
		t.Fatalf("builder variables were not passed: %s", log)
	}
}

func TestExternalFamilyExtensionCanListAndBuild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker and Packer commands use POSIX shell scripts")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	extensionDir := filepath.Join(root, "custom-family")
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
	writeExtensionTestFile(t, extensionDir, "builder.pkrvars.hcl", "family = \"custom-family\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	writeExtensionTestFile(t, extensionDir, "targets/custom-target.pkrvars.hcl", "target = \"custom-target\"\nfamily = \"custom-family\"\npayload_kind = \"dir\"\npayload_source = \"./app\"\n")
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
		t.Fatalf("list omitted external family target: %s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"build", "custom-target", "--extension", extensionDir, "--extension", addonDir,
		"--packer", packer, "--builder-image", "custom/custom-builder:dev", "--output", "out",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("external family build returned %d: %s", code, stderr.String())
	}
	log, err := os.ReadFile(packerLog)
	if err != nil {
		t.Fatal(err)
	}
	commands := string(log)
	if !strings.Contains(commands, "family_dir="+extensionDir) || !strings.Contains(commands, `extensions={"02-addon" = "`+addonDir+`"}`) {
		t.Fatalf("external family or add-on paths were not passed to Packer: %s", commands)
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
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nif [ \"$1\" = info ]; then echo 29.0.0; exit 0; fi\necho sha256:present\n")
	packer := filepath.Join(binDir, "packer")
	writeExecutable(t, packer, "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Packer v1.99.0'; exit 0; fi\nif [ \"$1\" = build ]; then exit 17; fi\n")
	t.Setenv("PATH", binDir)
	useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "tdx", "--packer", packer, "--builder-image", "custom:latest"}, &stdout, &stderr)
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

// useExecutable makes the CLI under test see itself as an executable built
// for goos/goarch whose file is an ELF binary for machine.
func useExecutable(t *testing.T, goos, goarch string, machine elf.Machine, dynamic bool) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executable := pipelinetest.WriteELF(t, filepath.Join(dir, "teesta"), machine, dynamic)
	oldExecutablePath, oldHostPlatform := executablePath, hostPlatform
	executablePath = func() (string, error) { return executable, nil }
	hostPlatform = func() (string, string) { return goos, goarch }
	t.Cleanup(func() { executablePath, hostPlatform = oldExecutablePath, oldHostPlatform })
	return executable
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
