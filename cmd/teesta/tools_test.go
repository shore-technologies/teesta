package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// onlyDockerInPath leaves a PATH that has Docker and neither Packer nor
// cosign.
func onlyDockerInPath(t *testing.T, fixture commandFixture) {
	t.Helper()
	dir := filepath.Join(fixture.root, "only-docker")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	docker, err := os.ReadFile(filepath.Join(fixture.root, "bin", "docker"))
	if err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(dir, "docker"), string(docker))
	t.Setenv("PATH", dir)
}

func TestBuildAndSignUseTheToolsOfThePath(t *testing.T) {
	fixture := newCommandFixture(t)

	code, _, stderr := fixture.run("build", "tdx", "--payload", "./payload", "--builder-image", "custom:latest", "--sign", "--identity-token", "job-token")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if fixture.packerBuild(t) == "" || len(fixture.cosignCommands(t)) != 2 {
		t.Fatalf("the tools of the PATH did not run: %q, %q", fixture.packerCommands(t), fixture.cosignCommands(t))
	}
	// A tool of the PATH is used without a word, whatever release of the
	// major version it is: the stand-in Packer reports 1.99.0.
	if strings.Contains(stderr, "Using Packer") || strings.Contains(stderr, "Using cosign") {
		t.Errorf("a usable tool of the PATH was announced: %s", stderr)
	}
	// The cache directory holds the pipeline, the Packer plugins and the
	// trust data of cosign. No tool is installed there.
	if pipelines, err := filepath.Glob(filepath.Join(fixture.cache, "pipeline-*")); err != nil || len(pipelines) != 1 {
		t.Errorf("the cache directory does not hold the pipeline of the build: %v, %v", pipelines, err)
	}
	for _, pattern := range []string{"packer-*", "cosign-*"} {
		if installed, err := filepath.Glob(filepath.Join(fixture.cache, pattern)); err != nil || len(installed) != 0 {
			t.Errorf("a tool was installed under the cache directory: %v, %v", installed, err)
		}
	}
	// The project directory holds the output and nothing of the CLI.
	for _, name := range []string{".tools", ".teesta"} {
		if _, err := os.Stat(filepath.Join(fixture.root, name)); !os.IsNotExist(err) {
			t.Errorf("the build wrote %s into the project directory: %v", name, err)
		}
	}
}

func TestNamedToolsRunInPlaceOfThoseOfThePath(t *testing.T) {
	fixture := newCommandFixture(t)
	named := filepath.Join(fixture.root, "named")
	if err := os.Mkdir(named, 0755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(fixture.root, "named.log")
	t.Setenv("TEESTA_NAMED_LOG", log)
	// Copies of the stand-in tools that also log their use to a file of
	// their own.
	for tool, source := range map[string]string{"packer-1": fixture.packer, "cosign-3": fixture.cosign} {
		script, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		marked := strings.Replace(string(script), "#!/bin/sh\n", "#!/bin/sh\nprintf '"+tool+" %s\\n' \"$1\" >> \"$TEESTA_NAMED_LOG\"\n", 1)
		writeExecutable(t, filepath.Join(named, tool), marked)
	}
	// The tools of the PATH would stop the build.
	writeExecutable(t, fixture.packer, "#!/bin/sh\nexit 97\n")
	writeExecutable(t, fixture.cosign, "#!/bin/sh\nexit 97\n")

	code, _, stderr := fixture.run("build", "tdx", "--payload", "./payload", "--builder-image", "custom:latest",
		"--packer", filepath.Join(named, "packer-1"), "--cosign", filepath.Join(named, "cosign-3"), "--sign", "--identity-token", "job-token")
	if code != 0 {
		t.Fatalf("build with named tools returned %d: %s", code, stderr)
	}
	used, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"packer-1 build\n", "cosign-3 sign-blob\n", "cosign-3 attest-blob\n"} {
		if !strings.Contains(string(used), want) {
			t.Errorf("the named tools ran %q, which lacks %q", used, want)
		}
	}
}

func TestCommandsStopBeforeAnyWorkWhenAToolIsMissing(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	onlyDockerInPath(t, fixture)
	const (
		noPacker = "packer is not in the PATH; install Packer 1.x (https://developer.hashicorp.com/packer/install) or name its executable with --packer PATH"
		noCosign = "cosign is not in the PATH; install cosign 3.x (https://docs.sigstore.dev/cosign/system_config/installation/) or name its executable with --cosign PATH"
	)

	// A build names every missing tool in one pass.
	code, _, stderr := fixture.run("build", "tdx", "--payload", "./payload", "--builder-image", "custom:latest", "--output", "built", "--sign", "--identity-token", "job-token")
	if code != 1 {
		t.Fatalf("build without Packer and cosign returned %d: %s", code, stderr)
	}
	for _, want := range []string{"required prerequisites are unavailable", "- Packer: " + noPacker, "- cosign: " + noCosign} {
		if !strings.Contains(stderr, want) {
			t.Errorf("build reported %q, which lacks %q", stderr, want)
		}
	}
	if strings.Contains(stderr, "Docker:") {
		t.Errorf("Docker is installed and was reported: %s", stderr)
	}
	for _, path := range []string{fixture.cache, filepath.Join(fixture.root, "built")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s exists although the build stopped at its prerequisites: %v", path, err)
		}
	}

	// A build that does not sign needs no cosign.
	code, _, stderr = fixture.run("build", "tdx", "--payload", "./payload", "--builder-image", "custom:latest")
	if code != 1 || !strings.Contains(stderr, noPacker) || strings.Contains(stderr, "cosign") {
		t.Errorf("build without signing returned %d: %s", code, stderr)
	}

	bundle := filepath.Join(dir, "SHA256SUMS.sigstore.json")
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr = fixture.run("sign", dir, "--identity-token", "job-token")
	if code != 1 || !strings.Contains(stderr, noCosign) {
		t.Errorf("sign without cosign returned %d: %s", code, stderr)
	}
	if after, err := os.ReadFile(bundle); err != nil || string(after) != string(before) {
		t.Errorf("sign without cosign changed the signature bundle: %v", err)
	}
	code, stdout, stderr := fixture.run(append([]string{"verify", dir}, testIdentity...)...)
	if code != 1 || !strings.Contains(stderr, noCosign) || strings.Contains(stdout, "Verified") {
		t.Errorf("verify without cosign returned %d: %s%s", code, stdout, stderr)
	}
	if _, err := os.Stat(fixture.cache); !os.IsNotExist(err) {
		t.Errorf("the cache directory exists although no command had its tools: %v", err)
	}
}

func TestAToolOfAnUnsupportedMajorVersionIsRefused(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, false)

	writeExecutable(t, fixture.packer, "#!/bin/sh\necho 'Packer v2.0.0'\n")
	code, _, stderr := fixture.run("build", "tdx", "--payload", "./payload", "--builder-image", "custom:latest")
	if code != 1 || !strings.Contains(stderr, "Packer: "+fixture.packer+": version 2.0.0 is not a 1.x release; install Packer 1.x") {
		t.Errorf("build with Packer 2 returned %d: %s", code, stderr)
	}

	writeExecutable(t, fixture.cosign, "#!/bin/sh\nprintf 'GitVersion: v2.6.1\\n'\n")
	code, _, stderr = fixture.run("sign", dir, "--identity-token", "job-token")
	if code != 1 || !strings.Contains(stderr, "cosign: "+fixture.cosign+": version 2.6.1 is not a 3.x release; install cosign 3.x") {
		t.Errorf("sign with cosign 2 returned %d: %s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS.sigstore.json")); !os.IsNotExist(err) {
		t.Errorf("a refused cosign wrote a signature bundle: %v", err)
	}
}

func TestSelectCosignRecordsTheVersionOfTheCosignInUse(t *testing.T) {
	fixture := newCommandFixture(t)
	writeExecutable(t, fixture.cosign, "#!/bin/sh\nprintf 'GitVersion: v3.0.4\\n'\n")
	path, version, err := selectCosign(context.Background(), "", false)
	if err != nil || path != fixture.cosign || version != "3.0.4" {
		t.Fatalf("cosign of the PATH: path = %q, version = %q, err = %v", path, version, err)
	}
	// A cosign that --cosign names follows the same rule.
	path, version, err = selectCosign(context.Background(), fixture.cosign, false)
	if err != nil || path != fixture.cosign || version != "3.0.4" {
		t.Fatalf("named cosign: path = %q, version = %q, err = %v", path, version, err)
	}
	// Another major version, or a build from a branch, needs the opt-in, and
	// the opt-in needs a cosign that is named.
	for _, reported := range []string{"2.6.1", "3.2.0-12-gabcdef"} {
		writeExecutable(t, fixture.cosign, "#!/bin/sh\nprintf 'GitVersion: v"+reported+"\\n'\n")
		if _, _, err := selectCosign(context.Background(), "", false); err == nil {
			t.Errorf("cosign %s of the PATH was accepted", reported)
		}
		if _, _, err := selectCosign(context.Background(), fixture.cosign, false); err == nil {
			t.Errorf("a named cosign %s was accepted without --allow-unpinned-cosign", reported)
		}
		if _, version, err := selectCosign(context.Background(), fixture.cosign, true); err != nil || version != reported {
			t.Errorf("a named cosign %s with --allow-unpinned-cosign: version = %q, err = %v", reported, version, err)
		}
		if _, _, err := selectCosign(context.Background(), "", true); err == nil || !strings.Contains(err.Error(), "--allow-unpinned-cosign requires --cosign PATH") {
			t.Errorf("--allow-unpinned-cosign without --cosign: %v", err)
		}
	}
}

// Packer mounts a directory below its configuration directory into the build
// container; Docker takes a relative path there as the name of a volume.
func TestPackerRunsWithAnAbsoluteConfigurationDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, cacheDir := range []string{".teesta", "./cache", "cache"} {
		for _, item := range packerEnvironment(cacheDir) {
			key, value, _ := strings.Cut(item, "=")
			if (key == "PACKER_CONFIG_DIR" || key == "PACKER_PLUGIN_PATH") && !filepath.IsAbs(value) {
				t.Errorf("the cache directory %s gives %s", cacheDir, item)
			}
		}
	}
}
