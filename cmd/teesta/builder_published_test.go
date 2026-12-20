package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	publishedTDX        = "ghcr.io/shore-technologies/teesta/builder-tdx"
	releaseSignerPrefix = "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/"
)

// asRelease runs the test as the CLI of a version.
func asRelease(t *testing.T, value string) {
	t.Helper()
	previous := version
	version = value
	t.Cleanup(func() { version = previous })
}

func TestReleaseChannel(t *testing.T) {
	for _, test := range []struct {
		version, branch, instance string
	}{
		{"0.1.0", "release/0.1.0", "production"},
		{"0.1.7", "release/0.1.0", "production"},
		{"0.12.3-rc.4", "release/0.12.0", "production"},
		{"1.0.0", "release/1.0.0", "production"},
		{"1.4.2", "release/1.0.0", "production"},
		{"12.0.1-rc.1", "release/12.0.0", "production"},
		{"canary-0123456789ab", "main", "staging"},
		{"dev", "", ""},
		{"e2e", "", ""},
		{"", "", ""},
		{"v0.1.0", "", ""},
		{"0.1", "", ""},
		{"0.1.0-beta", "", ""},
		{"0.1.0-rc.1.2", "", ""},
		{"0.1.0+build", "", ""},
		{"canary", "", ""},
		{"canary-xyz", "", ""},
		{"canary-0123456789ab/../x", "", ""},
	} {
		branch, instance, released := releaseChannel(test.version)
		if branch != test.branch || instance != test.instance || released != (test.branch != "") {
			t.Errorf("releaseChannel(%q) = %q, %q, %t; want %q, %q", test.version, branch, instance, released, test.branch, test.instance)
		}
	}
}

func TestAReleaseBuildsInItsPublishedBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	digest := fixture.publish(t, publishedTDX+":0.3.1")
	pinned := publishedTDX + "@" + digest

	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if got := builderImageLine(t, stdout, false); got != pinned {
		t.Fatalf("builder image = %q, want the published image by its digest %q", got, pinned)
	}
	for _, want := range []string{"Pulling the builder image " + publishedTDX + ":0.3.1\n", "Verified the builder image " + pinned + " with cosign\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("standard output lacks %q:\n%s", want, stdout)
		}
	}
	if runs := fixture.builderRuns(t); len(runs) != 0 {
		t.Errorf("the builder image was built although it is published: %q", runs)
	}
	// The signature is verified on the digest, with the identity of the
	// workflow on the branch of the release line, on the production
	// instance.
	commands := fixture.cosignCommands(t)
	want := filepath.Join(fixture.cache, "sigstore") + "|unset|unset|verify --certificate-identity " + releaseSignerPrefix + "release/0.3.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com " + pinned
	if len(commands) != 1 || commands[0] != want {
		t.Fatalf("cosign ran %q, want %q", commands, want)
	}
	build := fixture.packerBuild(t)
	for name, value := range map[string]string{
		"builder_image": pinned, "builder_image_ref": publishedTDX + ":0.3.1", "builder_image_digest": digest,
	} {
		if got := packerVarValue(t, build, name); got != value {
			t.Errorf("the image build has %s=%q, want %q", name, got, value)
		}
	}
	if strings.Contains(build, "builder_base_ref") {
		t.Errorf("a build without add-on builder scripts names a base: %s", build)
	}
	marker, err := os.ReadFile(filepath.Join(fixture.cache, "builders", "tdx-0.3.1.json"))
	if err != nil || !strings.Contains(string(marker), `"reference": "`+publishedTDX+`:0.3.1"`) || !strings.Contains(string(marker), `"digest": "`+digest+`"`) {
		t.Fatalf("the verified digest was not remembered: %s, %v", marker, err)
	}

	// Later builds use the verified image without the registry and without
	// cosign.
	if err := os.Remove(fixture.registry); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, fixture.cosign, "#!/bin/sh\nexit 97\n")
	pulls := countPrefix(fixture.dockerCommands(t), "pull ")
	code, stdout, stderr = fixture.run("build", "tdx", "./payload")
	if code != 0 || builderImageLine(t, stdout, false) != pinned {
		t.Fatalf("second build returned %d: %s%s", code, stdout, stderr)
	}
	if countPrefix(fixture.dockerCommands(t), "pull ") != pulls || len(fixture.cosignCommands(t)) != 1 {
		t.Errorf("the second build asked the registry or cosign: %q, %q", fixture.dockerCommands(t), fixture.cosignCommands(t))
	}
}

func countPrefix(lines []string, prefix string) int {
	count := 0
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			count++
		}
	}
	return count
}

func TestWithoutAPayloadAReleasePreparesItsPublishedBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "1.2.0-rc.2")
	digest := fixture.publish(t, publishedTDX+":1.2.0-rc.2")
	code, stdout, stderr := fixture.run("build", "tdx")
	if code != 0 || builderImageLine(t, stdout, true) != publishedTDX+"@"+digest {
		t.Fatalf("build without a payload returned %d: %s%s", code, stdout, stderr)
	}
	commands := fixture.cosignCommands(t)
	if len(commands) != 1 || !strings.Contains(commands[0], "--certificate-identity "+releaseSignerPrefix+"release/1.0.0 ") {
		t.Fatalf("cosign ran %q, want the identity of the release line 1.0.0", commands)
	}
}

func TestACanaryVerifiesItsBuilderImageOnStaging(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "canary-0123456789ab")
	digest := fixture.publish(t, publishedTDX+":canary-0123456789ab")
	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 0 || builderImageLine(t, stdout, false) != publishedTDX+"@"+digest {
		t.Fatalf("build returned %d: %s%s", code, stdout, stderr)
	}
	staging := filepath.Join(fixture.cache, "sigstore-staging") + "|unset|unset|"
	commands := fixture.cosignCommands(t)
	want := []string{
		staging + "initialize --staging",
		staging + "verify --certificate-identity " + releaseSignerPrefix + "main --certificate-oidc-issuer https://token.actions.githubusercontent.com " + publishedTDX + "@" + digest,
	}
	if len(commands) != 2 || commands[0] != want[0] || commands[1] != want[1] {
		t.Fatalf("cosign ran %q, want %q", commands, want)
	}
	if !strings.Contains(stdout, "with cosign (the Sigstore staging instance)") {
		t.Errorf("the verification does not name the staging instance:\n%s", stdout)
	}
}

func TestAPublishedBuilderImageThatCannotBePulledIsBuiltHere(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	// The registry has the image of another version only.
	fixture.publish(t, publishedTDX+":0.3.0")

	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	image := builderImageLine(t, stdout, false)
	if !builderImagePattern.MatchString(image) {
		t.Fatalf("builder image = %q, want an image that was built here", image)
	}
	if !strings.Contains(stderr, "The published builder image is not available (pull "+publishedTDX+":0.3.1: Error response from daemon: manifest for "+publishedTDX+":0.3.1 not found: manifest unknown); building the builder image of tdx on this machine\n") {
		t.Errorf("the notice is missing: %s", stderr)
	}
	if len(fixture.builderRuns(t)) != 1 || len(fixture.cosignCommands(t)) != 0 {
		t.Errorf("builder runs %q, cosign %q", fixture.builderRuns(t), fixture.cosignCommands(t))
	}
	build := fixture.packerBuild(t)
	if got := packerVarValue(t, build, "builder_image_ref"); got != image {
		t.Errorf("the record names %q, want %q", got, image)
	}
	if got := packerVarValue(t, build, "builder_image_digest"); !registryDigestPattern.MatchString(got) {
		t.Errorf("the record has the image ID %q", got)
	}
	if _, err := os.Stat(filepath.Join(fixture.cache, "builders")); !os.IsNotExist(err) {
		t.Errorf("an image that was not verified was remembered: %v", err)
	}
}

func TestAPublishedBuilderImageWithoutAVerifiedSignatureStopsTheBuild(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	digest := fixture.publish(t, publishedTDX+":0.3.1")
	// The stand-in cosign accepts another signer only.
	t.Setenv("TEESTA_TEST_EXPECTED_IDENTITY", "https://github.com/someone/else/.github/workflows/publish.yml@refs/heads/main")

	for _, args := range [][]string{{"build", "tdx", "./payload"}, {"build", "tdx"}} {
		code, stdout, stderr := fixture.run(args...)
		if code != 1 {
			t.Fatalf("%v returned %d: %s", args, code, stderr)
		}
		want := "the signature of the builder image " + publishedTDX + "@" + digest + " was not verified for the signer " + releaseSignerPrefix + "release/0.3.0: the image was removed from the Docker daemon and nothing was built"
		if !strings.Contains(stderr, want) {
			t.Errorf("%v: standard error %q lacks %q", args, stderr, want)
		}
		if strings.Contains(stdout, "Builder image:") || strings.Contains(stdout, "Building the builder image") {
			t.Errorf("%v: a builder image was used after a failed verification:\n%s", args, stdout)
		}
		if fixture.hasImage(t, publishedTDX+":0.3.1") {
			t.Errorf("%v: the image whose signature was not verified is still in the Docker daemon", args)
		}
	}
	for _, command := range fixture.packerCommands(t) {
		if strings.HasPrefix(command, "build ") {
			t.Errorf("Packer built after a failed verification: %s", command)
		}
	}
	for _, path := range []string{filepath.Join(fixture.cache, "builders"), filepath.Join(fixture.root, "output")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed verification: %v", path, err)
		}
	}
}

func TestAReleaseNeedsCosignForItsPublishedBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	fixture.publish(t, publishedTDX+":0.3.1")
	if err := os.Remove(fixture.cosign); err != nil {
		t.Fatal(err)
	}
	// The PATH of the test machine may hold a cosign of its own.
	t.Setenv("PATH", filepath.Join(fixture.root, "bin"))
	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 1 || !strings.Contains(stderr, "- cosign: cosign is not in the PATH") {
		t.Fatalf("build without cosign returned %d: %s%s", code, stdout, stderr)
	}
	if countPrefix(fixture.dockerCommands(t), "pull ") != 0 || fixture.packerCommands(t) != nil {
		t.Errorf("something was pulled or built without cosign: %q, %q", fixture.dockerCommands(t), fixture.packerCommands(t))
	}
}

func TestBuildsThatDoNotFitThePublishedBuilderImageMakeTheirOwn(t *testing.T) {
	extension := func(t *testing.T, root string) string {
		t.Helper()
		dir := filepath.Join(root, "custom-target")
		writeExtensionTestFile(t, dir, "builder.sh", "#!/bin/sh\n")
		writeExtensionTestFile(t, dir, "pipeline.sh", "#!/bin/sh\n")
		writeExtensionTestFile(t, dir, "builder.pkrvars.hcl", "target = \"custom-target\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
		writeExtensionTestFile(t, dir, "target.pkrvars.hcl", "target = \"custom-target\"\npayload_kind = \"dir\"\npayload_source = \"\"\npayload_required = true\n")
		return dir
	}
	for name, test := range map[string]struct {
		version string
		args    func(t *testing.T, fixture commandFixture) []string
		tag     string
	}{
		"a development build": {version: "dev", args: func(*testing.T, commandFixture) []string { return []string{"build", "tdx", "./payload"} }},
		"a feature": {version: "0.3.1", args: func(*testing.T, commandFixture) []string {
			return []string{"build", "tdx", "./payload", "--feature", "feature_tdx_measure=false"}
		}},
		"the target of an extension": {version: "0.3.1", tag: "tee-builder-custom-target:", args: func(t *testing.T, fixture commandFixture) []string {
			return []string{"build", "custom-target", "./payload", "--extension", extension(t, fixture.root)}
		}},
		"an exported pipeline with a changed builder script": {version: "0.3.1", args: func(t *testing.T, fixture commandFixture) []string {
			if code, _, stderr := fixture.run("eject", "pipeline"); code != 0 {
				t.Fatalf("eject returned %d: %s", code, stderr)
			}
			script := filepath.Join(fixture.root, "pipeline", "extensions", "tdx", "builder.sh")
			contents, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(script, append(contents, '\n'), 0755); err != nil {
				t.Fatal(err)
			}
			return []string{"build", "tdx", "./payload", "--pipeline-dir", "pipeline"}
		}},
		"an exported pipeline with changed builder variables": {version: "0.3.1", args: func(t *testing.T, fixture commandFixture) []string {
			if code, _, stderr := fixture.run("eject", "pipeline"); code != 0 {
				t.Fatalf("eject returned %d: %s", code, stderr)
			}
			vars := filepath.Join(fixture.root, "pipeline", "extensions", "tdx", "builder.pkrvars.hcl")
			contents, err := os.ReadFile(vars)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(vars, append(contents, []byte("# local note\n")...), 0644); err != nil {
				t.Fatal(err)
			}
			return []string{"build", "tdx", "./payload", "--pipeline-dir", "pipeline"}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			fixture.useImageStore(t)
			asRelease(t, test.version)
			fixture.publish(t, publishedTDX+":"+test.version)
			fixture.publish(t, "ghcr.io/shore-technologies/teesta/builder-custom-target:"+test.version)
			code, stdout, stderr := fixture.run(test.args(t, fixture)...)
			if code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr)
			}
			image := builderImageLine(t, stdout, false)
			prefix := test.tag
			if prefix == "" {
				prefix = "tee-builder-tdx:"
			}
			if !builderImagePattern.MatchString(image) || !strings.HasPrefix(image, prefix) {
				t.Errorf("builder image = %q, want one that was built here", image)
			}
			if countPrefix(fixture.dockerCommands(t), "pull ") != 0 || fixture.cosignCommands(t) != nil || len(fixture.builderRuns(t)) != 1 {
				t.Errorf("pulls %q, cosign %q, builder runs %q", fixture.dockerCommands(t), fixture.cosignCommands(t), fixture.builderRuns(t))
			}
			if strings.Contains(stderr, "not available") {
				t.Errorf("a notice about a published image for a build that has none: %s", stderr)
			}
		})
	}
}

func TestAnExportedPipelineWithTheBuilderFilesOfTheReleaseUsesThePublishedImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	digest := fixture.publish(t, publishedTDX+":0.3.1")
	if code, _, stderr := fixture.run("eject", "pipeline"); code != 0 {
		t.Fatalf("eject returned %d: %s", code, stderr)
	}
	// A change outside the builder files does not change the builder image.
	stage := filepath.Join(fixture.root, "pipeline", "extensions", "tdx", "10-payload.sh")
	contents, err := os.ReadFile(stage)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stage, append(contents, []byte("\n# changed\n")...), 0755); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := fixture.run("build", "tdx", "./payload", "--pipeline-dir", "pipeline")
	if code != 0 || builderImageLine(t, stdout, false) != publishedTDX+"@"+digest {
		t.Fatalf("build returned %d: %s%s", code, stdout, stderr)
	}
}

func TestAddOnBuilderScriptsRunOnTopOfThePublishedBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	asRelease(t, "0.3.1")
	digest := fixture.publish(t, publishedTDX+":0.3.1")
	pinned := publishedTDX + "@" + digest
	addon := filepath.Join(fixture.root, "addon")
	script := writeExtensionTestFile(t, addon, "builder.sh", "#!/bin/sh\n")

	code, stdout, stderr := fixture.run("build", "tdx", "./payload", "--extension", addon)
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	derived := builderImageLine(t, stdout, false)
	runs := fixture.builderRuns(t)
	if len(runs) != 1 || !builderImagePattern.MatchString(derived) {
		t.Fatalf("derived image %q, builder runs %q", derived, runs)
	}
	for _, want := range []string{"-var layer=true", "-var base_image=" + pinned + " ", `-var builder_extensions=["` + script + `"]`} {
		if !strings.Contains(runs[0], want) {
			t.Errorf("the layer run %q lacks %q", runs[0], want)
		}
	}
	build := fixture.packerBuild(t)
	for name, value := range map[string]string{
		"builder_image": derived, "builder_image_ref": derived,
		"builder_base_ref": publishedTDX + ":0.3.1", "builder_base_digest": digest,
	} {
		if got := packerVarValue(t, build, name); got != value {
			t.Errorf("the image build has %s=%q, want %q", name, got, value)
		}
	}
	// The derived image is local: the record names its image ID.
	if got := packerVarValue(t, build, "builder_image_digest"); !registryDigestPattern.MatchString(got) || got == digest {
		t.Errorf("the record of the derived image has the digest %q", got)
	}
	if len(fixture.cosignCommands(t)) != 1 {
		t.Errorf("the base was not verified once: %q", fixture.cosignCommands(t))
	}
}
