package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var builderImagePattern = regexp.MustCompile(`^tee-builder-[a-z0-9-]+:[0-9a-f]{12}$`)

// builderImageLine returns the image of the "Builder image:" line, which has
// to be the last line of standard output when last is set.
func builderImageLine(t *testing.T, stdout string, last bool) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	for index, line := range lines {
		if image, found := strings.CutPrefix(line, "Builder image: "); found {
			if last && index != len(lines)-1 {
				t.Fatalf("the builder image is not the last line of standard output:\n%s", stdout)
			}
			return image
		}
	}
	t.Fatalf("standard output names no builder image:\n%s", stdout)
	return ""
}

func TestBuildMakesTheBuilderImageOfItsInputsAndReusesIt(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)

	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	image := builderImageLine(t, stdout, false)
	if !builderImagePattern.MatchString(image) || !strings.HasPrefix(image, "tee-builder-tdx:") {
		t.Fatalf("builder image = %q", image)
	}
	if !strings.Contains(stdout, "Building the builder image "+image+"\n") {
		t.Errorf("the build of the builder image was not announced:\n%s", stdout)
	}
	runs := fixture.builderRuns(t)
	if len(runs) != 1 {
		t.Fatalf("the builder template ran %d times, want 1: %q", len(runs), runs)
	}
	tag := strings.TrimPrefix(image, "tee-builder-tdx:")
	for _, want := range []string{"extensions/tdx/builder.pkrvars.hcl", "-var features={}", "-var image_tag=" + tag} {
		if !strings.Contains(runs[0], want) {
			t.Errorf("the builder run %q lacks %q", runs[0], want)
		}
	}
	if strings.Contains(runs[0], "layer=true") || strings.Contains(runs[0], "builder_extensions") {
		t.Errorf("the builder of the target ran as a layer: %s", runs[0])
	}
	if got := packerVarValue(t, fixture.packerBuild(t), "builder_image"); got != image {
		t.Errorf("the image build ran in %q, want %q", got, image)
	}
	// The image is looked up by the tag of its inputs, never as latest.
	docker, err := os.ReadFile(fixture.dockerLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docker), "image inspect --format {{.Id}} "+image) || strings.Contains(string(docker), "latest") {
		t.Errorf("Docker was asked for other images than %s:\n%s", image, docker)
	}

	// The same inputs: the image is reused.
	code, stdout, stderr = fixture.run("build", "tdx", "./payload")
	if code != 0 {
		t.Fatalf("second build returned %d: %s", code, stderr)
	}
	if got := builderImageLine(t, stdout, false); got != image {
		t.Errorf("second build ran in %q, want %q", got, image)
	}
	if strings.Contains(stdout, "Building the builder image") || len(fixture.builderRuns(t)) != 1 {
		t.Errorf("the builder image was built again: %q", fixture.builderRuns(t))
	}

	// A feature is an input of the image: another tag, and one more build.
	code, stdout, stderr = fixture.run("build", "tdx", "./payload", "--feature", "feature_tdx_measure=false")
	if code != 0 {
		t.Fatalf("build with a feature returned %d: %s", code, stderr)
	}
	featured := builderImageLine(t, stdout, false)
	if featured == image || !builderImagePattern.MatchString(featured) {
		t.Fatalf("builder image with a feature = %q, without = %q", featured, image)
	}
	runs = fixture.builderRuns(t)
	if len(runs) != 2 || !strings.Contains(runs[1], `-var features={"feature_tdx_measure" = "false"}`) {
		t.Fatalf("the feature did not reach the builder template: %q", runs)
	}
}

func TestBuildNoticesAChangedBuilderScript(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	if code, _, stderr := fixture.run("eject", "pipeline"); code != 0 {
		t.Fatalf("eject returned %d: %s", code, stderr)
	}
	build := func() string {
		t.Helper()
		code, stdout, stderr := fixture.run("build", "tdx", "./payload", "--pipeline-dir", "pipeline")
		if code != 0 {
			t.Fatalf("build returned %d: %s", code, stderr)
		}
		return builderImageLine(t, stdout, false)
	}
	// The exported pipeline has the builder files of the binary, and with
	// them the same image.
	code, stdout, stderr := fixture.run("build", "tdx", "./payload")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	embedded := builderImageLine(t, stdout, false)
	if exported := build(); exported != embedded {
		t.Fatalf("the exported pipeline builds in %q, the embedded one in %q", exported, embedded)
	}
	script := filepath.Join(fixture.root, "pipeline", "extensions", "tdx", "builder.sh")
	contents, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, append(contents, []byte("\napt-get install -y strace\n")...), 0755); err != nil {
		t.Fatal(err)
	}
	changed := build()
	if changed == embedded {
		t.Fatalf("a changed builder.sh gave the same builder image %q", changed)
	}
	if runs := fixture.builderRuns(t); len(runs) != 2 {
		t.Fatalf("the builder template ran %d times, want 2: %q", len(runs), runs)
	}
}

func TestAddOnBuilderScriptsRunOnTopOfTheBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t, "custom:latest")
	first := filepath.Join(fixture.root, "first")
	second := filepath.Join(fixture.root, "second")
	plain := filepath.Join(fixture.root, "plain")
	firstScript := writeExtensionTestFile(t, first, "builder.sh", "#!/bin/sh\necho first\n")
	secondScript := writeExtensionTestFile(t, second, "builder.sh", "#!/bin/sh\necho second\n")
	writeExtensionTestFile(t, plain, "init.sh", "echo plain\n")

	code, stdout, stderr := fixture.run("build", "tdx", "./payload", "--extension", first, "--extension", plain, "--extension", second)
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	derived := builderImageLine(t, stdout, false)
	runs := fixture.builderRuns(t)
	if len(runs) != 2 {
		t.Fatalf("the builder template ran %d times, want the image of the target and its layer: %q", len(runs), runs)
	}
	base := "tee-builder-tdx:" + packerVarValue(t, runs[0], "image_tag")
	if derived == base || !builderImagePattern.MatchString(derived) {
		t.Fatalf("derived image = %q, base image = %q", derived, base)
	}
	if strings.Contains(runs[0], "builder_extensions") || strings.Contains(runs[0], "layer=true") {
		t.Errorf("the image of the target was built with the scripts of the extensions: %s", runs[0])
	}
	for _, want := range []string{
		"-var layer=true", "-var base_image=" + base,
		`-var builder_extensions=["` + firstScript + `", "` + secondScript + `"]`,
		"-var image_tag=" + strings.TrimPrefix(derived, "tee-builder-tdx:"),
	} {
		if !strings.Contains(runs[1], want) {
			t.Errorf("the layer run %q lacks %q", runs[1], want)
		}
	}
	if strings.Contains(runs[1], "features=") {
		t.Errorf("a layer received features: %s", runs[1])
	}
	if !strings.Contains(stdout, "Running the builder scripts of 2 extension(s) on top of "+base+"\n") {
		t.Errorf("the layer was not announced:\n%s", stdout)
	}
	if got := packerVarValue(t, fixture.packerBuild(t), "builder_image"); got != derived {
		t.Errorf("the image build ran in %q, want the derived image %q", got, derived)
	}

	// The same base and scripts: nothing is built.
	if err := os.Remove(fixture.packerLog); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = fixture.run("build", "tdx", "./payload", "--extension", first, "--extension", plain, "--extension", second)
	if code != 0 || builderImageLine(t, stdout, false) != derived || len(fixture.builderRuns(t)) != 0 {
		t.Fatalf("second build returned %d, ran the builder template %q: %s%s", code, fixture.builderRuns(t), stdout, stderr)
	}

	// The scripts run in the order of the extensions, and the order names
	// the image.
	code, stdout, stderr = fixture.run("build", "tdx", "./payload", "--extension", second, "--extension", first)
	if code != 0 {
		t.Fatalf("build with the other order returned %d: %s", code, stderr)
	}
	reordered := builderImageLine(t, stdout, false)
	runs = fixture.builderRuns(t)
	if reordered == derived || len(runs) != 1 || !strings.Contains(runs[0], `-var builder_extensions=["`+secondScript+`", "`+firstScript+`"]`) {
		t.Fatalf("the other order of the extensions gave %q with the runs %q", reordered, runs)
	}

	// An image that --builder-image names is the base of the layer.
	if err := os.Remove(fixture.packerLog); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = fixture.run("build", "tdx", "./payload", "--extension", first, "--builder-image", "custom:latest")
	if code != 0 {
		t.Fatalf("build on a named builder image returned %d: %s", code, stderr)
	}
	onCustom := builderImageLine(t, stdout, false)
	runs = fixture.builderRuns(t)
	if len(runs) != 1 || !strings.Contains(runs[0], "-var layer=true -var base_image=custom:latest ") || onCustom == derived || !builderImagePattern.MatchString(onCustom) {
		t.Fatalf("the layer on a named image: %q, runs %q", onCustom, runs)
	}

	// Without add-on builder scripts a named image is used as it is.
	if err := os.Remove(fixture.packerLog); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = fixture.run("build", "tdx", "./payload", "--extension", plain, "--builder-image", "custom:latest")
	if code != 0 || builderImageLine(t, stdout, false) != "custom:latest" || len(fixture.builderRuns(t)) != 0 {
		t.Fatalf("build in a named image returned %d, ran %q: %s%s", code, fixture.builderRuns(t), stdout, stderr)
	}
	// The record names the image as the caller did, with its image ID.
	named := fixture.packerBuild(t)
	if ref, digest := packerVarValue(t, named, "builder_image_ref"), packerVarValue(t, named, "builder_image_digest"); ref != "custom:latest" || !registryDigestPattern.MatchString(digest) || strings.Contains(named, "builder_base_ref") {
		t.Errorf("the record of a named builder image: %q, %q in %s", ref, digest, named)
	}

	// A named image that the Docker daemon lacks cannot be the base of a layer.
	code, _, stderr = fixture.run("build", "tdx", "./payload", "--extension", first, "--builder-image", "absent:latest")
	if code != 1 || !strings.Contains(stderr, "the builder image absent:latest is not in the Docker daemon") {
		t.Fatalf("a layer on an absent image returned %d: %s", code, stderr)
	}
}

func TestBuildWithoutAPayloadPreparesTheBuilderImage(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	addon := filepath.Join(fixture.root, "addon")
	writeExtensionTestFile(t, addon, "builder.sh", "#!/bin/sh\n")

	for _, target := range []string{"tdx", "sev-snp", "cvm", "nitro", "cca", "optee", "trusty"} {
		code, stdout, stderr := fixture.run("build", target)
		if code != 0 {
			t.Fatalf("build %s without a payload returned %d: %s", target, code, stderr)
		}
		image := builderImageLine(t, stdout, true)
		if !builderImagePattern.MatchString(image) || !strings.HasPrefix(image, "tee-builder-"+target+":") {
			t.Errorf("%s: builder image = %q", target, image)
		}
		want := "No payload: prepared the builder image only. Name a directory or a binary after the target to build an image, as in `teesta build " + target + " ./app`\n"
		if stderr != want {
			t.Errorf("%s: standard error = %q, want %q", target, stderr, want)
		}
	}
	if runs := fixture.builderRuns(t); len(runs) != 7 {
		t.Errorf("the builder template ran %d times, want once per target: %q", len(runs), runs)
	}
	for _, command := range fixture.packerCommands(t) {
		if strings.HasPrefix(command, "build ") && strings.HasSuffix(command, "/images/build") {
			t.Errorf("an image was built without a payload: %s", command)
		}
	}
	if _, err := os.Stat(filepath.Join(fixture.root, "output")); !os.IsNotExist(err) {
		t.Errorf("a build without a payload touched the output directory: %v", err)
	}

	// The builder scripts of add-on extensions are part of what is prepared.
	code, stdout, stderr := fixture.run("build", "tdx", "--extension", addon)
	if code != 0 {
		t.Fatalf("build without a payload and with an add-on returned %d: %s", code, stderr)
	}
	derived := builderImageLine(t, stdout, true)
	runs := fixture.builderRuns(t)
	if len(runs) != 8 || !strings.Contains(runs[7], "-var layer=true") || derived != "tee-builder-tdx:"+packerVarValue(t, runs[7], "image_tag") {
		t.Fatalf("the layer of the add-on was not prepared: %q, runs %q", derived, runs)
	}
	// A named builder image is the answer as it is. The Docker daemon pulls
	// it when it does not have it.
	fixture.publish(t, "ghcr.io/example/builder:1")
	code, stdout, stderr = fixture.run("build", "tdx", "--builder-image", "ghcr.io/example/builder:1")
	if code != 0 || builderImageLine(t, stdout, true) != "ghcr.io/example/builder:1" || len(fixture.builderRuns(t)) != 8 {
		t.Fatalf("build without a payload in a named image returned %d: %s%s", code, stdout, stderr)
	}
	if !fixture.hasImage(t, "ghcr.io/example/builder:1") || !strings.Contains(stdout, "Pulling the builder image ghcr.io/example/builder:1\n") {
		t.Errorf("the named image was not pulled:\n%s", stdout)
	}
	code, _, stderr = fixture.run("build", "tdx", "--builder-image", "ghcr.io/example/missing:1")
	if code != 1 || !strings.Contains(stderr, "the builder image ghcr.io/example/missing:1 is not in the Docker daemon and could not be pulled") {
		t.Errorf("a named image that cannot be pulled returned %d: %s", code, stderr)
	}
	// An image that the caller names is not verified.
	if commands := fixture.cosignCommands(t); commands != nil {
		t.Errorf("cosign ran for named builder images: %q", commands)
	}
}

func TestBuildWithoutAPayloadRefusesWhatOnlyAnImageBuildTakes(t *testing.T) {
	fixture := newCommandFixture(t)
	fixture.useImageStore(t)
	hint := "name a directory or a binary after the target, as in `teesta build tdx ./app`; without one, the build only prepares the builder image"
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"an empty payload":            {[]string{"build", "tdx", ""}, "the payload is empty: name a directory or a binary after the target, or leave the payload out to prepare the builder image only"},
		"an empty option":             {[]string{"build", "tdx", "--payload", ""}, "the payload is empty"},
		"signing":                     {[]string{"build", "tdx", "--sign"}, "--sign needs a payload: " + hint},
		"verification":                {[]string{"build", "tdx", "--verify-payload", "--certificate-identity", "a", "--certificate-oidc-issuer", "b"}, "--verify-payload, --certificate-identity, --certificate-oidc-issuer need a payload: " + hint},
		"a payload kind":              {[]string{"build", "tdx", "--payload-kind", "binary"}, "--payload-kind needs a payload"},
		"a profile":                   {[]string{"build", "cvm", "--profile", "aws-ec2"}, "--profile needs a payload: name a directory or a binary after the target, as in `teesta build cvm ./app`"},
		"a setting":                   {[]string{"build", "tdx", "--setting", "kernel_cmdline=quiet"}, "--setting needs a payload"},
		"a mount":                     {[]string{"build", "tdx", "--mount", "data=./payload"}, "--mount needs a payload"},
		"an output":                   {[]string{"build", "tdx", "--output", "out"}, "--output needs a payload"},
		"the default output":          {[]string{"build", "tdx", "--output", "output"}, "--output needs a payload"},
		"a checksum list":             {[]string{"build", "tdx", "--checksums", "sha384"}, "--checksums needs a payload"},
		"privileges":                  {[]string{"build", "tdx", "--privileged"}, "--privileged needs a payload"},
		"a device":                    {[]string{"build", "tdx", "--device", "/dev/kvm"}, "--device needs a payload"},
		"a cache volume":              {[]string{"build", "tdx", "--cache-volume", "cache"}, "--cache-volume needs a payload"},
		"a cache path":                {[]string{"build", "tdx", "--cache-path", "./cache"}, "--cache-path needs a payload"},
		"several":                     {[]string{"build", "tdx", "--output", "out", "--sign"}, "--sign, --output need a payload"},
		"a feature and a named image": {[]string{"build", "tdx", "--feature", "feature_tdx_measure=false", "--builder-image", "custom:latest"}, "--feature cannot be combined with --builder-image"},
	} {
		code, stdout, stderr := fixture.run(test.args...)
		if code != 2 || !strings.Contains(stderr, test.want) {
			t.Errorf("%s: returned %d and %q, want exit 2 and %q", name, code, stderr, test.want)
		}
		if strings.Contains(stdout, "Builder image:") {
			t.Errorf("%s: a builder image was prepared: %s", name, stdout)
		}
	}
	if commands := fixture.packerCommands(t); commands != nil {
		t.Fatalf("Packer ran for a refused command line: %q", commands)
	}
	for _, path := range []string{"out", "output"} {
		if _, err := os.Stat(filepath.Join(fixture.root, path)); !os.IsNotExist(err) {
			t.Errorf("%s exists after refused command lines: %v", path, err)
		}
	}
}

func TestBuilderIsNoCommand(t *testing.T) {
	fixture := newCommandFixture(t)
	code, _, stderr := fixture.run("builder", "tdx")
	if code != 2 || !strings.Contains(stderr, `unknown command "builder"`) {
		t.Fatalf("builder returned %d: %s", code, stderr)
	}
	code, stdout, _ := fixture.run("help")
	if code != 0 || strings.Contains(stdout, "builder ") {
		t.Fatalf("the help lists a builder command:\n%s", stdout)
	}
	if fixture.packerCommands(t) != nil {
		t.Fatal("Packer ran")
	}
}
