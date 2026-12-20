package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestListShowsTheProfilesOfATarget(t *testing.T) {
	code, stdout, stderr := runCLI("list")
	if code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr)
	}
	for _, line := range []string{
		"cca             profiles: qemu\n",
		"cvm             profiles: aws-ec2 aws-snp gcp-tdx gcp-snp azure-snp azure-tdx qemu\n",
		"nitro           profiles: qemu\n",
		"optee           profiles: qemu\n",
		"sev-snp         profiles: qemu\n",
		"tdx             profiles: qemu\n",
		"trusty          profiles: imx95 qemu\n",
	} {
		if !strings.Contains(stdout, line) {
			t.Errorf("list has no line %q:\n%s", line, stdout)
		}
	}
}

func TestBuildSelectsProfiles(t *testing.T) {
	fixture := newCommandFixture(t)
	base := []string{"--payload", "./payload", "--packer", fixture.packer, "--builder-image", "custom:latest"}
	code, stdout, stderr := fixture.run(append([]string{"build", "cvm", "--profile", "azure-snp", "--profile", "aws-ec2"}, base...)...)
	if code != 0 {
		t.Fatalf("build returned %d: %s%s", code, stdout, stderr)
	}
	// The order of the target, whatever the order of the options.
	if build := fixture.packerBuild(t); !strings.Contains(build, `"profiles" = "aws-ec2,azure-snp"`) {
		t.Fatalf("the build does not carry the selected profiles: %s", build)
	}
	// The profile that is no service is selected like one, alone or with services.
	for selection, want := range map[string]string{"qemu": "qemu", "qemu,aws-snp": "aws-snp,qemu"} {
		args := []string{"build", "cvm"}
		for _, profile := range strings.Split(selection, ",") {
			args = append(args, "--profile", profile)
		}
		if code, _, stderr := fixture.run(append(args, base...)...); code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, stderr)
		}
		if build := lastPackerCommand(t, fixture); !strings.Contains(build, `"profiles" = "`+want+`"`) {
			t.Fatalf("the build does not carry the profiles %s: %s", want, build)
		}
	}
	// Every built-in target has a profile; the target of an extension has none.
	plain := filepath.Join(fixture.root, "plain-target")
	writeExtensionTestFile(t, plain, "builder.sh", "#!/bin/sh\n")
	writeExtensionTestFile(t, plain, "pipeline.sh", "#!/bin/sh\n")
	writeExtensionTestFile(t, plain, "builder.pkrvars.hcl", "target = \"plain-target\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	writeExtensionTestFile(t, plain, "target.pkrvars.hcl", "target = \"plain-target\"\npayload_kind = \"dir\"\npayload_source = \"\"\npayload_required = true\n")
	before := len(fixture.packerCommands(t))
	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"unknown profile":         {[]string{"build", "cvm", "--profile", "nope"}, `target cvm has no profile "nope"; its profiles are: aws-ec2, aws-snp, gcp-tdx, gcp-snp, azure-snp, azure-tdx, qemu`},
		"profile given twice":     {[]string{"build", "cvm", "--profile", "aws-ec2", "--profile", "aws-ec2"}, "more than once"},
		"profile and setting":     {[]string{"build", "cvm", "--profile", "aws-ec2", "--setting", "profiles=aws-snp"}, "--profile cannot be combined with the setting profiles"},
		"profile of another":      {[]string{"build", "sev-snp", "--profile", "aws-ec2"}, `target sev-snp has no profile "aws-ec2"; its profiles are: qemu`},
		"target without profiles": {[]string{"build", "plain-target", "--extension", plain, "--profile", "qemu"}, "target plain-target has no profiles"},
	} {
		code, _, stderr := fixture.run(append(item.args, base...)...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if after := len(fixture.packerCommands(t)); after != before {
		t.Fatalf("usage errors ran Packer %d times", after-before)
	}
}

func TestBuildOfATargetWithOneProfileNeedsAChoice(t *testing.T) {
	fixture := newCommandFixture(t)
	base := []string{"./payload", "--packer", fixture.packer, "--builder-image", "custom:latest"}
	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"no profile":   {[]string{"build", "trusty"}, "target trusty needs a profile: pass --profile imx95 or --profile qemu"},
		"two profiles": {[]string{"build", "trusty", "--profile", "qemu", "--profile", "imx95"}, "target trusty builds one profile at a time"},
	} {
		code, _, stderr := fixture.run(append(item.args, base...)...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if commands := fixture.packerCommands(t); commands != nil {
		t.Fatalf("Packer ran for a build without one profile: %q", commands)
	}
	for _, args := range [][]string{
		{"build", "trusty", "--profile", "imx95"},
		{"build", "trusty", "--setting", "profiles=qemu"},
	} {
		code, _, stderr := fixture.run(append(args, base...)...)
		if code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, stderr)
		}
	}
	if build := lastPackerCommand(t, fixture); !strings.Contains(build, `"profiles" = "qemu"`) {
		t.Fatalf("the build does not carry the profile of the setting: %s", build)
	}
}

func TestBuildWithAnOptionalProfile(t *testing.T) {
	for _, target := range []string{"nitro", "sev-snp", "tdx"} {
		fixture := newCommandFixture(t)
		base := []string{"./payload", "--packer", fixture.packer, "--builder-image", "custom:latest"}
		if code, _, stderr := fixture.run(append([]string{"build", target}, base...)...); code != 0 {
			t.Fatalf("build %s returned %d: %s", target, code, stderr)
		}
		if build := fixture.packerBuild(t); strings.Contains(build, "profiles") {
			t.Fatalf("a build of %s without a profile selected one: %s", target, build)
		}
		if code, _, stderr := fixture.run(append([]string{"build", target, "--profile", "qemu"}, base...)...); code != 0 {
			t.Fatalf("build %s returned %d: %s", target, code, stderr)
		}
		if build := lastPackerCommand(t, fixture); !strings.Contains(build, `"profiles" = "qemu"`) {
			t.Fatalf("the build of %s does not carry the qemu profile: %s", target, build)
		}
	}
}

func TestBuildOfATargetWithOneProfileOfAllMakesIt(t *testing.T) {
	fixture := newCommandFixture(t)
	base := []string{"./payload", "--packer", fixture.packer, "--builder-image", "custom:latest"}
	// The target file selects the profile: a plain build passes no selection.
	if code, _, stderr := fixture.run(append([]string{"build", "cca"}, base...)...); code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if build := fixture.packerBuild(t); strings.Contains(build, "profiles") {
		t.Fatalf("a plain build overrides the profiles of the target: %s", build)
	}
	if code, _, stderr := fixture.run(append([]string{"build", "cca", "--profile", "qemu"}, base...)...); code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if build := lastPackerCommand(t, fixture); !strings.Contains(build, `"profiles" = "qemu"`) {
		t.Fatalf("the build does not carry the qemu profile: %s", build)
	}
	before := len(fixture.packerCommands(t))
	code, _, stderr := fixture.run(append([]string{"build", "cca", "--profile", "imx95"}, base...)...)
	if code != 2 || !strings.Contains(stderr, `target cca has no profile "imx95"; its profiles are: qemu`) {
		t.Errorf("an unknown profile returned %d: %s", code, stderr)
	}
	if after := len(fixture.packerCommands(t)); after != before {
		t.Fatalf("a usage error ran Packer %d times", after-before)
	}
}

// lastPackerCommand returns the most recent Packer invocation of a test that
// runs more than one build.
func lastPackerCommand(t *testing.T, fixture commandFixture) string {
	t.Helper()
	commands := fixture.packerCommands(t)
	if len(commands) == 0 {
		t.Fatal("Packer did not run")
	}
	return commands[len(commands)-1]
}
