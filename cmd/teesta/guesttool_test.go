package main

import (
	"debug/elf"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/pipeline/pipelinetest"
)

func TestBuildFailsWhenTheExecutableCannotBeTheGuestTool(t *testing.T) {
	for _, test := range []struct {
		name, target, goos, goarch string
		machine                    elf.Machine
		dynamic                    bool
		wantAsset, wantReason      string
	}{
		{name: "macOS executable", target: "tdx", goos: "darwin", goarch: "arm64", machine: elf.EM_AARCH64, wantAsset: "teesta-linux-amd64", wantReason: "built for darwin/arm64 and the guest runs linux/amd64"},
		{name: "x86_64 executable for an aarch64 guest", target: "cca-emu", goos: "linux", goarch: "amd64", machine: elf.EM_X86_64, wantAsset: "teesta-linux-arm64", wantReason: "built for linux/amd64 and the guest runs linux/arm64"},
		{name: "aarch64 executable for an enclave", target: "nitro", goos: "linux", goarch: "arm64", machine: elf.EM_AARCH64, wantAsset: "teesta-linux-amd64", wantReason: "built for linux/arm64 and the guest runs linux/amd64"},
		{name: "dynamically linked executable", target: "sev-snp", goos: "linux", goarch: "amd64", machine: elf.EM_X86_64, dynamic: true, wantAsset: "teesta-linux-amd64", wantReason: "dynamically linked"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			useExecutable(t, test.goos, test.goarch, test.machine, test.dynamic)
			// A payload of the caller does not replace the guest tool.
			code, _, stderr := fixture.run("build", test.target, "--payload", "./payload", "--packer", fixture.packer, "--builder-image", "custom:latest")
			if code != 2 {
				t.Fatalf("build returned %d, want 2: %s", code, stderr)
			}
			for _, want := range []string{
				"packages the teesta guest tool into its image",
				test.wantReason,
				"Download the release asset " + test.wantAsset,
				"https://github.com/shore-technologies/teesta/releases",
				"--guest-tool " + test.wantAsset,
			} {
				if !strings.Contains(stderr, want) {
					t.Errorf("message does not mention %q:\n%s", want, stderr)
				}
			}
			if commands := fixture.packerCommands(t); commands != nil {
				t.Fatalf("Packer ran without a guest tool: %q", commands)
			}
		})
	}
}

func TestBuildPackagesTheRunningExecutableAsTheGuestTool(t *testing.T) {
	for _, test := range []struct {
		target, goarch string
		machine        elf.Machine
	}{
		{"tdx", "amd64", elf.EM_X86_64},
		{"sev-snp", "amd64", elf.EM_X86_64},
		{"nitro", "amd64", elf.EM_X86_64},
		{"nitro-emu", "amd64", elf.EM_X86_64},
		{"cca-emu", "arm64", elf.EM_AARCH64},
	} {
		t.Run(test.target, func(t *testing.T) {
			fixture := newCommandFixture(t)
			executable := useExecutable(t, "linux", test.goarch, test.machine, false)
			code, stdout, stderr := fixture.run("build", test.target, "--packer", fixture.packer, "--builder-image", "custom:latest")
			if code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr)
			}
			if !strings.Contains(stdout, "Guest tool: "+executable) || !strings.Contains(stdout, "No payload: the image only runs the guest tool") {
				t.Errorf("build did not report the guest tool and the missing payload: %s", stdout)
			}
			build := fixture.packerBuild(t)
			if got := packerVarValue(t, build, "guest_tool_path"); got != executable {
				t.Fatalf("guest_tool_path = %q, want %q", got, executable)
			}
			for _, unwanted := range []string{"payload_source=", "payload_kind=", "payload_ref=", "demo"} {
				if strings.Contains(build, unwanted) {
					t.Errorf("a build without a payload passed %q: %s", unwanted, build)
				}
			}
		})
	}
}

func TestBuildWithAPayloadKeepsTheGuestTool(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "directory", args: []string{"--payload", "./payload"}, want: "-var payload_source=./payload "},
		{name: "binary", args: []string{"--payload", "./app.bin", "--payload-kind", "binary"}, want: "-var payload_source=./app.bin -var payload_kind=binary "},
		{name: "image", args: []string{"--payload", "registry.example/app:1.0", "--payload-kind", "image"}, want: "-var payload_source=registry.example/app:1.0 -var payload_kind=image "},
		{name: "a teesta release binary is a payload like any other", args: []string{"--payload", "teesta-linux-amd64", "--payload-kind", "binary"}, want: "-var payload_source=teesta-linux-amd64 -var payload_kind=binary "},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCommandFixture(t)
			executable := useExecutable(t, "linux", "amd64", elf.EM_X86_64, false)
			args := append([]string{"build", "tdx", "--packer", fixture.packer, "--builder-image", "custom:latest"}, test.args...)
			code, stdout, stderr := fixture.run(args...)
			if code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr)
			}
			if strings.Contains(stdout, "No payload") || !strings.Contains(stdout, "Guest tool: "+executable) {
				t.Errorf("build output: %s", stdout)
			}
			build := fixture.packerBuild(t)
			if !strings.Contains(build, test.want) || packerVarValue(t, build, "guest_tool_path") != executable {
				t.Errorf("Packer arguments are missing %q or the guest tool: %s", test.want, build)
			}
			if strings.Contains(build, "demo") || strings.Contains(build, "payload_ref=") {
				t.Errorf("Packer arguments treat the payload as a demo: %s", build)
			}
		})
	}
}

func TestGuestToolOptionReplacesTheRunningExecutable(t *testing.T) {
	fixture := newCommandFixture(t)
	useExecutable(t, "darwin", "arm64", elf.EM_AARCH64, false)
	if err := os.Mkdir(filepath.Join(fixture.root, "downloads"), 0755); err != nil {
		t.Fatal(err)
	}
	tool := pipelinetest.WriteELF(t, filepath.Join(fixture.root, "downloads", "teesta-linux-amd64"), elf.EM_X86_64, false)
	code, stdout, stderr := fixture.run("build", "sev-snp", "--guest-tool", "downloads/teesta-linux-amd64", "--packer", fixture.packer, "--builder-image", "custom:latest")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "Guest tool: "+tool) {
		t.Errorf("build did not report the guest tool: %s", stdout)
	}
	if got := packerVarValue(t, fixture.packerBuild(t), "guest_tool_path"); got != tool {
		t.Fatalf("guest_tool_path = %q, want the absolute path %q", got, tool)
	}

	dynamic := pipelinetest.WriteELF(t, filepath.Join(fixture.root, "downloads", "dynamic"), elf.EM_X86_64, true)
	arm64 := pipelinetest.WriteELF(t, filepath.Join(fixture.root, "downloads", "teesta-linux-arm64"), elf.EM_AARCH64, false)
	before := len(fixture.packerCommands(t))
	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"dynamically linked tool":          {[]string{"build", "sev-snp", "--guest-tool", dynamic}, "dynamically linked"},
		"tool of another architecture":     {[]string{"build", "sev-snp", "--guest-tool", arm64}, "the guest runs linux/amd64"},
		"missing tool":                     {[]string{"build", "sev-snp", "--guest-tool", "downloads/missing"}, "cannot run in the guest"},
		"target without a guest tool":      {[]string{"build", "trusty-qemu", "--guest-tool", tool}, "packages no guest tool"},
		"builder command":                  {[]string{"builder", "sev-snp", "--guest-tool", tool}, "only valid for build"},
		"payload verification, no payload": {[]string{"build", "sev-snp", "--guest-tool", tool, "--verify-payload", "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}, "--verify-payload requires"},
	} {
		args := append(item.args, "--packer", fixture.packer, "--cosign", fixture.cosign, "--builder-image", "custom:latest")
		if name == "builder command" {
			args = append(item.args, "--packer", fixture.packer)
		}
		code, _, stderr := fixture.run(args...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if after := len(fixture.packerCommands(t)); after != before {
		t.Fatalf("rejected commands ran Packer %d times", after-before)
	}
	if commands := fixture.cosignCommands(t); commands != nil {
		t.Fatalf("rejected commands ran cosign: %q", commands)
	}
}

func TestBuildOfATargetWithoutAGuestToolPassesNone(t *testing.T) {
	fixture := newCommandFixture(t)
	useExecutable(t, "darwin", "arm64", elf.EM_AARCH64, false)
	code, stdout, stderr := fixture.run("build", "trusty-qemu", "--packer", fixture.packer, "--builder-image", "custom:latest")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	if build := fixture.packerBuild(t); strings.Contains(build, "guest_tool_path=") || strings.Contains(build, "payload_source=") || strings.Contains(build, "payload_kind=") {
		t.Fatalf("a target without a guest tool received one: %s\n%s", build, stdout)
	}
	if strings.Contains(stdout, "Guest tool") || strings.Contains(stdout, "No payload") {
		t.Fatalf("build output: %s", stdout)
	}
}
