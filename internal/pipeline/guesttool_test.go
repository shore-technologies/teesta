package pipeline

import (
	"debug/elf"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	teesta "github.com/shore-technologies/teesta"
	"github.com/shore-technologies/teesta/internal/pipeline/pipelinetest"
)

func TestEmbeddedTargetsDeclareTheGuestToolOfTheirGuest(t *testing.T) {
	want := map[string]string{
		"tdx":          "teesta-linux-amd64",
		"sev-snp":      "teesta-linux-amd64",
		"nitro":        "teesta-linux-amd64",
		"nitro-emu":    "teesta-linux-amd64",
		"cca-emu":      "teesta-linux-arm64",
		"cvm":          "teesta-linux-amd64",
		"trusty-qemu":  "",
		"trusty-imx95": "",
	}
	targets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, target := range targets {
		asset, known := want[target.Name]
		if !known {
			t.Errorf("target %s is not covered by this test", target.Name)
			continue
		}
		seen[target.Name] = true
		if target.GuestTool != asset {
			t.Errorf("target %s has guest_tool %q, want %q", target.Name, target.GuestTool, asset)
		}
		if target.PayloadSource != "" {
			t.Errorf("target %s presets payload_source %q", target.Name, target.PayloadSource)
		}
		contents, err := fs.ReadFile(teesta.Pipeline, target.VarFile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), "demo") {
			t.Errorf("target %s still declares a demo payload", target.Name)
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("embedded pipeline has no target %s", name)
		}
	}
}

func TestEmbeddedExamplesAreReferencedAndPayloadSourcesExist(t *testing.T) {
	entries, err := fs.ReadDir(teesta.Pipeline, "examples")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "extensions" {
		t.Fatalf("embedded examples = %v, want only extensions", entries)
	}
	if _, err := fs.Stat(teesta.Pipeline, "examples/extensions/guest-banner/init.sh"); err != nil {
		t.Fatalf("the guest-banner example extension is not embedded: %v", err)
	}
	targets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if target.PayloadSource == "" {
			continue
		}
		if _, err := fs.Stat(teesta.Pipeline, target.PayloadSource); err != nil {
			t.Errorf("target %s refers to payload_source %q, which is not embedded: %v", target.Name, target.PayloadSource, err)
		}
	}
}

func TestParseTargetValidatesGuestTool(t *testing.T) {
	base := "target = \"custom\"\nfamily = \"tdx\"\npayload_kind = \"dir\"\n"
	target, err := parseTarget(base+"payload_source = \"./app\"\nguest_tool = \"teesta-linux-arm64\"\n", "custom.pkrvars.hcl")
	if err != nil {
		t.Fatal(err)
	}
	if target.GuestTool != "teesta-linux-arm64" || target.PayloadSource != "./app" {
		t.Fatalf("unexpected target fields: %#v", target)
	}
	if target, err := parseTarget(base+"payload_source = \"\"\n", "custom.pkrvars.hcl"); err != nil || target.GuestTool != "" {
		t.Fatalf("target without a guest tool: %#v, %v", target, err)
	}
	for _, contents := range []string{
		base + "payload_source = \"\"\nguest_tool = \"teesta-windows-amd64\"\n",
		base + "payload_source = \"\"\nguest_tool = \"hello\"\n",
	} {
		if _, err := parseTarget(contents, "custom.pkrvars.hcl"); err == nil || !strings.Contains(err.Error(), "unsupported guest_tool") {
			t.Errorf("parseTarget accepted or misreported %q: %v", contents, err)
		}
	}
}

func TestSelfGuestToolRequiresAStaticLinuxBinaryForTheGuest(t *testing.T) {
	dir := t.TempDir()
	amd64 := pipelinetest.WriteELF(t, filepath.Join(dir, "teesta-amd64"), elf.EM_X86_64, false)
	arm64 := pipelinetest.WriteELF(t, filepath.Join(dir, "teesta-arm64"), elf.EM_AARCH64, false)
	dynamic := pipelinetest.WriteELF(t, filepath.Join(dir, "teesta-dynamic"), elf.EM_X86_64, true)
	script := filepath.Join(dir, "teesta-script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "teesta")
	if err := os.Symlink(amd64, link); err != nil {
		t.Fatal(err)
	}
	resolvedAMD64, err := filepath.EvalSymlinks(amd64)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, asset, goos, goarch, executable, want, wantError string
	}{
		{name: "linux amd64 for an x86_64 guest", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: amd64, want: resolvedAMD64},
		{name: "symlink is resolved", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: link, want: resolvedAMD64},
		{name: "linux arm64 for an aarch64 guest", asset: "teesta-linux-arm64", goos: "linux", goarch: "arm64", executable: arm64},
		{name: "macOS executable", asset: "teesta-linux-amd64", goos: "darwin", goarch: "arm64", executable: amd64, wantError: "built for darwin/arm64 and the guest runs linux/amd64"},
		{name: "linux amd64 for an aarch64 guest", asset: "teesta-linux-arm64", goos: "linux", goarch: "amd64", executable: amd64, wantError: "built for linux/amd64 and the guest runs linux/arm64"},
		{name: "linux arm64 for an x86_64 guest", asset: "teesta-linux-amd64", goos: "linux", goarch: "arm64", executable: arm64, wantError: "the guest runs linux/amd64"},
		{name: "dynamically linked", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: dynamic, wantError: "dynamically linked"},
		{name: "file of another architecture", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: arm64, wantError: "the guest runs linux/amd64"},
		{name: "not an ELF file", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: script, wantError: "not an ELF executable"},
		{name: "missing file", asset: "teesta-linux-amd64", goos: "linux", goarch: "amd64", executable: filepath.Join(dir, "absent"), wantError: "cannot be resolved"},
		{name: "unknown asset", asset: "teesta-linux-riscv64", goos: "linux", goarch: "riscv64", executable: amd64, wantError: "unsupported guest_tool"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := SelfGuestTool(test.asset, test.goos, test.goarch, test.executable)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("SelfGuestTool = %q, %v; want an error mentioning %q", got, err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !filepath.IsAbs(got) || (test.want != "" && got != test.want) {
				t.Fatalf("SelfGuestTool = %q, want %q", got, test.want)
			}
		})
	}
}

func TestBuildArgsPassTheGuestTool(t *testing.T) {
	target := Target{Name: "tdx", Family: "tdx", VarFile: "extensions/tdx/targets/tdx.pkrvars.hcl", GuestTool: "teesta-linux-amd64"}
	options := BuildOptions{FamilyDir: "extensions/tdx", Output: "out"}
	if args := strings.Join(BuildArgs("/pipeline", target, options), " "); strings.Contains(args, "guest_tool_path=") || strings.Contains(args, "payload_source=") {
		t.Fatalf("a build without a guest tool or payload passed one: %s", args)
	}
	options.GuestTool = "/bin/teesta"
	args := strings.Join(BuildArgs("/pipeline", target, options), " ")
	if !strings.Contains(args, "-var guest_tool_path=/bin/teesta") || strings.Contains(args, "payload_source=") || strings.Contains(args, "demo") {
		t.Fatalf("guest tool build arguments: %s", args)
	}
}
