package pipeline

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	teesta "github.com/shore-technologies/teesta"
)

func TestEmbeddedTargetsNeedAPayloadOfTheCaller(t *testing.T) {
	targets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"tdx": true, "sev-snp": true, "nitro": true, "cca": true, "cvm": true, "trusty": true, "optee": true,
	}
	if len(targets) != len(want) {
		t.Fatalf("embedded targets = %d, want %d", len(targets), len(want))
	}
	for _, target := range targets {
		if !want[target.Name] {
			t.Errorf("unexpected embedded target %s", target.Name)
		}
		if !target.PayloadRequired || target.PayloadSource != "" {
			t.Errorf("target %s: payload required = %t, payload source = %q; want a payload of the caller", target.Name, target.PayloadRequired, target.PayloadSource)
		}
	}
}

func TestExamplesAreTestFixturesAndNotEmbedded(t *testing.T) {
	if _, err := fs.Stat(teesta.Pipeline, "examples"); err == nil {
		t.Fatal("examples unexpectedly appear in the embedded pipeline")
	}
	fixture := filepath.Join("..", "..", "tests", "fixtures", "extensions", "guest-banner", "init.sh")
	if _, err := os.Stat(fixture); err != nil {
		t.Fatalf("guest-banner test fixture is missing: %v", err)
	}
}

func TestParseTargetReadsPayloadRequired(t *testing.T) {
	base := "target = \"custom\"\npipeline = \"tdx\"\n"
	for contents, want := range map[string]bool{
		base:                                 false,
		base + "payload_required = true\n":   true,
		base + "payload_required = false\n":  false,
		base + "# payload_required = true\n": false,
		base + "settings = {\n  payload_required = \"true\"\n}\n": false,
	} {
		target, err := parseTarget(contents, "custom.pkrvars.hcl")
		if err != nil {
			t.Fatal(err)
		}
		if target.PayloadRequired != want {
			t.Errorf("payload required = %t, want %t for:\n%s", target.PayloadRequired, want, strings.TrimSpace(contents))
		}
	}
}
