package pipeline

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	teesta "github.com/shore-technologies/teesta"
)

func TestMaterializeWritesExecutableFilesAndReusesTree(t *testing.T) {
	toolsDir := t.TempDir()
	first, err := Materialize(teesta.Pipeline, toolsDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Materialize(teesta.Pipeline, toolsDir)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("materialized paths differ: %s and %s", first, second)
	}
	for _, file := range []string{"extensions/trusty/pipeline.sh", "examples/extensions/guest-banner/stages/25-guest-banner.sh", "extensions/trusty/40-register-app.py"} {
		info, err := os.Stat(filepath.Join(first, file))
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if info.Mode()&0111 == 0 {
			t.Errorf("%s is not executable: mode %s", file, info.Mode())
		}
	}
	info, err := os.Stat(filepath.Join(first, "extensions/tdx/targets/tdx.pkrvars.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0111 != 0 {
		t.Errorf("target vars unexpectedly executable: mode %s", info.Mode())
	}
}

func TestEmbeddedTargetAndFamilyListsMatchCheckout(t *testing.T) {
	checkout := os.DirFS(filepath.Join("..", ".."))
	embeddedTargets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	checkoutTargets, err := ListTargets(checkout)
	if err != nil {
		t.Fatal(err)
	}
	embeddedFamilies, err := ListFamilies(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	checkoutFamilies, err := ListFamilies(checkout)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(embeddedTargets, checkoutTargets) {
		t.Fatalf("embedded targets differ from checkout:\nembedded: %#v\ncheckout: %#v", embeddedTargets, checkoutTargets)
	}
	if !reflect.DeepEqual(embeddedFamilies, checkoutFamilies) {
		t.Fatalf("embedded families differ from checkout: %v != %v", embeddedFamilies, checkoutFamilies)
	}
}

func TestResolveTargetByNameAndCustomFile(t *testing.T) {
	target, err := ResolveTarget(teesta.Pipeline, "tdx")
	if err != nil {
		t.Fatal(err)
	}
	if target.Name != "tdx" || target.Family != "tdx" || target.VarFile != "extensions/tdx/targets/tdx.pkrvars.hcl" {
		t.Fatalf("unexpected target: %#v", target)
	}

	custom := filepath.Join(t.TempDir(), "custom.pkrvars.hcl")
	contents := "target = \"custom\"\nfamily = \"nitro\"\npayload_kind = \"image\"\npayload_source = \"sample:latest\"\n"
	if err := os.WriteFile(custom, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	target, err = ResolveTarget(teesta.Pipeline, custom)
	if err != nil {
		t.Fatal(err)
	}
	if target.Name != "custom" || target.Family != "nitro" || target.PayloadSource != "sample:latest" || target.VarFile != custom {
		t.Fatalf("unexpected custom target: %#v", target)
	}
	if _, err := ResolveTarget(teesta.Pipeline, "not-a-target"); err == nil || !strings.Contains(err.Error(), "unknown target") {
		t.Fatalf("expected unknown target error, got %v", err)
	}
}

func TestLoadAndResolveExternalFamilyExtension(t *testing.T) {
	dir := t.TempDir()
	writeExtensionFile(t, dir, "builder.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "pipeline.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "builder.pkrvars.hcl", "family = \"custom\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	targetPath := writeExtensionFile(t, dir, "targets/custom-target.pkrvars.hcl", "target = \"custom-target\"\nfamily = \"custom\"\npayload_kind = \"dir\"\npayload_source = \"src\"\n")

	extensions, err := LoadExtensions([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateExtensions(teesta.Pipeline, extensions); err != nil {
		t.Fatal(err)
	}
	targets, err := ListTargetsWithExtensions(teesta.Pipeline, extensions)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, target := range targets {
		if target.Name == "custom-target" {
			found = true
			if target.Family != "custom" || target.FamilyDir != dir || target.VarFile != targetPath {
				t.Fatalf("unexpected extension target: %#v", target)
			}
		}
	}
	if !found {
		t.Fatal("external family target was not listed")
	}
	resolved, err := ResolveTargetWithExtensions(teesta.Pipeline, "custom-target", extensions)
	if err != nil || resolved.Name != "custom-target" {
		t.Fatalf("resolve external target = %#v, %v", resolved, err)
	}
	vars, familyDir, err := FamilyBuilderVarsWithExtensions(teesta.Pipeline, "custom", extensions)
	if err != nil || vars != filepath.Join(dir, "builder.pkrvars.hcl") || familyDir != dir {
		t.Fatalf("external builder vars = %q, %q, %v", vars, familyDir, err)
	}
}

func TestValidateExtensionsRejectsBuiltinFamilyConflict(t *testing.T) {
	dir := t.TempDir()
	writeExtensionFile(t, dir, "builder.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "pipeline.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "builder.pkrvars.hcl", "family = \"tdx\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	extensions, err := LoadExtensions([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateExtensions(teesta.Pipeline, extensions); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected family collision error, got %v", err)
	}
}

func TestEjectWritesTreeAndRefusesNonEmptyDestination(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "pipeline")
	if err := Eject(teesta.Pipeline, destination); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"packer/build/build.pkr.hcl", "extensions/tdx/pipeline.sh", "scripts/lib/common.sh"} {
		if _, err := os.Stat(filepath.Join(destination, relative)); err != nil {
			t.Errorf("ejected pipeline is missing %s: %v", relative, err)
		}
	}
	if err := os.WriteFile(filepath.Join(destination, "keep"), []byte("user file"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := Eject(teesta.Pipeline, destination); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("expected non-empty destination to be refused, got %v", err)
	}
}

func TestHCLMapEscapesInterpolationAndQuotes(t *testing.T) {
	got := HCLMap(map[string]string{
		`quoted"key`: `say "seed" ${HOME} %{if true}`,
		"newline":    "line1\nline2",
	})
	want := `{"newline" = "line1\nline2", "quoted\"key" = "say \"seed\" $${HOME} %%{if true}"}`
	if got != want {
		t.Fatalf("HCLMap() = %s, want %s", got, want)
	}
}

func TestHCLListQuotesValues(t *testing.T) {
	got := HCLList([]string{"/one/path", `say "seed" ${HOME}`})
	want := `["/one/path", "say \"seed\" $${HOME}"]`
	if got != want {
		t.Fatalf("HCLList() = %s, want %s", got, want)
	}
}

func TestParseKeyValueRejectsMissingKeyOrSeparator(t *testing.T) {
	for _, value := range []string{"missing-separator", "=empty-key"} {
		if _, _, err := ParseKeyValue(value); err == nil {
			t.Errorf("ParseKeyValue(%q) unexpectedly succeeded", value)
		}
	}
	key, item, err := ParseKeyValue("setting=value=with=equals")
	if err != nil || key != "setting" || item != "value=with=equals" {
		t.Fatalf("unexpected parse result %q=%q, %v", key, item, err)
	}
}

func TestEmbeddedPipelineCanWalkAsFilesystem(t *testing.T) {
	if err := fs.WalkDir(teesta.Pipeline, ".", func(_ string, _ fs.DirEntry, err error) error { return err }); err != nil {
		t.Fatal(err)
	}
}

func writeExtensionFile(t *testing.T, root, name, contents string) string {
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
