package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	teesta "github.com/shore-technologies/teesta"
)

func TestMaterializeWritesExecutableFilesAndReusesTree(t *testing.T) {
	cacheDir := t.TempDir()
	first, err := Materialize(teesta.Pipeline, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Materialize(teesta.Pipeline, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("materialized paths differ: %s and %s", first, second)
	}
	for _, file := range []string{"extensions/trusty/pipeline.sh", "extensions/trusty/40-register-app.py", "images/scripts/qemu/run-qemu.sh", "extensions/optee/qemu/run-qemu.sh"} {
		info, err := os.Stat(filepath.Join(first, file))
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if info.Mode()&0111 == 0 {
			t.Errorf("%s is not executable: mode %s", file, info.Mode())
		}
	}
	for _, file := range []string{"images/build/build.pkr.hcl"} {
		info, err := os.Stat(filepath.Join(first, file))
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if info.Mode()&0111 != 0 {
			t.Errorf("%s is unexpectedly executable: mode %s", file, info.Mode())
		}
	}
	info, err := os.Stat(filepath.Join(first, "extensions/tdx/target.pkrvars.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0111 != 0 {
		t.Errorf("target vars unexpectedly executable: mode %s", info.Mode())
	}
}

// Builds that start together share the cache directory: each gets the whole
// pipeline, whoever installs it.
func TestMaterializeAtTheSameTimeGivesEveryCallerTheWholePipeline(t *testing.T) {
	source := fstest.MapFS{}
	for index := range 200 {
		source[fmt.Sprintf("extensions/demo/stage-%03d.sh", index)] = &fstest.MapFile{Data: []byte(strings.Repeat("stage\n", 200))}
	}
	source["images/build/build.pkr.hcl"] = &fstest.MapFile{Data: []byte("build\n")}
	for round := range 20 {
		cacheDir := filepath.Join(t.TempDir(), "cache")
		const callers = 8
		paths := make([]string, callers)
		failures := make([]error, callers)
		var group sync.WaitGroup
		for index := range callers {
			group.Add(1)
			go func() {
				defer group.Done()
				path, err := Materialize(source, cacheDir)
				if err == nil {
					// The pipeline is whole when the call returns.
					var entries []os.DirEntry
					if entries, err = os.ReadDir(filepath.Join(path, "extensions", "demo")); err == nil && len(entries) != 200 {
						err = fmt.Errorf("the pipeline has %d of 200 stages", len(entries))
					}
				}
				paths[index], failures[index] = path, err
			}()
		}
		group.Wait()
		for index := range callers {
			if failures[index] != nil {
				t.Fatalf("round %d, caller %d: %v", round, index, failures[index])
			}
			if paths[index] != paths[0] {
				t.Fatalf("round %d: callers got %s and %s", round, paths[0], paths[index])
			}
		}
		entries, err := os.ReadDir(cacheDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(paths[0]) {
			t.Fatalf("round %d: the cache directory holds %v, want the pipeline only", round, entries)
		}
		if info, err := os.Stat(cacheDir); err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("the cache directory was not created for its owner only: %v, %v", info, err)
		}
	}
}

// Pipelines of different content, as CLIs of different versions have them,
// lie side by side in the cache directory.
func TestMaterializeKeepsPipelinesOfDifferentContentSideBySide(t *testing.T) {
	cacheDir := t.TempDir()
	older := fstest.MapFS{"extensions/demo/pipeline.sh": &fstest.MapFile{Data: []byte("one\n")}}
	newer := fstest.MapFS{"extensions/demo/pipeline.sh": &fstest.MapFile{Data: []byte("two\n")}}
	first, err := Materialize(older, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Materialize(newer, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("two pipelines share %s", first)
	}
	for path, want := range map[string]string{first: "one\n", second: "two\n"} {
		if contents, err := os.ReadFile(filepath.Join(path, "extensions", "demo", "pipeline.sh")); err != nil || string(contents) != want {
			t.Errorf("%s holds %q, want %q: %v", path, contents, want, err)
		}
	}
}

func TestEmbeddedTargetListMatchesCheckout(t *testing.T) {
	checkout := os.DirFS(filepath.Join("..", ".."))
	embeddedTargets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	checkoutTargets, err := ListTargets(checkout)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(embeddedTargets, checkoutTargets) {
		t.Fatalf("embedded targets differ from checkout:\nembedded: %#v\ncheckout: %#v", embeddedTargets, checkoutTargets)
	}
	for _, target := range embeddedTargets {
		if target.Pipeline != target.Name || target.Dir != "extensions/"+target.Name || target.VarFile != "extensions/"+target.Name+"/target.pkrvars.hcl" {
			t.Errorf("built-in target is not its own pipeline: %#v", target)
		}
	}
}

func TestListTargetsRejectsADirectoryNamedUnlikeItsTarget(t *testing.T) {
	root := t.TempDir()
	writeExtensionFile(t, root, "extensions/one/target.pkrvars.hcl", "target = \"two\"\n")
	if _, err := ListTargets(os.DirFS(root)); err == nil || !strings.Contains(err.Error(), "does not match target name") {
		t.Fatalf("expected a directory and target name mismatch, got %v", err)
	}
	root = t.TempDir()
	writeExtensionFile(t, root, "extensions/one/target.pkrvars.hcl", "target = \"one\"\npipeline = \"two\"\n")
	if _, err := ListTargets(os.DirFS(root)); err == nil || !strings.Contains(err.Error(), "declares pipeline") {
		t.Fatalf("expected a built-in target with another pipeline to be refused, got %v", err)
	}
}

func TestResolveTargetByNameAndCustomFile(t *testing.T) {
	target, err := ResolveTarget(teesta.Pipeline, "tdx")
	if err != nil {
		t.Fatal(err)
	}
	if target.Name != "tdx" || target.Pipeline != "tdx" || target.VarFile != "extensions/tdx/target.pkrvars.hcl" {
		t.Fatalf("unexpected target: %#v", target)
	}

	custom := filepath.Join(t.TempDir(), "custom.pkrvars.hcl")
	contents := "target = \"custom\"\npipeline = \"nitro\"\npayload_kind = \"image\"\npayload_source = \"sample:latest\"\n"
	if err := os.WriteFile(custom, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	target, err = ResolveTargetWithExtensions(teesta.Pipeline, custom, nil)
	if err != nil {
		t.Fatal(err)
	}
	if target.Name != "custom" || target.Pipeline != "nitro" || target.Dir != "extensions/nitro" || target.PayloadSource != "sample:latest" || target.VarFile != custom {
		t.Fatalf("unexpected custom target: %#v", target)
	}
	if _, err := ResolveTarget(teesta.Pipeline, "not-a-target"); err == nil || !strings.Contains(err.Error(), "unknown target") {
		t.Fatalf("expected unknown target error, got %v", err)
	}
}

func TestResolveCustomTargetFileNeedsAKnownPipelineAndItsOwnName(t *testing.T) {
	for name, test := range map[string]struct{ contents, want string }{
		"no pipeline":      {"target = \"custom\"\npayload_kind = \"dir\"\n", "names no pipeline"},
		"unknown pipeline": {"target = \"custom\"\npipeline = \"missing\"\n", `unknown pipeline "missing"`},
		"built-in name":    {"target = \"tdx\"\npipeline = \"nitro\"\n", "named like the built-in target tdx"},
		"unsafe pipeline":  {"target = \"custom\"\npipeline = \"../nitro\"\n", "no valid pipeline"},
	} {
		custom := filepath.Join(t.TempDir(), "custom.pkrvars.hcl")
		if err := os.WriteFile(custom, []byte(test.contents), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveTargetWithExtensions(teesta.Pipeline, custom, nil); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want it to mention %q", name, err, test.want)
		}
	}
	custom := filepath.Join(t.TempDir(), "custom.pkrvars.hcl")
	if err := os.WriteFile(custom, []byte("target = \"custom\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTarget(teesta.Pipeline, custom); err == nil || !strings.Contains(err.Error(), "sev-snp") {
		t.Errorf("the error for a file without a pipeline does not list the targets: %v", err)
	}
}

func writeTargetExtension(t *testing.T, name string) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	writeExtensionFile(t, dir, "builder.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "pipeline.sh", "#!/bin/sh\n")
	writeExtensionFile(t, dir, "builder.pkrvars.hcl", "target = \""+name+"\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
	targetPath := writeExtensionFile(t, dir, "target.pkrvars.hcl", "target = \""+name+"\"\npayload_kind = \"dir\"\npayload_source = \"src\"\n")
	return dir, targetPath
}

func TestLoadAndResolveTargetExtension(t *testing.T) {
	dir, targetPath := writeTargetExtension(t, "custom-target")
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
			if target.Pipeline != "custom-target" || target.Dir != dir || target.VarFile != targetPath {
				t.Fatalf("unexpected extension target: %#v", target)
			}
		}
	}
	if !found {
		t.Fatal("the target of the extension was not listed")
	}
	resolved, err := ResolveTargetWithExtensions(teesta.Pipeline, "custom-target", extensions)
	if err != nil || resolved.Name != "custom-target" || resolved.Pipeline != "custom-target" || resolved.Dir != dir {
		t.Fatalf("resolve extension target = %#v, %v", resolved, err)
	}
	vars, targetDir, err := BuilderVarsFor(teesta.Pipeline, "custom-target", extensions)
	if err != nil || vars != filepath.Join(dir, "builder.pkrvars.hcl") || targetDir != dir {
		t.Fatalf("extension builder vars = %q, %q, %v", vars, targetDir, err)
	}

	// A target file of the caller can build with the pipeline of the extension.
	custom := filepath.Join(t.TempDir(), "mine.pkrvars.hcl")
	if err := os.WriteFile(custom, []byte("target = \"mine\"\npipeline = \"custom-target\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resolved, err = ResolveTargetWithExtensions(teesta.Pipeline, custom, extensions)
	if err != nil || resolved.Name != "mine" || resolved.Pipeline != "custom-target" || resolved.Dir != dir {
		t.Fatalf("custom target on the pipeline of an extension = %#v, %v", resolved, err)
	}
	if err := os.WriteFile(custom, []byte("target = \"custom-target\"\npipeline = \"tdx\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTargetWithExtensions(teesta.Pipeline, custom, extensions); err == nil || !strings.Contains(err.Error(), "of an extension") {
		t.Fatalf("expected a target file named like an extension target to be refused, got %v", err)
	}
}

func TestLoadExtensionsRejectsAnIncompleteTargetExtension(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, dir string){
		"no target file": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "target.pkrvars.hcl")); err != nil {
				t.Fatal(err)
			}
		},
		"other target name": func(t *testing.T, dir string) {
			writeExtensionFile(t, dir, "target.pkrvars.hcl", "target = \"another\"\n")
		},
		"other builder name": func(t *testing.T, dir string) {
			writeExtensionFile(t, dir, "builder.pkrvars.hcl", "target = \"another\"\nbase_image = \"ubuntu:24.04\"\nbuilder_version = \"1\"\n")
		},
		"other pipeline": func(t *testing.T, dir string) {
			writeExtensionFile(t, dir, "target.pkrvars.hcl", "target = \"custom-target\"\npipeline = \"tdx\"\n")
		},
	} {
		dir, _ := writeTargetExtension(t, "custom-target")
		mutate(t, dir)
		if _, err := LoadExtensions([]string{dir}); err == nil {
			t.Errorf("%s: the extension was accepted", name)
		}
	}
}

func TestValidateExtensionsRejectsBuiltinTargetConflict(t *testing.T) {
	dir, _ := writeTargetExtension(t, "tdx")
	extensions, err := LoadExtensions([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateExtensions(teesta.Pipeline, extensions); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected target collision error, got %v", err)
	}
}

func TestEjectWritesTreeAndRefusesNonEmptyDestination(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "pipeline")
	if err := Eject(teesta.Pipeline, destination); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"images/build/build.pkr.hcl", "extensions/tdx/pipeline.sh", "images/scripts/lib/common.sh", "images/scripts/lib/component.sh", "images/scripts/qemu/run-qemu.sh", "extensions/optee/pipeline.sh", "extensions/optee/config.py"} {
		if _, err := os.Stat(filepath.Join(destination, relative)); err != nil {
			t.Errorf("ejected pipeline is missing %s: %v", relative, err)
		}
	}
	// A script of the tree is executable where it is written out.
	if info, err := os.Stat(filepath.Join(destination, "images/scripts/qemu/run-qemu.sh")); err == nil && info.Mode().Perm()&0111 == 0 {
		t.Errorf("the ejected template of run-qemu.sh is not executable: %v", info.Mode())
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
