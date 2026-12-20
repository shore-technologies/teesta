package pipeline

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestBuilderInputsKeyFollowsEveryInput(t *testing.T) {
	base := BuilderInputs{BaseImage: "ubuntu:24.04", Version: "24.04-2", Script: []byte("#!/bin/sh\napt-get install -y cpio\n")}
	features := map[string]string{"feature_tdx_measure": "false"}
	key := BuilderInputsKey(base, features)
	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(key) {
		t.Fatalf("key = %q, want 12 hexadecimal digits", key)
	}
	if again := BuilderInputsKey(base, map[string]string{"feature_tdx_measure": "false"}); again != key {
		t.Fatalf("the same inputs gave %q and %q", key, again)
	}
	// The template hands a feature to the script in upper case.
	if upper := BuilderInputsKey(base, map[string]string{"FEATURE_TDX_MEASURE": "false"}); upper != key {
		t.Errorf("the case of a feature name changed the key: %q, %q", key, upper)
	}
	seen := map[string]string{key: "the inputs"}
	for name, change := range map[string]func(*BuilderInputs, map[string]string){
		"another base image":      func(inputs *BuilderInputs, _ map[string]string) { inputs.BaseImage = "ubuntu:26.04" },
		"another builder version": func(inputs *BuilderInputs, _ map[string]string) { inputs.Version = "24.04-3" },
		"another script":          func(inputs *BuilderInputs, _ map[string]string) { inputs.Script = append(inputs.Script, '\n') },
		"no features":             func(_ *BuilderInputs, features map[string]string) { delete(features, "feature_tdx_measure") },
		"another feature value":   func(_ *BuilderInputs, features map[string]string) { features["feature_tdx_measure"] = "true" },
		"one more feature":        func(_ *BuilderInputs, features map[string]string) { features["feature_other"] = "false" },
		"another feature name": func(_ *BuilderInputs, features map[string]string) {
			delete(features, "feature_tdx_measure")
			features["feature_sev_snp_measure"] = "false"
		},
		// The fields do not run into each other.
		"a byte moved between fields": func(inputs *BuilderInputs, _ map[string]string) {
			inputs.BaseImage, inputs.Version = "ubuntu:24.042", "4.04-2"
		},
	} {
		inputs := BuilderInputs{BaseImage: base.BaseImage, Version: base.Version, Script: append([]byte(nil), base.Script...)}
		changed := map[string]string{"feature_tdx_measure": "false"}
		change(&inputs, changed)
		got := BuilderInputsKey(inputs, changed)
		if other, taken := seen[got]; taken {
			t.Errorf("%s gave the key of %s: %s", name, other, got)
		}
		seen[got] = name
	}
	// The order in which features are given does not matter.
	two := map[string]string{"a": "1", "b": "2"}
	if BuilderInputsKey(base, two) != BuilderInputsKey(base, map[string]string{"b": "2", "a": "1"}) {
		t.Error("the order of the features changed the key")
	}
}

func TestReadBuilderInputs(t *testing.T) {
	dir := t.TempDir()
	vars := filepath.Join(dir, "builder.pkrvars.hcl")
	script := filepath.Join(dir, "builder.sh")
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(vars, "target = \"custom\"\nbase_image      = \"ubuntu:24.04\"\nbuilder_version = \"7\"\n")
	write(script, "#!/bin/sh\n")
	inputs, err := ReadBuilderInputs(vars, script)
	if err != nil || !reflect.DeepEqual(inputs, BuilderInputs{BaseImage: "ubuntu:24.04", Version: "7", Script: []byte("#!/bin/sh\n")}) {
		t.Fatalf("inputs = %#v, err = %v", inputs, err)
	}
	for name, contents := range map[string]string{
		"no base image":      "builder_version = \"7\"\n",
		"no builder version": "base_image = \"ubuntu:24.04\"\n",
		"an empty version":   "base_image = \"ubuntu:24.04\"\nbuilder_version = \"\"\n",
	} {
		write(vars, contents)
		if _, err := ReadBuilderInputs(vars, script); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	write(vars, "base_image = \"ubuntu:24.04\"\nbuilder_version = \"7\"\n")
	if _, err := ReadBuilderInputs(vars, filepath.Join(dir, "missing.sh")); err == nil {
		t.Error("a missing builder.sh was accepted")
	}
	// Every built-in target has builder files that give a key.
	root := filepath.Join("..", "..", "extensions")
	targets, err := filepath.Glob(filepath.Join(root, "*", "builder.pkrvars.hcl"))
	if err != nil || len(targets) == 0 {
		t.Fatalf("builder variables of the targets: %v, %v", targets, err)
	}
	keys := map[string]string{}
	for _, file := range targets {
		inputs, err := ReadBuilderInputs(file, filepath.Join(filepath.Dir(file), "builder.sh"))
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		key := BuilderInputsKey(inputs, nil)
		if other, taken := keys[key]; taken {
			t.Errorf("%s and %s have the same key", file, other)
		}
		keys[key] = file
	}
}

func TestDerivedBuilderKeyFollowsTheBaseAndTheScriptsInOrder(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.sh")
	second := filepath.Join(dir, "second.sh")
	for path, contents := range map[string]string{first: "echo first\n", second: "echo second\n"} {
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	key := func(base string, scripts ...string) string {
		t.Helper()
		value, err := DerivedBuilderKey(base, scripts)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	both := key("sha256:aaa", first, second)
	if both != key("sha256:aaa", first, second) {
		t.Fatal("the same base and scripts gave two keys")
	}
	for name, other := range map[string]string{
		"another base":     key("sha256:bbb", first, second),
		"the other order":  key("sha256:aaa", second, first),
		"one script":       key("sha256:aaa", first),
		"a script twice":   key("sha256:aaa", first, first, second),
		"no script at all": key("sha256:aaa"),
	} {
		if other == both {
			t.Errorf("%s gave the same key %s", name, both)
		}
	}
	// The key follows the bytes of a script, not its path.
	copied := filepath.Join(dir, "copy.sh")
	if err := os.WriteFile(copied, []byte("echo first\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if key("sha256:aaa", copied, second) != both {
		t.Error("the path of a script changed the key")
	}
	if _, err := DerivedBuilderKey("sha256:aaa", []string{filepath.Join(dir, "missing.sh")}); err == nil {
		t.Error("a missing script was accepted")
	}
}

func TestBuilderAndLayerArguments(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "pipeline")
	builder := strings.Join(BuilderArgs(root, "extensions/tdx/builder.pkrvars.hcl", "extensions/tdx", map[string]string{"feature_x": "false"}, "0123456789ab"), " ")
	want := "build -var-file=/pipeline/extensions/tdx/builder.pkrvars.hcl -var target_dir=/pipeline/extensions/tdx -var features={\"feature_x\" = \"false\"} -var image_tag=0123456789ab /pipeline/images/builder"
	if builder != want {
		t.Errorf("builder arguments:\n got %s\nwant %s", builder, want)
	}
	layer := strings.Join(LayerArgs(root, "/ext/custom/builder.pkrvars.hcl", "/ext/custom", "ghcr.io/example/builder@sha256:abc", []string{"/a/builder.sh", "/b/builder.sh"}, "ba9876543210"), " ")
	want = "build -var-file=/ext/custom/builder.pkrvars.hcl -var target_dir=/ext/custom -var layer=true -var base_image=ghcr.io/example/builder@sha256:abc -var builder_extensions=[\"/a/builder.sh\", \"/b/builder.sh\"] -var image_tag=ba9876543210 /pipeline/images/builder"
	if layer != want {
		t.Errorf("layer arguments:\n got %s\nwant %s", layer, want)
	}
}
