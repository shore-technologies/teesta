package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectPayloadKind(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app")
	if err := os.WriteFile(file, []byte("binary"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if err := os.WriteFile("registry", []byte("binary"), 0755); err != nil {
		t.Fatal(err)
	}
	for source, want := range map[string]string{
		dir:                                     "dir",
		".":                                     "dir",
		file:                                    "binary",
		"./app":                                 "binary",
		"registry":                              "binary",
		"registry.example/app:1.0":              "image",
		"app:latest":                            "image",
		"app@sha256:" + strings.Repeat("a", 64): "image",
	} {
		got, err := DetectPayloadKind(source)
		if err != nil || got != want {
			t.Errorf("kind of %q = %q, %v; want %q", source, got, err, want)
		}
	}
	for _, source := range []string{"./missing", "/missing/app", "../missing", "~/app"} {
		if kind, err := DetectPayloadKind(source); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("kind of %q = %q, %v; want an error", source, kind, err)
		}
	}
	if kind, err := DetectPayloadKind(os.DevNull); err == nil {
		t.Errorf("kind of a device = %q, want an error", kind)
	}
}
