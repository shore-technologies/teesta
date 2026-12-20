package signing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseImageReference(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, value := range []struct {
		name      string
		digestRef bool
		tagged    bool
	}{
		{"alpine@" + digest, true, false},
		{"ghcr.io/shore-technologies/teesta/builder-tdx@" + digest, true, false},
		{"localhost:5000/teesta/builder-tdx@" + digest, true, false},
		{"ghcr.io/shore-technologies/teesta/builder-tdx:canary", false, true},
		{"alpine:3.21", false, true},
	} {
		t.Run(value.name, func(t *testing.T) {
			got, ok := ParseImageReference(value.name)
			if !ok || got.Value != value.name || got.DigestRef != value.digestRef || got.Tagged != value.tagged {
				t.Fatalf("ParseImageReference(%q) = %#v, %t", value.name, got, ok)
			}
		})
	}
}

func TestParseImageReferenceRejectsUnsupportedForms(t *testing.T) {
	for _, value := range []string{
		"alpine",
		"repo@sha512:" + strings.Repeat("a", 128),
		"repo@sha256:abc",
		"UPPER/repo:tag",
		"repo:bad tag",
		"localhost:70000/repo:tag",
		"registry.example.com/:tag",
	} {
		if got, ok := ParseImageReference(value); ok {
			t.Errorf("ParseImageReference(%q) = %#v, want no match", value, got)
		}
	}
}

func TestClassifyInput(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "blob.txt")
	if err := os.WriteFile(file, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []struct {
		argument string
		kind     InputKind
	}{
		{dir, InputBuildOutput},
		{file, InputFile},
		{"sev-snp", InputBuildOutput},
		{"ghcr.io/shore-technologies/teesta/builder-sev-snp@sha256:" + strings.Repeat("b", 64), InputImage},
		{"ghcr.io/shore-technologies/teesta/builder-sev-snp:canary", InputImage},
	} {
		got, err := ClassifyInput(value.argument)
		if err != nil || got.Kind != value.kind {
			t.Errorf("ClassifyInput(%q) = %#v, %v; want kind %q", value.argument, got, err, value.kind)
		}
	}
}
