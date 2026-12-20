package signing

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyChecksums(t *testing.T) {
	t.Run("matching file", func(t *testing.T) {
		dir := t.TempDir()
		contents := []byte("seed artifact")
		if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), contents, 0644); err != nil {
			t.Fatal(err)
		}
		if err := verifyChecksums(dir, checksumLine("artifact.bin", contents)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("modified file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), []byte("changed"), 0644); err != nil {
			t.Fatal(err)
		}
		err := verifyChecksums(dir, checksumLine("artifact.bin", []byte("original")))
		if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("expected digest mismatch, got %v", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		err := verifyChecksums(dir, checksumLine("missing.bin", []byte("missing")))
		if err == nil || !strings.Contains(err.Error(), "is missing") {
			t.Fatalf("expected missing file error, got %v", err)
		}
	})

	t.Run("path escape", func(t *testing.T) {
		dir := t.TempDir()
		err := verifyChecksums(dir, checksumLine("../outside.bin", []byte("outside")))
		if err == nil || !strings.Contains(err.Error(), "unsafe path") {
			t.Fatalf("expected unsafe path error, got %v", err)
		}
	})

	t.Run("symlink escape", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "output")
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(base, "outside.bin")
		contents := []byte("outside")
		if err := os.WriteFile(outside, contents, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "outside-link")); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		err := verifyChecksums(dir, checksumLine("outside-link", contents))
		if err == nil || !strings.Contains(err.Error(), "resolves outside") {
			t.Fatalf("expected symlink escape error, got %v", err)
		}
	})
}

func TestAddFileToChecksumsSupportsNestedPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "payload-bundles", "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), []byte("artifact"), 0644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "payload-bundles", "bin", "app.sigstore.json")
	if err := os.WriteFile(bundle, []byte("bundle"), 0644); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(checksumLine("artifact.bin", []byte("artifact"))), "\n")
	if err := writeChecksumList(dir, SHA256SumsFilename, []string{line}); err != nil {
		t.Fatal(err)
	}
	if err := AddFileToChecksums(dir, "payload-bundles/bin/app.sigstore.json"); err != nil {
		t.Fatalf("add nested payload bundle: %v", err)
	}
	if err := VerifyChecksums(dir); err != nil {
		t.Fatalf("verify nested payload bundle: %v", err)
	}
}

func TestAddFileToChecksumsRejectsUnsafePaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "output")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../outside", "nested/../outside", "/absolute", `nested\\escape`} {
		if err := AddFileToChecksums(dir, name); err == nil {
			t.Errorf("AddFileToChecksums(%q) succeeded", name)
		}
	}

	outside := filepath.Join(base, "outside-checksum-file")
	if err := os.WriteFile(outside, []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "outside-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := AddFileToChecksums(dir, "outside-link"); err == nil || !strings.Contains(err.Error(), "resolves outside") {
		t.Fatalf("symlink escape error = %v", err)
	}
}

func TestSHA384ChecksumListRoundTrip(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{"artifact.bin": []byte("artifact"), "measurements.json": []byte("measurements")}
	lines := make([]string, 0, len(files))
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(data)
		lines = append(lines, hex.EncodeToString(digest[:])+"  "+name)
	}
	if err := writeChecksumList(dir, SHA256SumsFilename, lines); err != nil {
		t.Fatal(err)
	}
	if err := WriteSHA384Checksums(dir); err != nil {
		t.Fatal(err)
	}
	if err := AddFileToChecksums(dir, SHA384SumsFilename); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA384Checksums(dir, true); err != nil {
		t.Fatal(err)
	}
	sha384List, err := os.ReadFile(filepath.Join(dir, SHA384SumsFilename))
	if err != nil {
		t.Fatal(err)
	}
	artifactSHA384 := sha512.Sum384(files["artifact.bin"])
	if strings.Contains(string(sha384List), SHA384SumsFilename) || !strings.Contains(string(sha384List), hex.EncodeToString(artifactSHA384[:])) {
		t.Fatalf("SHA384SUMS contents = %q", sha384List)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA384Checksums(dir, true); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("changed file verification error = %v", err)
	}
}

func TestVerifySHA384ChecksumsRequiresListAndMatchingNames(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SHA256SumsFilename), checksumLine("a", []byte("a")), 0644); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA384Checksums(dir, true); err == nil || !strings.Contains(err.Error(), "required but missing") {
		t.Fatalf("missing list error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, SHA384SumsFilename), []byte(strings.Repeat("0", 96)+"  b\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := AddFileToChecksums(dir, SHA384SumsFilename); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SHA384SumsFilename), []byte(strings.Repeat("0", 96)+"  b\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := AddFileToChecksums(dir, SHA384SumsFilename); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA384Checksums(dir, true); err == nil || !strings.Contains(err.Error(), "file names do not match") {
		t.Fatalf("name mismatch error = %v", err)
	}
}

func checksumLine(name string, contents []byte) []byte {
	digest := sha256.Sum256(contents)
	return []byte(hex.EncodeToString(digest[:]) + "  " + name + "\n")
}
