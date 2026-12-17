package signing

import (
	"crypto/sha256"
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
}

func checksumLine(name string, contents []byte) []byte {
	digest := sha256.Sum256(contents)
	return []byte(hex.EncodeToString(digest[:]) + "  " + name + "\n")
}
