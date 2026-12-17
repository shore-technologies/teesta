package ciutil

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestEnsurePackerDownloadsAndReusesVerifiedArchive(t *testing.T) {
	archive := packerArchive(t, "Packer v1.16.3\n")
	digest := sha256.Sum256(archive)
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write(archive)
	}))
	defer server.Close()

	config := PackerConfig{
		Version:     "1.16.3",
		ToolsDir:    filepath.Join(t.TempDir(), ".tools"),
		ReleasesURL: server.URL,
		SHA256:      hex.EncodeToString(digest[:]),
		HTTPClient:  server.Client(),
	}
	path, err := EnsurePacker(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(config.ToolsDir, "packer-1.16.3", "packer") {
		t.Fatalf("unexpected install path: %s", path)
	}
	if got, err := os.ReadFile(path); err != nil || len(got) == 0 {
		t.Fatalf("installed binary is missing or empty: %v", err)
	}
	if requests != 1 {
		t.Fatalf("expected one download, got %d", requests)
	}

	config.ReleasesURL = "http://127.0.0.1:1/unavailable"
	if _, err := EnsurePacker(context.Background(), config); err != nil {
		t.Fatalf("reusing an installed Packer should not download: %v", err)
	}
	if requests != 1 {
		t.Fatalf("expected the verified binary to be reused, got %d downloads", requests)
	}
}

func TestEnsurePackerRejectsChecksumMismatch(t *testing.T) {
	archive := packerArchive(t, "Packer v1.16.3\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(archive)
	}))
	defer server.Close()

	config := PackerConfig{
		Version:     "1.16.3",
		ToolsDir:    filepath.Join(t.TempDir(), ".tools"),
		ReleasesURL: server.URL,
		SHA256:      strings.Repeat("0", 64),
		HTTPClient:  server.Client(),
	}
	if _, err := EnsurePacker(context.Background(), config); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(config.ToolsDir, "packer-1.16.3", "packer")); !os.IsNotExist(err) {
		t.Fatalf("failed download left an installed binary: %v", err)
	}
}

func TestEnsurePackerRequiresChecksumForUnpinnedVersion(t *testing.T) {
	config := PackerConfig{Version: "1.16.4", ToolsDir: t.TempDir()}
	if _, err := EnsurePacker(context.Background(), config); err == nil || !strings.Contains(err.Error(), "no pinned SHA-256") {
		t.Fatalf("expected an unpinned-version error, got %v", err)
	}
}

func TestPackerPinsMatchShellFetcher(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "tools", "fetch-packer.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for key, checksum := range pinnedPackerChecksums {
		pattern := regexp.MustCompile(regexp.QuoteMeta(key) + `\) expected_sha256=([[:xdigit:]]+)`)
		match := pattern.FindSubmatch(script)
		if match == nil {
			t.Errorf("shell fetcher is missing checksum pin %s", key)
			continue
		}
		if got := string(match[1]); got != checksum {
			t.Errorf("checksum for %s differs: Go has %s, shell has %s", key, checksum, got)
		}
	}
	makefile, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	versionPattern := regexp.MustCompile(`(?m)^PACKER_VERSION \?= ([0-9]+\.[0-9]+\.[0-9]+)$`)
	match := versionPattern.FindSubmatch(makefile)
	if match == nil || string(match[1]) != DefaultPackerVersion {
		t.Errorf("default Go Packer version %s does not match Makefile pin", DefaultPackerVersion)
	}
}

func TestCheckDockerReportsServerVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Docker CLI fixture uses a POSIX shell script")
	}
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte("#!/bin/sh\nprintf '29.0.0\\n'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	version, err := CheckDocker(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if version != "29.0.0" {
		t.Fatalf("unexpected Docker server version: %s", version)
	}
}

func TestCheckDockerReportsUnavailableDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Docker CLI fixture uses a POSIX shell script")
	}
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte("#!/bin/sh\nprintf 'Cannot connect to the Docker daemon' >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := CheckDocker(context.Background()); err == nil || !strings.Contains(err.Error(), "Docker is unavailable") {
		t.Fatalf("expected unavailable Docker error, got %v", err)
	}
}

func packerArchive(t *testing.T, versionOutput string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "packer.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	header := &zip.FileHeader{Name: "packer", Method: zip.Deflate}
	header.SetMode(0755)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("#!/bin/sh\nif [ \"$1\" = version ]; then printf '%s' '" + versionOutput + "'; fi\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return archive
}
