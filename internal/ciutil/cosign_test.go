package ciutil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureCosignDownloadsAndReusesVerifiedBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cosign installer fixtures use a POSIX shell script")
	}
	platform, err := cosignPlatform(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skip(err)
	}
	asset := "cosign-" + strings.ReplaceAll(platform, "_", "-")
	binary := cosignFixture(DefaultCosignVersion)
	digest := sha256.Sum256(binary)
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/v"+DefaultCosignVersion+"/"+asset {
			t.Errorf("unexpected cosign release path %q", r.URL.Path)
		}
		_, _ = w.Write(binary)
	}))
	defer server.Close()

	config := CosignConfig{
		Version:     DefaultCosignVersion,
		ToolsDir:    filepath.Join(t.TempDir(), ".tools"),
		ReleasesURL: server.URL,
		SHA256:      hex.EncodeToString(digest[:]),
		HTTPClient:  server.Client(),
	}
	path, err := EnsureCosign(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(config.ToolsDir, "cosign-"+DefaultCosignVersion, "cosign") {
		t.Fatalf("unexpected install path: %s", path)
	}
	if err := CheckCosign(config); err != nil {
		t.Fatalf("installed cosign failed validation: %v", err)
	}
	if requests != 1 {
		t.Fatalf("expected one download, got %d", requests)
	}

	config.ReleasesURL = "http://127.0.0.1:1/unavailable"
	if _, err := EnsureCosign(context.Background(), config); err != nil {
		t.Fatalf("reusing an installed cosign should not download: %v", err)
	}
	if requests != 1 {
		t.Fatalf("expected the verified binary to be reused, got %d downloads", requests)
	}
}

func TestEnsureCosignRejectsChecksumMismatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cosign installer fixtures use a POSIX shell script")
	}
	binary := cosignFixture(DefaultCosignVersion)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(binary)
	}))
	defer server.Close()

	config := CosignConfig{
		Version:     DefaultCosignVersion,
		ToolsDir:    filepath.Join(t.TempDir(), ".tools"),
		ReleasesURL: server.URL,
		SHA256:      strings.Repeat("0", 64),
		HTTPClient:  server.Client(),
	}
	if _, err := EnsureCosign(context.Background(), config); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(config.ToolsDir, "cosign-"+DefaultCosignVersion, "cosign")); !os.IsNotExist(err) {
		t.Fatalf("failed download left an installed binary: %v", err)
	}
}

func TestEnsureCosignRequiresChecksumForUnpinnedVersion(t *testing.T) {
	config := CosignConfig{Version: "9.9.9", ToolsDir: t.TempDir()}
	if _, err := EnsureCosign(context.Background(), config); err == nil || !strings.Contains(err.Error(), "no pinned SHA-256") {
		t.Fatalf("expected an unpinned-version error, got %v", err)
	}
}

func TestPinnedCosignChecksumsAreSHA256(t *testing.T) {
	for key, checksum := range pinnedCosignChecksums {
		decoded, err := hex.DecodeString(checksum)
		if err != nil || len(decoded) != sha256.Size {
			t.Errorf("invalid SHA-256 pin for %s: %q", key, checksum)
		}
	}
}

func cosignFixture(version string) []byte {
	return []byte("#!/bin/sh\nif [ \"$1\" = version ]; then printf 'GitVersion: v" + version + "\\n'; exit 0; fi\nexit 0\n")
}
