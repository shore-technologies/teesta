package hosttools

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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
	if _, err := CheckDocker(context.Background()); err == nil || !strings.Contains(err.Error(), "docker is unavailable") {
		t.Fatalf("expected unavailable Docker error, got %v", err)
	}
}
