package ciutil

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRequirementsReportsEveryFailure(t *testing.T) {
	err := CheckRequirements(context.Background(),
		Requirement{Name: "Docker", Check: func(context.Context) error { return os.ErrNotExist }, Fix: "start Docker"},
		Requirement{Name: "Packer", Check: func(context.Context) error { return os.ErrPermission }},
	)
	if err == nil {
		t.Fatal("expected failed requirements")
	}
	for _, expected := range []string{"Docker: file does not exist; start Docker", "Packer: permission denied"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("error %q does not contain %q", err, expected)
		}
	}
}

func TestCheckRequirementsPassesWhenChecksPass(t *testing.T) {
	if err := CheckRequirements(context.Background(), Requirement{
		Name:  "available",
		Check: func(context.Context) error { return nil },
	}); err != nil {
		t.Fatalf("CheckRequirements returned %v", err)
	}
}

func TestCheckQEMUReadsVersion(t *testing.T) {
	binDir := t.TempDir()
	writeExecutable(t, filepath.Join(binDir, "qemu-system-x86_64"), "#!/bin/sh\nprintf 'QEMU emulator version 9.1.0 (test)\\n'\n")
	t.Setenv("PATH", binDir)

	version, err := CheckQEMU(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if version != "9.1.0" {
		t.Fatalf("QEMU version = %q, want 9.1.0", version)
	}
}

func TestCheckQEMURejectsMissingOrUnexpectedBinary(t *testing.T) {
	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	if _, err := CheckQEMU(context.Background()); err == nil || !strings.Contains(err.Error(), "not found on PATH") {
		t.Fatalf("missing QEMU error = %v", err)
	}
	writeExecutable(t, filepath.Join(binDir, "qemu-system-x86_64"), "#!/bin/sh\nprintf 'not QEMU\\n'\n")
	if _, err := CheckQEMU(context.Background()); err == nil || !strings.Contains(err.Error(), "unexpected version output") {
		t.Fatalf("unexpected QEMU output error = %v", err)
	}
}

func TestKVMStatusReportsMissingAndNonDevicePaths(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if available, detail := kvmStatus(missing); available || !strings.Contains(detail, "KVM is unavailable") {
		t.Fatalf("missing KVM status = %t, %q", available, detail)
	}
	regularFile := filepath.Join(t.TempDir(), "kvm")
	if err := os.WriteFile(regularFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if available, detail := kvmStatus(regularFile); available || !strings.Contains(detail, "not a device") {
		t.Fatalf("regular file KVM status = %t, %q", available, detail)
	}
}

func writeExecutable(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0755); err != nil {
		t.Fatal(err)
	}
}
