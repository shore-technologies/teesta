package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBannerNotPrintedToNonTerminal(t *testing.T) {
	var buffer bytes.Buffer
	if err := printBanner(&buffer); err != nil {
		t.Fatal(err)
	}
	if buffer.Len() != 0 {
		t.Fatalf("banner written to a buffer: %q", buffer.String())
	}

	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close output file: %v", err)
		}
	}()
	if err := printBanner(file); err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("banner written to a regular file (%d bytes)", info.Size())
	}

	var usage bytes.Buffer
	if err := printUsage(&usage); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(usage.String(), "Usage: teesta ") {
		t.Fatalf("usage output changed for non-terminals: %q", usage.String())
	}
}
