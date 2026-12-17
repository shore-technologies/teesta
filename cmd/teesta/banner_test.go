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
	printBanner(&buffer)
	if buffer.Len() != 0 {
		t.Fatalf("banner written to a buffer: %q", buffer.String())
	}

	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	printBanner(file)
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("banner written to a regular file (%d bytes)", info.Size())
	}

	var usage bytes.Buffer
	printUsage(&usage)
	if !strings.HasPrefix(usage.String(), "Usage: teesta ") {
		t.Fatalf("usage output changed for non-terminals: %q", usage.String())
	}
}
