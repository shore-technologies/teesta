package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestVersionCommandPrintsVersionAndPlatform(t *testing.T) {
	for _, command := range []string{"version", "--version"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{command}, &stdout, &stderr); code != 0 {
			t.Fatalf("%s returned %d: %s", command, code, stderr.String())
		}
		want := "teesta dev (" + runtime.GOOS + "/" + runtime.GOARCH + ", " + runtime.Version()
		if !strings.HasPrefix(stdout.String(), want) || !strings.HasSuffix(stdout.String(), ")\n") || strings.Count(stdout.String(), "\n") != 1 {
			t.Fatalf("%s printed %q, want one line starting with %q", command, stdout.String(), want)
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s wrote to stderr: %q", command, stderr.String())
		}
	}
}

func TestVersionCommandPrintsTheInjectedVersion(t *testing.T) {
	old := version
	version = "v1.2.3"
	t.Cleanup(func() { version = old })
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "teesta v1.2.3 (") {
		t.Fatalf("version returned %d and printed %q", code, stdout.String())
	}
}

func TestVersionCommandRejectsArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version", "extra"}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "unexpected arguments: extra") {
		t.Fatalf("version with arguments returned %d and %q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version", "--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Usage: teesta version") {
		t.Fatalf("version --help returned %d and %q", code, stdout.String())
	}
}

func TestUsageListsTheVersionCommandAndSigstoreOptions(t *testing.T) {
	var usage bytes.Buffer
	printUsage(&usage)
	for _, want := range []string{
		"<list|eject|builder|build|sign|verify|attest|emulate|launch|version>",
		"  version                                   print the TEESTA version and platform",
		"--sigstore-instance production|staging (or TEESTA_SIGSTORE_INSTANCE) --trusted-root FILE --signing-config FILE",
	} {
		if !strings.Contains(usage.String(), want) {
			t.Errorf("usage does not contain %q:\n%s", want, usage.String())
		}
	}
}
