package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

// Set at build time with -ldflags "-X main.version=<version>".
var version = "dev"

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		if _, err := fmt.Fprintln(stdout, "Usage: teesta version"); err != nil {
			return 1
		}
		if _, err := fmt.Fprintln(stdout, "  print the TEESTA version, platform, Go version and source revision"); err != nil {
			return 1
		}
		return 0
	}
	if len(args) != 0 {
		if _, err := fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(args, " ")); err != nil {
			return 1
		}
		return 2
	}
	if _, err := fmt.Fprintln(stdout, versionLine()); err != nil {
		return 1
	}
	return 0
}

func versionLine() string {
	details := []string{runtime.GOOS + "/" + runtime.GOARCH, runtime.Version()}
	if info, ok := debug.ReadBuildInfo(); ok {
		revision, modified := "", false
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				revision = setting.Value
			case "vcs.modified":
				modified = setting.Value == "true"
			}
		}
		if len(revision) > 12 {
			revision = revision[:12]
		}
		if revision != "" {
			if modified {
				revision += " modified"
			}
			details = append(details, "commit "+revision)
		}
	}
	return fmt.Sprintf("teesta %s (%s)", version, strings.Join(details, ", "))
}
