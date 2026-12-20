package hosttools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// PathTool is an installed copy of a tool that TEESTA runs: the executable
// that a name resolves to, and the release version that it reports.
type PathTool struct {
	Path    string
	Version string
}

// ErrNotInPath reports that no executable of the name was found.
var ErrNotInPath = errors.New("not in the PATH")

// probeTimeout bounds the version command of a tool.
const probeTimeout = 20 * time.Second

// probe runs the version command of the named tool. It runs in an empty
// temporary directory, without input and with a time limit, because the PATH
// can hold an unrelated program of the same name.
func probe(ctx context.Context, lookPath func(string) (string, error), name string) (string, string, error) {
	path, err := lookPath(name)
	if err != nil {
		return "", "", ErrNotInPath
	}
	dir, err := os.MkdirTemp("", "teesta-probe-")
	if err != nil {
		return "", "", fmt.Errorf("create a directory to run %s in: %w", path, err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, path, "version")
	command.Dir = dir
	output, err := command.CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%s did not answer its version command: %v", path, err)
	}
	return string(output), path, nil
}

// SameMajor reports whether a release version has the major version of the
// supported one. The options that TEESTA passes and the templates it ships
// are written for that major version.
func SameMajor(found, supported string) (bool, string) {
	have, err := parseRelease(found)
	if err != nil {
		return false, err.Error()
	}
	want, err := parseRelease(supported)
	if err != nil {
		return false, err.Error()
	}
	if have[0] != want[0] {
		return false, fmt.Sprintf("version %s is not a %d.x release", found, want[0])
	}
	return true, ""
}

func major(version string) string {
	return strings.SplitN(version, ".", 2)[0]
}

func parseRelease(version string) ([3]int, error) {
	var release [3]int
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return release, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
	}
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return release, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
		}
		release[index] = number
	}
	return release, nil
}
