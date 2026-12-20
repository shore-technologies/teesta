package hosttools

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// DefaultPackerVersion is the Packer release that the workflows and the
// container image of TEESTA install. TEESTA runs any release with its major
// version: the templates it ships are written for that major version.
const DefaultPackerVersion = "1.16.3"

// PackerInstallURL is where HashiCorp documents the installation of Packer.
const PackerInstallURL = "https://developer.hashicorp.com/packer/install"

var packerReportPattern = regexp.MustCompile(`^Packer v([0-9]+\.[0-9]+\.[0-9]+)\s*$`)

// FindPacker returns the HashiCorp Packer that a command runs: the executable
// that name resolves to, or the packer of the PATH when name is empty. TEESTA
// downloads no Packer. Another program of that name, such as the dictionary
// packer of cracklib, is an error: its version command does not answer as
// Packer does.
func FindPacker(ctx context.Context, lookPath func(string) (string, error), name string) (PathTool, error) {
	named := name != ""
	if !named {
		name = "packer"
	}
	output, path, err := probe(ctx, lookPath, name)
	if errors.Is(err, ErrNotInPath) {
		if named {
			return PathTool{}, fmt.Errorf("the Packer executable %q was not found", name)
		}
		return PathTool{}, fmt.Errorf("packer is not in the PATH; install Packer %s.x (%s) or name its executable with --packer PATH", major(DefaultPackerVersion), PackerInstallURL)
	}
	if err != nil {
		return PathTool{}, err
	}
	match := packerReportPattern.FindStringSubmatch(strings.SplitN(output, "\n", 2)[0])
	if match == nil {
		return PathTool{}, fmt.Errorf("%s is not HashiCorp Packer: its version command did not report a Packer release", path)
	}
	if usable, why := SameMajor(match[1], DefaultPackerVersion); !usable {
		return PathTool{}, fmt.Errorf("%s: %s; install Packer %s.x (%s)", path, why, major(DefaultPackerVersion), PackerInstallURL)
	}
	return PathTool{Path: path, Version: match[1]}, nil
}
