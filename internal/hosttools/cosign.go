package hosttools

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// DefaultCosignVersion is the cosign release that the workflows and the
// container image of TEESTA install. TEESTA runs any release with its major
// version: the options it passes are those of that major version.
const DefaultCosignVersion = "3.1.7"

// CosignInstallURL is where Sigstore documents the installation of cosign.
const CosignInstallURL = "https://docs.sigstore.dev/cosign/system_config/installation/"

var cosignGitVersionPattern = regexp.MustCompile(`(?m)^GitVersion:\s*v?([0-9]+\.[0-9]+\.[0-9]+)\s*$`)

var cosignAnyGitVersionPattern = regexp.MustCompile(`(?m)^GitVersion:\s*(\S+)\s*$`)

// FindCosign returns the cosign that a command runs: the executable that name
// resolves to, or the cosign of the PATH when name is empty. TEESTA downloads
// no cosign. It has to be a release with the supported major version; with
// anyVersion, every cosign that reports a version is accepted, such as a build
// from a branch.
func FindCosign(ctx context.Context, lookPath func(string) (string, error), name string, anyVersion bool) (PathTool, error) {
	named := name != ""
	if !named {
		name = "cosign"
	}
	output, path, err := probe(ctx, lookPath, name)
	if errors.Is(err, ErrNotInPath) {
		if named {
			return PathTool{}, fmt.Errorf("the cosign executable %q was not found", name)
		}
		return PathTool{}, fmt.Errorf("cosign is not in the PATH; install cosign %s.x (%s) or name its executable with --cosign PATH", major(DefaultCosignVersion), CosignInstallURL)
	}
	if err != nil {
		return PathTool{}, err
	}
	if anyVersion {
		match := cosignAnyGitVersionPattern.FindStringSubmatch(output)
		if match == nil || strings.TrimPrefix(match[1], "v") == "" {
			return PathTool{}, fmt.Errorf("%s reports no cosign version", path)
		}
		return PathTool{Path: path, Version: strings.TrimPrefix(match[1], "v")}, nil
	}
	match := cosignGitVersionPattern.FindStringSubmatch(output)
	if match == nil {
		return PathTool{}, fmt.Errorf("%s reports no cosign release version; --cosign PATH with --allow-unpinned-cosign accepts any cosign", path)
	}
	if usable, why := SameMajor(match[1], DefaultCosignVersion); !usable {
		return PathTool{}, fmt.Errorf("%s: %s; install cosign %s.x (%s), or pass --cosign PATH with --allow-unpinned-cosign for any cosign", path, why, major(DefaultCosignVersion), CosignInstallURL)
	}
	return PathTool{Path: path, Version: match[1]}, nil
}
