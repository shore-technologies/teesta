package signing

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type InputKind string

const (
	InputBuildOutput InputKind = "build-output"
	InputFile        InputKind = "file"
	InputImage       InputKind = "image"
)

type Input struct {
	Kind      InputKind
	Value     string
	DigestRef bool
	Tagged    bool
}

const BlobBundleSuffix = ".sigstore.json"

var (
	imageComponentPattern = regexp.MustCompile(`^[a-z0-9]+(?:[._-]+[a-z0-9]+)*$`)
	imageHostPattern      = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$`)
	imageTagPattern       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	sha256DigestPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func ClassifyInput(argument string) (Input, error) {
	info, err := os.Stat(argument)
	if err == nil {
		switch {
		case info.IsDir():
			return Input{Kind: InputBuildOutput, Value: argument}, nil
		case info.Mode().IsRegular():
			return Input{Kind: InputFile, Value: argument}, nil
		default:
			return Input{}, fmt.Errorf("%q is neither a regular file nor a directory", argument)
		}
	}
	if !os.IsNotExist(err) {
		return Input{}, fmt.Errorf("inspect %q: %w", argument, err)
	}
	if reference, ok := ParseImageReference(argument); ok {
		return Input{Kind: InputImage, Value: reference.Value, DigestRef: reference.DigestRef, Tagged: reference.Tagged}, nil
	}
	return Input{Kind: InputBuildOutput, Value: argument}, nil
}

type ImageReference struct {
	Value     string
	DigestRef bool
	Tagged    bool
}

func ParseImageReference(value string) (ImageReference, bool) {
	if strings.Count(value, "@") == 1 {
		parts := strings.SplitN(value, "@", 2)
		if validImageName(parts[0]) && strings.HasPrefix(parts[1], "sha256:") && sha256DigestPattern.MatchString(strings.TrimPrefix(parts[1], "sha256:")) {
			return ImageReference{Value: value, DigestRef: true}, true
		}
		return ImageReference{}, false
	}
	if strings.Contains(value, "@") {
		return ImageReference{}, false
	}
	lastSlash := strings.LastIndex(value, "/")
	lastColon := strings.LastIndex(value, ":")
	if lastColon <= lastSlash {
		return ImageReference{}, false
	}
	name, tag := value[:lastColon], value[lastColon+1:]
	if !validImageName(name) || !imageTagPattern.MatchString(tag) {
		return ImageReference{}, false
	}
	return ImageReference{Value: value, Tagged: true}, true
}

func validImageName(value string) bool {
	if value == "" {
		return false
	}
	parts := strings.Split(value, "/")
	if len(parts) == 0 {
		return false
	}
	first := parts[0]
	if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
		if !imageHostPattern.MatchString(first) || len(parts) == 1 {
			return false
		}
		if colon := strings.LastIndex(first, ":"); colon >= 0 {
			port, err := strconv.Atoi(first[colon+1:])
			if err != nil || port < 1 || port > 65535 {
				return false
			}
		}
		parts = parts[1:]
	}
	for _, component := range parts {
		if !imageComponentPattern.MatchString(component) {
			return false
		}
	}
	return true
}
