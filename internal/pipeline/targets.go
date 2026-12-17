package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Target struct {
	Name          string
	Family        string
	FamilyDir     string
	PayloadKind   string
	PayloadSource string
	GuestTool     string
	// Services are the service profiles that the target builds by default.
	Services []string
	VarFile  string
}

var safeNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func ListTargets(source fs.FS) ([]Target, error) {
	files, err := fs.Glob(source, "extensions/*/targets/*.pkrvars.hcl")
	if err != nil {
		return nil, fmt.Errorf("list target files: %w", err)
	}
	targets := make([]Target, 0, len(files))
	for _, file := range files {
		contents, err := fs.ReadFile(source, file)
		if err != nil {
			return nil, fmt.Errorf("read target %s: %w", file, err)
		}
		target, err := parseTarget(string(contents), file)
		if err != nil {
			return nil, err
		}
		if filepath.Base(file) != target.Name+".pkrvars.hcl" {
			return nil, fmt.Errorf("target name %q does not match target file %s", target.Name, file)
		}
		targets = append(targets, target)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func ListFamilies(source fs.FS) ([]string, error) {
	files, err := fs.Glob(source, "extensions/*/builder.pkrvars.hcl")
	if err != nil {
		return nil, fmt.Errorf("list families: %w", err)
	}
	families := make([]string, 0, len(files))
	for _, file := range files {
		contents, err := fs.ReadFile(source, file)
		if err != nil {
			return nil, fmt.Errorf("read family vars %s: %w", file, err)
		}
		family, ok := stringField(string(contents), "family")
		if !ok || !safeNamePattern.MatchString(family) {
			return nil, fmt.Errorf("family vars %s has no valid family", file)
		}
		families = append(families, family)
	}
	sort.Strings(families)
	return families, nil
}

func ResolveTarget(source fs.FS, nameOrPath string) (Target, error) {
	if strings.HasSuffix(nameOrPath, ".pkrvars.hcl") {
		contents, err := os.ReadFile(nameOrPath)
		if err == nil {
			target, parseErr := parseTarget(string(contents), nameOrPath)
			if parseErr != nil {
				return Target{}, parseErr
			}
			absolute, absErr := filepath.Abs(nameOrPath)
			if absErr != nil {
				return Target{}, fmt.Errorf("resolve target file %s: %w", nameOrPath, absErr)
			}
			target.VarFile = absolute
			return target, nil
		}
		if !os.IsNotExist(err) {
			return Target{}, fmt.Errorf("read target file %s: %w", nameOrPath, err)
		}
	}
	if !safeNamePattern.MatchString(nameOrPath) {
		return Target{}, fmt.Errorf("invalid target name or file path %q", nameOrPath)
	}
	files, err := fs.Glob(source, "extensions/*/targets/"+nameOrPath+".pkrvars.hcl")
	if err != nil {
		return Target{}, fmt.Errorf("find target %s: %w", nameOrPath, err)
	}
	if len(files) == 0 {
		return Target{}, fmt.Errorf("unknown target %q", nameOrPath)
	}
	if len(files) > 1 {
		return Target{}, fmt.Errorf("target name %q is ambiguous", nameOrPath)
	}
	file := files[0]
	contents, err := fs.ReadFile(source, file)
	if err != nil {
		return Target{}, fmt.Errorf("read target %s: %w", file, err)
	}
	target, err := parseTarget(string(contents), file)
	if err != nil {
		return Target{}, err
	}
	if filepath.Base(file) != target.Name+".pkrvars.hcl" {
		return Target{}, fmt.Errorf("target name %q does not match target file %s", target.Name, file)
	}
	target.VarFile = file
	return target, nil
}

func FamilyBuilderVars(source fs.FS, family string) (string, error) {
	if !safeNamePattern.MatchString(family) {
		return "", fmt.Errorf("invalid family name %q", family)
	}
	file := "extensions/" + family + "/builder.pkrvars.hcl"
	if _, err := fs.Stat(source, file); err != nil {
		return "", fmt.Errorf("unknown family %q", family)
	}
	return file, nil
}

func parseTarget(contents, file string) (Target, error) {
	target := Target{VarFile: file}
	target.Name, _ = stringField(contents, "target")
	target.Family, _ = stringField(contents, "family")
	target.FamilyDir, _ = stringField(contents, "family_dir")
	if target.FamilyDir == "" {
		clean := filepath.ToSlash(file)
		if strings.Contains(clean, "/targets/") {
			target.FamilyDir = path.Dir(path.Dir(clean))
		} else {
			target.FamilyDir = "extensions/" + target.Family
		}
	}
	target.PayloadKind, _ = stringField(contents, "payload_kind")
	target.PayloadSource, _ = stringField(contents, "payload_source")
	target.GuestTool, _ = stringField(contents, "guest_tool")
	if services, _ := stringField(contents, "services"); services != "" {
		for _, service := range strings.Split(services, ",") {
			if !safeNamePattern.MatchString(service) {
				return Target{}, fmt.Errorf("target file %s names an invalid service %q", file, service)
			}
			target.Services = append(target.Services, service)
		}
	}
	if !safeNamePattern.MatchString(target.Name) {
		return Target{}, fmt.Errorf("target file %s has no valid target", file)
	}
	if !safeNamePattern.MatchString(target.Family) {
		return Target{}, fmt.Errorf("target %s has no valid family", file)
	}
	if target.GuestTool != "" {
		if _, err := GuestToolArch(target.GuestTool); err != nil {
			return Target{}, fmt.Errorf("target %s: %w", file, err)
		}
	}
	if strings.HasSuffix(file, ".pkrvars.hcl") && filepath.Base(file) != target.Name+".pkrvars.hcl" {
		return Target{}, fmt.Errorf("target name %q does not match target file %s", target.Name, file)
	}
	return target, nil
}

func stringField(contents, field string) (string, bool) {
	pattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(field) + `\s*=\s*"([^"]*)"`)
	match := pattern.FindStringSubmatch(contents)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// SelectServices checks the services chosen for a build against those of the
// target and returns the value of its services setting. Without a choice the
// target's own setting applies and the result is empty.
func SelectServices(target Target, chosen []string) (string, error) {
	if len(chosen) == 0 {
		return "", nil
	}
	if len(target.Services) == 0 {
		return "", fmt.Errorf("target %s has no services", target.Name)
	}
	selected := make(map[string]bool, len(chosen))
	for _, service := range chosen {
		known := false
		for _, candidate := range target.Services {
			known = known || candidate == service
		}
		if !known {
			return "", fmt.Errorf("target %s has no service %q; its services are: %s", target.Name, service, strings.Join(target.Services, ", "))
		}
		if selected[service] {
			return "", fmt.Errorf("service %s is given more than once", service)
		}
		selected[service] = true
	}
	// The order of the target, whatever the order of the options.
	var ordered []string
	for _, service := range target.Services {
		if selected[service] {
			ordered = append(ordered, service)
		}
	}
	return strings.Join(ordered, ","), nil
}
