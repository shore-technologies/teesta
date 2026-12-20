package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Target struct {
	Name          string
	Pipeline      string
	Dir           string
	PayloadKind   string
	PayloadSource string
	// PayloadRequired states that a build of the target cannot do without
	// a payload.
	PayloadRequired bool
	// Profiles are the profiles that the target offers, in the order of the
	// target file.
	Profiles []string
	// ProfileSelection says what a build makes when no profile is selected:
	// every profile (all), none (any), or nothing, because exactly one must
	// be selected (one).
	ProfileSelection string
	VarFile          string
}

var safeNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func ListTargets(source fs.FS) ([]Target, error) {
	files, err := fs.Glob(source, "extensions/*/target.pkrvars.hcl")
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
		directory := filepath.Base(filepath.Dir(file))
		if directory != target.Name {
			return nil, fmt.Errorf("target directory %q does not match target name %q", directory, target.Name)
		}
		if target.Pipeline != directory {
			return nil, fmt.Errorf("target %q declares pipeline %q, want %q", target.Name, target.Pipeline, directory)
		}
		target.Dir = filepath.ToSlash(filepath.Dir(file))
		targets = append(targets, target)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func ResolveTarget(source fs.FS, nameOrPath string) (Target, error) {
	if strings.HasSuffix(nameOrPath, ".pkrvars.hcl") {
		contents, err := os.ReadFile(nameOrPath)
		if err == nil {
			target, parseErr := parseTarget(string(contents), nameOrPath)
			if parseErr != nil {
				return Target{}, parseErr
			}
			known, listErr := ListTargets(source)
			if listErr != nil {
				return Target{}, listErr
			}
			names := make([]string, len(known))
			for index, item := range known {
				names[index] = item.Name
			}
			if target.Pipeline == "" {
				return Target{}, fmt.Errorf("target file %s names no pipeline: add pipeline = \"TARGET\" with the target whose pipeline it builds with (%s)", nameOrPath, strings.Join(names, ", "))
			}
			if _, declared := stringField(string(contents), "pipeline"); declared {
				for _, name := range names {
					if name == target.Name {
						return Target{}, fmt.Errorf("target file %s is named like the built-in target %s; give it another target name", nameOrPath, name)
					}
				}
			}
			absolute, absErr := filepath.Abs(nameOrPath)
			if absErr != nil {
				return Target{}, fmt.Errorf("resolve target file %s: %w", nameOrPath, absErr)
			}
			target.VarFile = absolute
			if target.Dir == "" {
				target.Dir = filepath.ToSlash(filepath.Join("extensions", target.Pipeline))
			}
			return target, nil
		}
		if !os.IsNotExist(err) {
			return Target{}, fmt.Errorf("read target file %s: %w", nameOrPath, err)
		}
	}
	if !safeNamePattern.MatchString(nameOrPath) {
		return Target{}, fmt.Errorf("invalid target name or file path %q", nameOrPath)
	}
	targets, err := ListTargets(source)
	if err != nil {
		return Target{}, err
	}
	for _, target := range targets {
		if target.Name == nameOrPath {
			return target, nil
		}
	}
	return Target{}, fmt.Errorf("unknown target %q", nameOrPath)
}

func parseTarget(contents, file string) (Target, error) {
	target := Target{VarFile: file}
	target.Name, _ = stringField(contents, "target")
	target.Pipeline, _ = stringField(contents, "pipeline")
	if target.Pipeline == "" && isTargetFileInDirectory(file, target.Name) {
		target.Pipeline = target.Name
		target.Dir = filepath.ToSlash(filepath.Dir(file))
	}
	target.PayloadKind, _ = stringField(contents, "payload_kind")
	target.PayloadSource, _ = stringField(contents, "payload_source")
	target.PayloadRequired = payloadRequiredPattern.MatchString(contents)
	if profiles, _ := stringField(contents, "profiles"); profiles != "" {
		for _, profile := range strings.Split(profiles, ",") {
			if !safeNamePattern.MatchString(profile) {
				return Target{}, fmt.Errorf("target file %s names an invalid profile %q", file, profile)
			}
			target.Profiles = append(target.Profiles, profile)
		}
	}
	target.ProfileSelection, _ = stringField(contents, "profile_selection")
	if target.ProfileSelection == "" {
		target.ProfileSelection = ProfilesAll
	}
	switch target.ProfileSelection {
	case ProfilesAll, ProfilesAny, ProfilesOne:
	default:
		return Target{}, fmt.Errorf("target file %s has the profile_selection %q; it is all, any or one", file, target.ProfileSelection)
	}
	if !safeNamePattern.MatchString(target.Name) {
		return Target{}, fmt.Errorf("target file %s has no valid target", file)
	}
	if target.Pipeline != "" && !safeNamePattern.MatchString(target.Pipeline) {
		return Target{}, fmt.Errorf("target file %s has no valid pipeline", file)
	}
	return target, nil
}

func isTargetFileInDirectory(file, target string) bool {
	clean := strings.Trim(filepath.ToSlash(filepath.Clean(file)), "/")
	parts := strings.Split(clean, "/")
	return len(parts) >= 3 && parts[len(parts)-3] == "extensions" && parts[len(parts)-2] == target && parts[len(parts)-1] == "target.pkrvars.hcl"
}

var payloadRequiredPattern = regexp.MustCompile(`(?m)^\s*payload_required\s*=\s*true\s*$`)

func stringField(contents, field string) (string, bool) {
	pattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(field) + `\s*=\s*"([^"]*)"`)
	match := pattern.FindStringSubmatch(contents)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// The values of profile_selection in a target file.
const (
	ProfilesAll = "all"
	ProfilesAny = "any"
	ProfilesOne = "one"
)

// SelectProfiles checks the profiles chosen for a build against those of the
// target and returns the value of its profiles setting, in the order of the
// target file. Without a choice the result is empty and the target's own
// rule applies; a target that builds exactly one profile needs a choice
// unless the caller set the profiles setting itself (settingGiven).
func SelectProfiles(target Target, chosen []string, settingGiven bool) (string, error) {
	if len(chosen) == 0 {
		if target.ProfileSelection == ProfilesOne && len(target.Profiles) != 0 && !settingGiven {
			return "", fmt.Errorf("target %s needs a profile: pass --profile %s", target.Name, strings.Join(target.Profiles, " or --profile "))
		}
		return "", nil
	}
	if len(target.Profiles) == 0 {
		return "", fmt.Errorf("target %s has no profiles", target.Name)
	}
	selected := make(map[string]bool, len(chosen))
	for _, profile := range chosen {
		known := false
		for _, candidate := range target.Profiles {
			known = known || candidate == profile
		}
		if !known {
			return "", fmt.Errorf("target %s has no profile %q; its profiles are: %s", target.Name, profile, strings.Join(target.Profiles, ", "))
		}
		if selected[profile] {
			return "", fmt.Errorf("profile %s is given more than once", profile)
		}
		selected[profile] = true
	}
	if target.ProfileSelection == ProfilesOne && len(selected) > 1 {
		return "", fmt.Errorf("target %s builds one profile at a time", target.Name)
	}
	// The order of the target, whatever the order of the options.
	var ordered []string
	for _, profile := range target.Profiles {
		if selected[profile] {
			ordered = append(ordered, profile)
		}
	}
	return strings.Join(ordered, ","), nil
}
