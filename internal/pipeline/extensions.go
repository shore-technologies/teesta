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

type Extension struct {
	Name        string
	Dir         string
	Family      string
	BuilderVars string
	FamilyBuild bool
}

var extensionStagePattern = regexp.MustCompile(`^[0-9]{2}-[A-Za-z0-9_-]+\.sh$`)

func LoadExtensions(directories []string) ([]Extension, error) {
	result := make([]Extension, 0, len(directories))
	seenDirs := make(map[string]bool)
	seenNames := make(map[string]bool)
	for index, directory := range directories {
		absolute, err := filepath.Abs(directory)
		if err != nil {
			return nil, fmt.Errorf("resolve extension directory %q: %w", directory, err)
		}
		if strings.ContainsAny(absolute, ":\n") {
			return nil, fmt.Errorf("extension path %q must not contain a colon or newline", directory)
		}
		info, err := os.Stat(absolute)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("extension %q is not a directory", directory)
		}
		if seenDirs[absolute] {
			return nil, fmt.Errorf("extension directory %q was specified more than once", directory)
		}
		seenDirs[absolute] = true

		base := filepath.Base(absolute)
		if !safeNamePattern.MatchString(base) {
			return nil, fmt.Errorf("extension directory %q must have a simple name", directory)
		}
		extension := Extension{Dir: absolute}
		pipelinePath := filepath.Join(absolute, "pipeline.sh")
		if isRegularFile(pipelinePath) {
			extension.FamilyBuild = true
			builderVars := filepath.Join(absolute, "builder.pkrvars.hcl")
			contents, err := os.ReadFile(builderVars)
			if err != nil {
				return nil, fmt.Errorf("family extension %q is missing builder.pkrvars.hcl: %w", directory, err)
			}
			family, ok := stringField(string(contents), "family")
			if !ok || !safeNamePattern.MatchString(family) {
				return nil, fmt.Errorf("family extension %q has no valid family name", directory)
			}
			if !isRegularFile(filepath.Join(absolute, "builder.sh")) {
				return nil, fmt.Errorf("family extension %q is missing builder.sh", directory)
			}
			extension.Family = family
			extension.Name = family
			extension.BuilderVars = builderVars
		} else {
			extension.Name = fmt.Sprintf("%02d-%s", index+1, base)
			builderScript := filepath.Join(absolute, "builder.sh")
			if _, err := os.Stat(builderScript); err == nil && !isRegularFile(builderScript) {
				return nil, fmt.Errorf("extension builder hook must be a regular file")
			}
			initScript := filepath.Join(absolute, "init.sh")
			if _, err := os.Stat(initScript); err == nil && !isRegularFile(initScript) {
				return nil, fmt.Errorf("extension init hook must be a regular file")
			}
			rootfsPath := filepath.Join(absolute, "rootfs")
			if _, err := os.Stat(rootfsPath); err == nil && !infoIsDir(rootfsPath) {
				return nil, fmt.Errorf("extension rootfs hook must be a directory")
			}
			stagesDir := filepath.Join(absolute, "stages")
			if entries, err := os.ReadDir(stagesDir); err == nil {
				for _, entry := range entries {
					if entry.IsDir() || !entry.Type().IsRegular() || !extensionStagePattern.MatchString(entry.Name()) {
						return nil, fmt.Errorf("extension stage %q must be named NN-name.sh", entry.Name())
					}
				}
			} else if !os.IsNotExist(err) {
				return nil, fmt.Errorf("inspect extension stages: %w", err)
			}
			entries, stageErr := os.ReadDir(stagesDir)
			if !isRegularFile(builderScript) && !isRegularFile(initScript) && !infoIsDir(rootfsPath) &&
				(stageErr != nil || len(entries) == 0) {
				return nil, fmt.Errorf("extension %q contains no supported hooks", directory)
			}
		}
		if seenNames[extension.Name] {
			return nil, fmt.Errorf("extensions have a duplicate name %q", extension.Name)
		}
		seenNames[extension.Name] = true
		result = append(result, extension)
	}
	return result, nil
}

func ValidateExtensions(source fs.FS, extensions []Extension) error {
	families, err := ListFamilies(source)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(families)+len(extensions))
	for _, family := range families {
		seen[family] = true
	}
	for _, extension := range extensions {
		if !extension.FamilyBuild {
			continue
		}
		if seen[extension.Family] {
			return fmt.Errorf("family extension %q conflicts with an existing family", extension.Family)
		}
		seen[extension.Family] = true
	}
	if _, err := ListTargetsWithExtensions(source, extensions); err != nil {
		return err
	}
	return nil
}

func ListTargetsWithExtensions(source fs.FS, extensions []Extension) ([]Target, error) {
	targets, err := ListTargets(source)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(targets))
	for _, target := range targets {
		if seen[target.Name] {
			return nil, fmt.Errorf("duplicate target name %q", target.Name)
		}
		seen[target.Name] = true
	}
	for _, extension := range extensions {
		if !extension.FamilyBuild {
			continue
		}
		files, err := filepath.Glob(filepath.Join(extension.Dir, "targets", "*.pkrvars.hcl"))
		if err != nil {
			return nil, fmt.Errorf("list family extension targets: %w", err)
		}
		for _, file := range files {
			contents, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("read target %s: %w", file, err)
			}
			target, err := parseTarget(string(contents), file)
			if err != nil {
				return nil, err
			}
			if target.Family != extension.Family {
				return nil, fmt.Errorf("target %s declares family %q, want %q", target.Name, target.Family, extension.Family)
			}
			target.FamilyDir = extension.Dir
			target.VarFile, err = filepath.Abs(file)
			if err != nil {
				return nil, fmt.Errorf("resolve target file %s: %w", file, err)
			}
			if seen[target.Name] {
				return nil, fmt.Errorf("duplicate target name %q", target.Name)
			}
			seen[target.Name] = true
			targets = append(targets, target)
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func ResolveTargetWithExtensions(source fs.FS, nameOrPath string, extensions []Extension) (Target, error) {
	target, err := ResolveTarget(source, nameOrPath)
	if err == nil || strings.HasSuffix(nameOrPath, ".pkrvars.hcl") {
		return target, err
	}
	for _, extension := range extensions {
		if !extension.FamilyBuild {
			continue
		}
		file := filepath.Join(extension.Dir, "targets", nameOrPath+".pkrvars.hcl")
		contents, readErr := os.ReadFile(file)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			return Target{}, fmt.Errorf("read target %s: %w", file, readErr)
		}
		target, err = parseTarget(string(contents), file)
		if err != nil {
			return Target{}, err
		}
		if target.Family != extension.Family {
			return Target{}, fmt.Errorf("target %s declares family %q, want %q", target.Name, target.Family, extension.Family)
		}
		target.FamilyDir = extension.Dir
		target.VarFile, err = filepath.Abs(file)
		return target, err
	}
	return Target{}, err
}

func FamilyBuilderVarsWithExtensions(source fs.FS, family string, extensions []Extension) (string, string, error) {
	for _, extension := range extensions {
		if extension.FamilyBuild && extension.Family == family {
			return extension.BuilderVars, extension.Dir, nil
		}
	}
	vars, err := FamilyBuilderVars(source, family)
	if err != nil {
		return "", "", err
	}
	return vars, "extensions/" + family, nil
}

func AddOnExtensions(extensions []Extension) []Extension {
	result := make([]Extension, 0, len(extensions))
	for _, extension := range extensions {
		if !extension.FamilyBuild {
			result = append(result, extension)
		}
	}
	return result
}

func BuilderExtensionScripts(extensions []Extension) []string {
	var result []string
	for _, extension := range AddOnExtensions(extensions) {
		path := filepath.Join(extension.Dir, "builder.sh")
		if _, err := os.Stat(path); err == nil {
			result = append(result, path)
		}
	}
	return result
}

func ExtensionMounts(extensions []Extension) map[string]string {
	result := make(map[string]string)
	for _, extension := range AddOnExtensions(extensions) {
		result[extension.Name] = extension.Dir
	}
	return result
}

func infoIsDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
