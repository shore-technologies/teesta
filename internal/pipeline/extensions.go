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
	Target      string
	BuilderVars string
	TargetBuild bool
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
			extension.TargetBuild = true
			builderVars := filepath.Join(absolute, "builder.pkrvars.hcl")
			contents, err := os.ReadFile(builderVars)
			if err != nil {
				return nil, fmt.Errorf("target extension %q is missing builder.pkrvars.hcl: %w", directory, err)
			}
			builderTarget, ok := stringField(string(contents), "target")
			if !ok || !safeNamePattern.MatchString(builderTarget) {
				return nil, fmt.Errorf("target extension %q has no valid target name in builder.pkrvars.hcl", directory)
			}
			if !isRegularFile(filepath.Join(absolute, "builder.sh")) {
				return nil, fmt.Errorf("target extension %q is missing builder.sh", directory)
			}
			targetFile := filepath.Join(absolute, "target.pkrvars.hcl")
			targetContents, err := os.ReadFile(targetFile)
			if err != nil {
				return nil, fmt.Errorf("target extension %q is missing target.pkrvars.hcl: %w", directory, err)
			}
			target, err := parseTarget(string(targetContents), targetFile)
			if err != nil {
				return nil, err
			}
			if target.Name != base || builderTarget != target.Name {
				return nil, fmt.Errorf("target extension directory %q, builder and target files must all name the same target", directory)
			}
			if target.Pipeline != "" && target.Pipeline != target.Name {
				return nil, fmt.Errorf("target extension %q must use itself as its pipeline", directory)
			}
			extension.Target = target.Name
			extension.Name = target.Name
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
	targets, err := ListTargets(source)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(targets)+len(extensions))
	for _, target := range targets {
		seen[target.Name] = true
	}
	for _, extension := range extensions {
		if !extension.TargetBuild {
			continue
		}
		if seen[extension.Target] {
			return fmt.Errorf("target extension %q conflicts with an existing target", extension.Target)
		}
		seen[extension.Target] = true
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
		if !extension.TargetBuild {
			continue
		}
		file := filepath.Join(extension.Dir, "target.pkrvars.hcl")
		contents, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read target %s: %w", file, err)
		}
		target, err := parseTarget(string(contents), file)
		if err != nil {
			return nil, err
		}
		target.Pipeline = extension.Target
		target.Dir = extension.Dir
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
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func ResolveTargetWithExtensions(source fs.FS, nameOrPath string, extensions []Extension) (Target, error) {
	target, err := ResolveTarget(source, nameOrPath)
	if err == nil {
		if target.Pipeline != target.Name {
			for _, extension := range extensions {
				if extension.TargetBuild && extension.Target == target.Name {
					return Target{}, fmt.Errorf("target file %s is named like the target %s of an extension; give it another target name", nameOrPath, target.Name)
				}
			}
		}
		target.Dir, err = pipelineDirectory(source, target.Pipeline, extensions)
		if err != nil {
			return Target{}, err
		}
		return target, nil
	}
	if strings.HasSuffix(nameOrPath, ".pkrvars.hcl") {
		return Target{}, err
	}
	for _, extension := range extensions {
		if !extension.TargetBuild || extension.Target != nameOrPath {
			continue
		}
		file := filepath.Join(extension.Dir, "target.pkrvars.hcl")
		contents, readErr := os.ReadFile(file)
		if readErr != nil {
			return Target{}, fmt.Errorf("read target %s: %w", file, readErr)
		}
		target, err = parseTarget(string(contents), file)
		if err != nil {
			return Target{}, err
		}
		if target.Name != extension.Target {
			return Target{}, fmt.Errorf("target extension %q declares target %q", extension.Target, target.Name)
		}
		target.Pipeline = extension.Target
		target.Dir = extension.Dir
		target.VarFile, err = filepath.Abs(file)
		return target, err
	}
	return Target{}, err
}

func BuilderVarsFor(source fs.FS, target string, extensions []Extension) (string, string, error) {
	for _, extension := range extensions {
		if extension.TargetBuild && extension.Target == target {
			return extension.BuilderVars, extension.Dir, nil
		}
	}
	if !safeNamePattern.MatchString(target) {
		return "", "", fmt.Errorf("invalid target name %q", target)
	}
	vars := "extensions/" + target + "/builder.pkrvars.hcl"
	if _, err := fs.Stat(source, vars); err != nil {
		return "", "", fmt.Errorf("unknown target %q", target)
	}
	return vars, "extensions/" + target, nil
}

func pipelineDirectory(source fs.FS, target string, extensions []Extension) (string, error) {
	if !safeNamePattern.MatchString(target) {
		return "", fmt.Errorf("invalid pipeline name %q", target)
	}
	for _, extension := range extensions {
		if extension.TargetBuild && extension.Target == target {
			return extension.Dir, nil
		}
	}
	directory := "extensions/" + target
	if _, err := fs.Stat(source, directory+"/pipeline.sh"); err != nil {
		return "", fmt.Errorf("unknown pipeline %q", target)
	}
	return directory, nil
}

func AddOnExtensions(extensions []Extension) []Extension {
	result := make([]Extension, 0, len(extensions))
	for _, extension := range extensions {
		if !extension.TargetBuild {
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
