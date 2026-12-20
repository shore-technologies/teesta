package pipeline

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// builderKeyLength is the number of hexadecimal digits of a builder tag.
const builderKeyLength = 12

// BuilderInputs are what the builder image of a target is made from: the
// variables of builder.pkrvars.hcl and the script that provisions the image.
type BuilderInputs struct {
	BaseImage string
	Version   string
	Script    []byte
}

// ReadBuilderInputs reads the builder variables and builder.sh of a target.
func ReadBuilderInputs(varsFile, scriptFile string) (BuilderInputs, error) {
	vars, err := os.ReadFile(varsFile)
	if err != nil {
		return BuilderInputs{}, fmt.Errorf("read builder variables: %w", err)
	}
	inputs := BuilderInputs{}
	var found bool
	if inputs.BaseImage, found = stringField(string(vars), "base_image"); !found || inputs.BaseImage == "" {
		return BuilderInputs{}, fmt.Errorf("%s has no base_image", varsFile)
	}
	if inputs.Version, found = stringField(string(vars), "builder_version"); !found || inputs.Version == "" {
		return BuilderInputs{}, fmt.Errorf("%s has no builder_version", varsFile)
	}
	if inputs.Script, err = os.ReadFile(scriptFile); err != nil {
		return BuilderInputs{}, fmt.Errorf("read builder script: %w", err)
	}
	return inputs, nil
}

// BuilderInputsKey names a builder image by what it is made from: the base
// image, the builder version, the bytes of builder.sh and the features. A
// changed input gives another key, and with it another image.
func BuilderInputsKey(inputs BuilderInputs, features map[string]string) string {
	digest := sha256.New()
	writeKeyField(digest, "base-image", []byte(inputs.BaseImage))
	writeKeyField(digest, "builder-version", []byte(inputs.Version))
	writeKeyField(digest, "builder.sh", inputs.Script)
	// The builder template passes a feature to the script under its name in
	// upper case.
	names := make([]string, 0, len(features))
	values := make(map[string]string, len(features))
	for name, value := range features {
		upper := strings.ToUpper(name)
		if _, seen := values[upper]; !seen {
			names = append(names, upper)
		}
		values[upper] = value
	}
	sort.Strings(names)
	for _, name := range names {
		writeKeyField(digest, "feature:"+name, []byte(values[name]))
	}
	return hex.EncodeToString(digest.Sum(nil))[:builderKeyLength]
}

// DerivedBuilderKey names the image that the builder scripts of add-on
// extensions make from a base image: the ID of that image and the bytes of
// the scripts, in the order in which they run.
func DerivedBuilderKey(baseImageID string, scripts []string) (string, error) {
	digest := sha256.New()
	writeKeyField(digest, "base-image-id", []byte(baseImageID))
	for _, script := range scripts {
		contents, err := os.ReadFile(script)
		if err != nil {
			return "", fmt.Errorf("read extension builder script: %w", err)
		}
		writeKeyField(digest, "extension-builder.sh", contents)
	}
	return hex.EncodeToString(digest.Sum(nil))[:builderKeyLength], nil
}

// BuilderFilesEqual reports whether a pipeline has the builder files of a
// target, builder.pkrvars.hcl and builder.sh, with the bytes that another
// pipeline has. A builder image that was published for the one then fits the
// other.
func BuilderFilesEqual(source, other fs.FS, target string) bool {
	if !safeNamePattern.MatchString(target) {
		return false
	}
	for _, name := range []string{"builder.pkrvars.hcl", "builder.sh"} {
		file := "extensions/" + target + "/" + name
		contents, err := fs.ReadFile(source, file)
		if err != nil {
			return false
		}
		reference, err := fs.ReadFile(other, file)
		if err != nil || !bytes.Equal(contents, reference) {
			return false
		}
	}
	return true
}

// BuilderImageName is the local name of a builder image of a pipeline.
func BuilderImageName(pipeline, key string) string {
	return "tee-builder-" + pipeline + ":" + key
}

// Every field is written with its name and its length, so that two different
// sets of inputs never give the same bytes.
func writeKeyField(digest hash.Hash, name string, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(name)))
	digest.Write(length[:])
	digest.Write([]byte(name))
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	digest.Write(length[:])
	digest.Write(value)
}

// BuilderArgs builds the builder image of a target from its builder.sh and
// tags it tee-builder-<target>:<imageTag>.
func BuilderArgs(pipelineDir, targetVars, targetDir string, features map[string]string, imageTag string) []string {
	targetVars, targetDir = pipelinePaths(pipelineDir, targetVars, targetDir)
	return []string{
		"build",
		"-var-file=" + targetVars,
		"-var", "target_dir=" + targetDir,
		"-var", "features=" + HCLMap(features),
		"-var", "image_tag=" + imageTag,
		filepath.Join(pipelineDir, "images", "builder"),
	}
}

// LayerArgs runs the builder scripts of add-on extensions on top of a builder
// image that the Docker daemon has, and tags the result
// tee-builder-<target>:<imageTag>.
func LayerArgs(pipelineDir, targetVars, targetDir, baseImage string, scripts []string, imageTag string) []string {
	targetVars, targetDir = pipelinePaths(pipelineDir, targetVars, targetDir)
	return []string{
		"build",
		"-var-file=" + targetVars,
		"-var", "target_dir=" + targetDir,
		"-var", "layer=true",
		"-var", "base_image=" + baseImage,
		"-var", "builder_extensions=" + HCLList(scripts),
		"-var", "image_tag=" + imageTag,
		filepath.Join(pipelineDir, "images", "builder"),
	}
}

func pipelinePaths(pipelineDir, targetVars, targetDir string) (string, string) {
	if !filepath.IsAbs(targetVars) {
		targetVars = filepath.Join(pipelineDir, filepath.FromSlash(targetVars))
	}
	if !filepath.IsAbs(targetDir) {
		targetDir = filepath.Join(pipelineDir, filepath.FromSlash(targetDir))
	}
	return targetVars, targetDir
}
