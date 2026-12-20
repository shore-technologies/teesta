package pipeline

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

type BuildOptions struct {
	BuilderImage string
	// What the record states about the builder image: its reference and
	// digest, and those of the image it was derived from by the builder
	// scripts of add-on extensions.
	BuilderImageRef    string
	BuilderImageDigest string
	BuilderBaseRef     string
	BuilderBaseDigest  string

	Payload        string
	PayloadSet     bool
	PayloadRef     string
	PayloadKind    string
	PayloadKindSet bool
	CacheVolume    string
	CachePath      string
	Settings       map[string]string
	Mounts         map[string]string
	TargetDir      string
	Extensions     map[string]string
	Privileged     bool
	Devices        []string
	Output         string
	OutputUID      string
	OutputGID      string
}

func InitArgs(pipelineDir string) [][]string {
	return [][]string{
		{"init", filepath.Join(pipelineDir, "images", "builder")},
		{"init", filepath.Join(pipelineDir, "images", "build")},
	}
}

func BuildArgs(pipelineDir string, target Target, options BuildOptions) []string {
	varFile := target.VarFile
	if !filepath.IsAbs(varFile) {
		varFile = filepath.Join(pipelineDir, filepath.FromSlash(varFile))
	}
	args := []string{"build", "-var-file=" + varFile}
	targetDir := options.TargetDir
	if !filepath.IsAbs(targetDir) {
		targetDir = filepath.Join(pipelineDir, filepath.FromSlash(targetDir))
	}
	args = append(args, "-var", "pipeline="+target.Pipeline, "-var", "target_dir="+targetDir)
	if options.BuilderImage != "" {
		args = append(args, "-var", "builder_image="+options.BuilderImage)
	}
	if options.BuilderImageRef != "" {
		args = append(args, "-var", "builder_image_ref="+options.BuilderImageRef, "-var", "builder_image_digest="+options.BuilderImageDigest)
		if options.BuilderBaseRef != "" {
			args = append(args, "-var", "builder_base_ref="+options.BuilderBaseRef, "-var", "builder_base_digest="+options.BuilderBaseDigest)
		}
	}
	if options.PayloadSet || options.Payload != "" {
		args = append(args, "-var", "payload_source="+options.Payload)
	}
	if options.PayloadRef != "" {
		args = append(args, "-var", "payload_ref="+HCLString(options.PayloadRef))
	}
	if options.PayloadKindSet || options.PayloadKind != "" {
		args = append(args, "-var", "payload_kind="+options.PayloadKind)
	}
	if options.CacheVolume != "" {
		args = append(args, "-var", "cache_volume="+options.CacheVolume)
	}
	if options.CachePath != "" {
		args = append(args, "-var", "cache_path="+options.CachePath)
	}
	args = append(args,
		"-var", "settings_override="+HCLMap(options.Settings),
		"-var", "mounts="+HCLMap(options.Mounts),
		"-var", "extensions="+HCLMap(options.Extensions),
		"-var", fmt.Sprintf("privileged=%t", options.Privileged),
		"-var", "devices="+HCLList(options.Devices),
		"-var", "output_dir="+options.Output,
		"-var", "output_uid="+options.OutputUID,
		"-var", "output_gid="+options.OutputGID,
		filepath.Join(pipelineDir, "images", "build"),
	)
	return args
}

func HCLMap(values map[string]string) string {
	if len(values) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	items := make([]string, 0, len(keys))
	for _, key := range keys {
		items = append(items, HCLString(key)+" = "+HCLString(values[key]))
	}
	return "{" + strings.Join(items, ", ") + "}"
}

func HCLList(values []string) string {
	items := make([]string, len(values))
	for index, value := range values {
		items[index] = HCLString(value)
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func HCLString(value string) string {
	var escaped strings.Builder
	escaped.Grow(len(value) + 2)
	escaped.WriteByte('"')
	for index := 0; index < len(value); index++ {
		switch value[index] {
		case '\\':
			escaped.WriteString(`\\`)
		case '"':
			escaped.WriteString(`\"`)
		case '\n':
			escaped.WriteString(`\n`)
		case '\r':
			escaped.WriteString(`\r`)
		case '\t':
			escaped.WriteString(`\t`)
		case '$':
			if index+1 < len(value) && value[index+1] == '{' {
				escaped.WriteString("$$")
			} else {
				escaped.WriteByte(value[index])
			}
		case '%':
			if index+1 < len(value) && value[index+1] == '{' {
				escaped.WriteString("%%")
			} else {
				escaped.WriteByte(value[index])
			}
		default:
			escaped.WriteByte(value[index])
		}
	}
	escaped.WriteByte('"')
	return escaped.String()
}

func ParseKeyValue(value string) (string, string, error) {
	key, item, ok := strings.Cut(value, "=")
	if !ok || key == "" {
		return "", "", fmt.Errorf("expected KEY=VALUE, got %q", value)
	}
	return key, item, nil
}
