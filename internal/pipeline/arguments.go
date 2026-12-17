package pipeline

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

type BuildOptions struct {
	BuilderImage   string
	Payload        string
	PayloadSet     bool
	PayloadRef     string
	PayloadKind    string
	PayloadKindSet bool
	GuestTool      string
	CacheVolume    string
	CachePath      string
	Settings       map[string]string
	Mounts         map[string]string
	FamilyDir      string
	Extensions     map[string]string
	Privileged     bool
	Devices        []string
	Output         string
	OutputUID      string
	OutputGID      string
}

func InitArgs(pipelineDir string) [][]string {
	return [][]string{
		{"init", filepath.Join(pipelineDir, "packer", "builder")},
		{"init", filepath.Join(pipelineDir, "packer", "build")},
	}
}

func BuilderArgs(pipelineDir, familyVars, familyDir string, features map[string]string, builderExtensions []string) []string {
	if !filepath.IsAbs(familyVars) {
		familyVars = filepath.Join(pipelineDir, filepath.FromSlash(familyVars))
	}
	if !filepath.IsAbs(familyDir) {
		familyDir = filepath.Join(pipelineDir, filepath.FromSlash(familyDir))
	}
	return []string{
		"build",
		"-var-file=" + familyVars,
		"-var", "family_dir=" + familyDir,
		"-var", "features=" + HCLMap(features),
		"-var", "builder_extensions=" + HCLList(builderExtensions),
		filepath.Join(pipelineDir, "packer", "builder"),
	}
}

func BuildArgs(pipelineDir string, target Target, options BuildOptions) []string {
	varFile := target.VarFile
	if !filepath.IsAbs(varFile) {
		varFile = filepath.Join(pipelineDir, filepath.FromSlash(varFile))
	}
	args := []string{"build", "-var-file=" + varFile}
	familyDir := options.FamilyDir
	if !filepath.IsAbs(familyDir) {
		familyDir = filepath.Join(pipelineDir, filepath.FromSlash(familyDir))
	}
	args = append(args, "-var", "family_dir="+familyDir)
	if options.BuilderImage != "" {
		args = append(args, "-var", "builder_image="+options.BuilderImage)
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
	if options.GuestTool != "" {
		args = append(args, "-var", "guest_tool_path="+options.GuestTool)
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
		filepath.Join(pipelineDir, "packer", "build"),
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
