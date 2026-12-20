package main

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	cliReferencePath      = "../../docs/src/content/docs/reference/cli.mdx"
	cliReferenceStartMark = "{/* BEGIN GENERATED CLI COMMANDS */}"
	cliReferenceEndMark   = "{/* END GENERATED CLI COMMANDS */}"
)

func TestCLIReferenceIsCurrent(t *testing.T) {
	path, err := filepath.Abs(cliReferencePath)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	start := strings.Index(content, cliReferenceStartMark)
	end := strings.Index(content, cliReferenceEndMark)
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("CLI reference markers are missing or out of order in %s", path)
	}
	start += len(cliReferenceStartMark)
	actual := content[start:end]
	want := generateCLIReference()
	if os.Getenv("TEESTA_UPDATE_CLI_REFERENCE") == "1" {
		updated := content[:start] + want + content[end:]
		if err := os.WriteFile(path, []byte(updated), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if actual != want {
		t.Fatalf("CLI reference is stale; run `make cli-reference` to regenerate the command section")
	}
}

// The legal page of the site holds a copy of the LICENSE file, because the
// site is built without the rest of the repository.
func TestLegalPageHoldsTheLicense(t *testing.T) {
	license, err := os.ReadFile("../../LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../docs/src/content/docs/project/legal.mdx")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "```text\n"+strings.TrimRight(string(license), "\n")+"\n```") {
		t.Fatal("docs/src/content/docs/project/legal.mdx does not hold the text of LICENSE")
	}
}

func generateCLIReference() string {
	root := newRootCommand(io.Discard, io.Discard, &cliRuntime{})
	var output strings.Builder
	output.WriteString("\n")
	groups := []struct{ id, title string }{
		{commandGroupBuild, "🧱 Build Commands"},
		{commandGroupSign, "🔐 Signing Commands"},
		{commandGroupOther, "➕ Other Commands"},
	}
	for _, group := range groups {
		commands := make([]*cobra.Command, 0)
		for _, command := range root.Commands() {
			if !command.Hidden && command.GroupID == group.id {
				commands = append(commands, command)
			}
		}
		sort.Slice(commands, func(i, j int) bool { return commands[i].Name() < commands[j].Name() })
		output.WriteString("## " + group.title + "\n\n")
		for _, command := range commands {
			renderReferenceCommand(&output, command)
		}
	}
	return output.String()
}

// renderReferenceCommand writes the section of a command. Its heading is the
// name of the command with the emoji that the help of a terminal shows, so
// that the commands sit below their group in the table of contents like any
// other heading; the usage line below it states the command as it is typed.
func renderReferenceCommand(output *strings.Builder, command *cobra.Command) {
	words := strings.Fields(command.CommandPath())[1:]
	for index, word := range words {
		words[index] = strings.ToUpper(word[:1]) + word[1:]
	}
	heading := strings.Join(words, " ")
	if emoji := commandEmoji[command.Name()]; emoji != "" {
		// A character that is one column wide in a terminal is an emoji in
		// a browser only with the variation selector.
		if ansi.StringWidth(emoji) == 1 {
			emoji += "\uFE0F"
		}
		heading = emoji + " " + heading
	}
	output.WriteString("### " + escapeMDXText(heading) + "\n\n")
	output.WriteString("```text\nUsage: " + commandUsage(command) + "\n```\n\n")
	if command.Short != "" {
		output.WriteString(escapeMDXText(command.Short) + "\n\n")
	}
	if command.Long != "" && command.Long != command.Short {
		output.WriteString(escapeMDXText(command.Long) + "\n\n")
	}
	if command.Example != "" {
		output.WriteString("```sh\n" + normalizeExample(command.Example) + "\n```\n\n")
	}
	// The options of a command are one table, with a row that names each
	// group, so that the page has no heading below the command and the columns
	// of all groups line up. Every command has --help; the page states it once.
	flags := command.Flags()
	grouped := make(map[string][]*pflag.Flag)
	var groups []string
	flags.VisitAll(func(flag *pflag.Flag) {
		if flag.Hidden || flag.Name == "help" {
			return
		}
		group := "Options"
		if values := flag.Annotations["group"]; len(values) > 0 && values[0] != "" {
			group = values[0]
		}
		if _, ok := grouped[group]; !ok {
			groups = append(groups, group)
		}
		grouped[group] = append(grouped[group], flag)
	})
	sort.Strings(groups)
	if len(groups) != 0 {
		output.WriteString("| Option | Meaning |\n| --- | --- |\n")
	}
	for _, group := range groups {
		items := grouped[group]
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		output.WriteString("| **" + escapeMDXTable(group) + "** | |\n")
		for _, flag := range items {
			option := "--" + flag.Name
			if values := flag.Annotations["placeholder"]; len(values) > 0 {
				option += " " + values[0]
			} else if flag.NoOptDefVal == "" {
				option += " VALUE"
			}
			meaning := escapeMDXTable(flag.Usage)
			if value := helpDefault(flag); value != "" {
				meaning += " (default: `" + escapeMDXInline(value) + "`)"
			}
			output.WriteString("| `" + escapeMDXInline(option) + "` | " + meaning + " |\n")
		}
	}
	if len(groups) != 0 {
		output.WriteString("\n")
	}
	for _, child := range command.Commands() {
		if !child.Hidden && child.Name() != "help" {
			renderReferenceCommand(output, child)
		}
	}
}

func escapeMDXText(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "{", "&#123;", "}", "&#125;").Replace(value)
}

func escapeMDXInline(value string) string {
	return strings.NewReplacer("{", "&#123;", "}", "&#125;", "`", "&#96;").Replace(value)
}

func escapeMDXTable(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "|", "\\|", "{", "&#123;", "}", "&#125;").Replace(value)
}

func normalizeExample(value string) string {
	lines := strings.Split(strings.TrimSpace(value), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.Join(lines, "\n")
}
