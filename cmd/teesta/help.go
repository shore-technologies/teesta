package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/term"
	"github.com/shore-technologies/teesta/internal/ui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// commandEmoji is the emoji of each command. A terminal shows it in the help,
// and the CLI reference of the site shows it in the heading of the command.
// Each one is a single character, because an emoji with a variation selector
// takes one column in some terminals and two in others, and the columns after
// it no longer line up. The keyboard is an emoji only with the selector:
// without it every terminal draws it one column wide, the help pads it, and
// the CLI reference adds the selector.
var commandEmoji = map[string]string{
	"build":      "🔨",
	"eject":      "📤",
	"list":       "🎯",
	"sign":       "🔏",
	"verify":     "✅",
	"completion": "⌨",
	"version":    "🔖",
}

func renderHelp(command *cobra.Command, output io.Writer) string {
	styles := ui.New(output)
	var text strings.Builder
	if command == command.Root() {
		renderRootHelp(&text, command, styles)
		return text.String()
	}
	renderCommandHelp(&text, command, styles, helpWidth(output))
	return text.String()
}

func renderRootHelp(output *strings.Builder, root *cobra.Command, styles *ui.Styles) {
	fmt.Fprintf(output, "%s %s\n\n", styles.Heading("Usage:"), styles.Command("teesta <command> [arguments] [options]"))
	groups := []struct{ id, title string }{
		{commandGroupBuild, "Build"},
		{commandGroupSign, "Sign and verify"},
		{commandGroupOther, "Other"},
	}
	for _, group := range groups {
		commands := make([]*cobra.Command, 0)
		for _, child := range root.Commands() {
			if child.Hidden || child.Name() == "help" || child.GroupID != group.id {
				continue
			}
			commands = append(commands, child)
		}
		if len(commands) == 0 {
			continue
		}
		sort.Slice(commands, func(i, j int) bool { return commands[i].Name() < commands[j].Name() })
		fmt.Fprintf(output, "%s\n", styles.Heading(group.title))
		for _, child := range commands {
			fmt.Fprintf(output, "  %s%s %s\n", styles.Icon(commandEmoji[child.Name()]), styles.Command(fmt.Sprintf("%-10s", child.Name())), child.Short)
		}
		fmt.Fprintln(output)
	}
	fmt.Fprintln(output, `Run "teesta <command> --help" for command options and examples.`)
}

func renderCommandHelp(output *strings.Builder, command *cobra.Command, styles *ui.Styles, width int) {
	usage := commandUsage(command)
	fmt.Fprintf(output, "%s %s\n", styles.Heading("Usage:"), styles.Command(usage))
	if command.Short != "" {
		fmt.Fprintf(output, "\n%s%s\n", styles.Icon(commandEmoji[command.Name()]), command.Short)
	}
	if command.Long != "" && command.Long != command.Short {
		fmt.Fprintf(output, "\n%s\n", command.Long)
	}
	if command.Example != "" {
		fmt.Fprintf(output, "\n%s\n%s\n", styles.Heading("Examples:"), command.Example)
	}
	flags := command.Flags()
	hasFlags := false
	flags.VisitAll(func(*pflag.Flag) { hasFlags = true })
	if !hasFlags {
		if command.HasAvailableSubCommands() {
			fmt.Fprintf(output, "\n%s\n", styles.Heading("Commands:"))
			for _, child := range command.Commands() {
				if !child.Hidden && child.Name() != "help" {
					fmt.Fprintf(output, "  %s %s\n", styles.Command(fmt.Sprintf("%-12s", child.Name())), child.Short)
				}
			}
		}
		return
	}

	grouped := make(map[string][]*pflag.Flag)
	var groupOrder []string
	flags.VisitAll(func(flag *pflag.Flag) {
		if flag.Hidden {
			return
		}
		group := "General"
		if names := flag.Annotations["group"]; len(names) != 0 && names[0] != "" {
			group = names[0]
		}
		if _, ok := grouped[group]; !ok {
			groupOrder = append(groupOrder, group)
		}
		grouped[group] = append(grouped[group], flag)
	})
	sort.Slice(groupOrder, func(i, j int) bool {
		if groupOrder[i] == "General" {
			return false
		}
		if groupOrder[j] == "General" {
			return true
		}
		return groupOrder[i] < groupOrder[j]
	})
	for _, group := range groupOrder {
		items := grouped[group]
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		fmt.Fprintf(output, "\n%s\n", styles.Heading(group+":"))
		nameWidth := 0
		for _, flag := range items {
			name := flagHelpName(flag)
			if length := utf8.RuneCountInString(name); length > nameWidth {
				nameWidth = length
			}
		}
		nameWidth += 2
		if nameWidth > width-24 {
			nameWidth = width - 24
		}
		if nameWidth < 24 {
			nameWidth = 24
		}
		for _, flag := range items {
			name := flagHelpName(flag)
			description := flag.Usage
			if defaultValue := helpDefault(flag); defaultValue != "" {
				description += " (default: " + defaultValue + ")"
			}
			wrapped := wrapHelp(description, width-nameWidth-4)
			if len(wrapped) == 0 {
				fmt.Fprintf(output, "  %s\n", styles.Command(fmt.Sprintf("%-*s", nameWidth, name)))
				continue
			}
			fmt.Fprintf(output, "  %s %s\n", styles.Command(fmt.Sprintf("%-*s", nameWidth, name)), wrapped[0])
			for _, line := range wrapped[1:] {
				fmt.Fprintf(output, "  %-*s %s\n", nameWidth, "", line)
			}
		}
	}
	fmt.Fprintf(output, "\nRun %q for usage.\n", command.CommandPath()+" --help")
}

func commandUsage(command *cobra.Command) string {
	words := strings.Fields(command.Use)
	if len(words) == 0 {
		return command.CommandPath()
	}
	if words[0] == command.Name() {
		words = words[1:]
	}
	if len(words) == 0 {
		if command.HasAvailableSubCommands() {
			words = []string{"<command>"}
		} else {
			words = []string{"[options]"}
		}
	}
	return command.CommandPath() + " " + strings.Join(words, " ")
}

func helpDefault(flag *pflag.Flag) string {
	if flag.Value.Type() == "keyValue" || flag.Value.Type() == "stringList" {
		return ""
	}
	value := flag.DefValue
	if value == "" || value == "false" || value == "0" || value == "<nil>" {
		return ""
	}
	return value
}

func flagHelpName(flag *pflag.Flag) string {
	name := "--" + flag.Name
	if placeholders := flag.Annotations["placeholder"]; len(placeholders) != 0 {
		name += " " + placeholders[0]
	} else if flag.NoOptDefVal == "" {
		name += " VALUE"
	}
	if flag.Shorthand != "" {
		name = "-" + flag.Shorthand + ", " + name
	}
	return name
}

func helpWidth(output io.Writer) int {
	if file, ok := output.(*os.File); ok {
		width, _, err := term.GetSize(file.Fd())
		if err == nil && width > 0 {
			return width
		}
	}
	return 80
}

func wrapHelp(value string, width int) []string {
	if width < 20 {
		width = 20
	}
	var lines []string
	var current strings.Builder
	for _, word := range strings.Fields(value) {
		wordWidth := utf8.RuneCountInString(word)
		if current.Len() != 0 && utf8.RuneCountInString(current.String())+1+wordWidth > width {
			lines = append(lines, current.String())
			current.Reset()
		}
		if current.Len() != 0 {
			current.WriteByte(' ')
		}
		current.WriteString(word)
	}
	if current.Len() != 0 {
		lines = append(lines, current.String())
	}
	return lines
}
