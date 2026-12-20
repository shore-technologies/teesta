package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"github.com/shore-technologies/teesta/internal/ui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestRootHelpListsCommandsWithoutOptions(t *testing.T) {
	code, stdout, stderr := runCLI("--help")
	if code != 0 {
		t.Fatalf("help returned %d: %s", code, stderr)
	}
	for _, want := range []string{"Build", "Sign and verify", "Other", "list", "build", "sign", "verify", "version", "completion"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("root help is missing %q:\n%s", want, stdout)
		}
	}
	for _, unwanted := range []string{"--payload", "--certificate-identity", "--result", "--cosign", "Run and attest", "emulate", "launch"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("root help includes command option %q:\n%s", unwanted, stdout)
		}
	}
	for _, line := range strings.Split(stdout, "\n") {
		if width := utf8.RuneCountInString(line); width > 80 {
			t.Errorf("root help line is %d columns wide: %s", width, line)
		}
	}
}

func TestEachCommandHasItsOwnGroupedHelp(t *testing.T) {
	commands := [][]string{
		{"list"}, {"eject"}, {"build"}, {"sign"}, {"verify"},
		{"completion"}, {"version"},
	}
	for _, args := range commands {
		name := strings.Join(args, " ")
		t.Run(name, func(t *testing.T) {
			args = append(args, "--help")
			code, stdout, stderr := runCLI(args...)
			if code != 0 {
				t.Fatalf("help returned %d: %s", code, stderr)
			}
			if !strings.Contains(stdout, "Usage: teesta "+name) {
				t.Errorf("help has the wrong synopsis:\n%s", stdout)
			}
		})
	}
}

func TestCommandOptionsAreIsolatedAndFlagsCanSurroundPositionals(t *testing.T) {
	for _, item := range []struct {
		args []string
		want string
	}{
		{[]string{"list", "--payload", "./payload"}, "unknown flag: --payload"},
		{[]string{"eject", "--profile", "gcp-tdx"}, "unknown flag: --profile"},
		{[]string{"builder", "tdx"}, `unknown command "builder"`},
	} {
		code, _, stderr := runCLI(item.args...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%q returned %d and %q, want usage error containing %q", item.args, code, stderr, item.want)
		}
	}

	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, false)
	if code, _, stderr := fixture.run("sign", dir, "--cosign", fixture.cosign, "--identity-token", "test-token"); code != 0 {
		t.Fatalf("fixture sign returned %d: %s", code, stderr)
	}
	identity := []string{"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test", "--cosign", fixture.cosign}
	codeFirst, stdoutFirst, stderrFirst := fixture.run(append([]string{"verify", dir}, identity...)...)
	codeLast, stdoutLast, stderrLast := fixture.run(append(append([]string{"verify"}, identity...), dir)...)
	if codeFirst != codeLast || stdoutFirst != stdoutLast || stderrFirst != stderrLast {
		t.Fatalf("interspersed flags changed verify behavior:\nfirst: %d %q %q\nlast:  %d %q %q", codeFirst, stdoutFirst, stderrFirst, codeLast, stdoutLast, stderrLast)
	}
}

func TestHelpCommandAndCompletion(t *testing.T) {
	code, got, stderr := runCLI("help", "build")
	if code != 0 {
		t.Fatalf("help build returned %d: %s", code, stderr)
	}
	_, want, _ := runCLI("build", "--help")
	if got != want {
		t.Fatalf("help build differs from build --help:\nhelp build:\n%s\nbuild --help:\n%s", got, want)
	}
	if code, _, stderr := runCLI("help", "does-not-exist"); code != 2 || !strings.Contains(stderr, "unknown help topic") {
		t.Fatalf("unknown help topic returned %d: %s", code, stderr)
	}
	if code, stdout, stderr := runCLI("completion", "bash"); code != 0 || !strings.Contains(stdout, "__start_teesta") {
		t.Fatalf("bash completion returned %d: %s %s", code, stdout, stderr)
	}
	targets, directive := targetCompletion(&cobra.Command{}, nil, "")
	if directive != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("target completion directive = %v", directive)
	}
	for _, target := range []string{"tdx", "sev-snp", "cvm"} {
		found := false
		for _, candidate := range targets {
			found = found || candidate == target
		}
		if !found {
			t.Errorf("target completion missing %q in %v", target, targets)
		}
	}
}

func TestEveryDeclaredFlagHasOneHelpGroup(t *testing.T) {
	root := newRootCommand(io.Discard, io.Discard, &cliRuntime{})
	var check func(*cobra.Command)
	check = func(command *cobra.Command) {
		seen := make(map[string]bool)
		command.Flags().VisitAll(func(flag *pflag.Flag) {
			if flag.Hidden {
				return
			}
			if seen[flag.Name] {
				t.Errorf("%s declares --%s more than once", command.CommandPath(), flag.Name)
			}
			seen[flag.Name] = true
			groups := flag.Annotations["group"]
			if len(groups) != 1 || groups[0] == "" {
				t.Errorf("%s --%s has no unique help group: %#v", command.CommandPath(), flag.Name, groups)
			}
		})
		for _, child := range command.Commands() {
			check(child)
		}
	}
	check(root)
}

func TestBuildTakesThePayloadAsItsSecondArgument(t *testing.T) {
	fixture := newCommandFixture(t)
	common := []string{"--packer", fixture.packer, "--builder-image", "custom:latest"}
	writeExecutable(t, filepath.Join(fixture.root, "app"), "#!/bin/sh\n")
	for _, test := range []struct {
		name    string
		args    []string
		payload string
		kind    string
	}{
		{"a directory", []string{"build", "tdx", "./payload"}, "./payload", "dir"},
		{"a binary", []string{"build", "tdx", "./app"}, "./app", "binary"},
		{"options before the payload", []string{"build", "--output", "out", "tdx", "./app"}, "./app", "binary"},
		{"an image of the Docker daemon", []string{"build", "nitro", "registry.example/app:1.0"}, "registry.example/app:1.0", "image"},
		{"a kind that the caller names", []string{"build", "nitro", "./payload", "--payload-kind", "image"}, "./payload", "image"},
		{"the payload as an option", []string{"build", "tdx", "--payload", "./app"}, "./app", "binary"},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := len(fixture.packerCommands(t))
			code, _, stderr := fixture.run(append(test.args, common...)...)
			if code != 0 {
				t.Fatalf("build returned %d: %s", code, stderr)
			}
			commands := fixture.packerCommands(t)[before:]
			build := commands[len(commands)-1]
			if got := packerVarValue(t, build, "payload_source"); got != test.payload {
				t.Errorf("payload_source = %q, want %q", got, test.payload)
			}
			if got := packerVarValue(t, build, "payload_kind"); got != test.kind {
				t.Errorf("payload_kind = %q, want %q", got, test.kind)
			}
		})
	}
	before := len(fixture.packerCommands(t))
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"twice":          {[]string{"build", "tdx", "./app", "--payload", "./payload"}, "the payload was given twice"},
		"a third":        {[]string{"build", "tdx", "./app", "./payload"}, "unexpected arguments: ./payload"},
		"a missing path": {[]string{"build", "tdx", "./missing"}, "payload ./missing does not exist"},
	} {
		code, _, stderr := fixture.run(append(test.args, "--packer", fixture.packer)...)
		if code != 2 || !strings.Contains(stderr, test.want) {
			t.Errorf("%s: returned %d and %q, want exit 2 and %q", name, code, stderr, test.want)
		}
	}
	if after := len(fixture.packerCommands(t)); after != before {
		t.Fatalf("usage errors ran Packer %d times", after-before)
	}
}

// The help shows the emoji of a command only on a terminal that draws emoji;
// what a pipe, a file or a test reads is plain text.
func TestHelpOutsideATerminalHasNoEmoji(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"build", "--help"}, {"verify", "--help"}} {
		code, stdout, stderr := runCLI(args...)
		if code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, stderr)
		}
		for _, character := range stdout {
			if character > unicode.MaxASCII {
				t.Fatalf("%v prints %q outside a terminal:\n%s", args, character, stdout)
			}
		}
	}
}

func TestTerminalHelpShowsTheEmojiOfEachCommand(t *testing.T) {
	root := newRootCommand(io.Discard, io.Discard, &cliRuntime{})
	var text strings.Builder
	renderRootHelp(&text, root, ui.Terminal())
	plain := ansi.Strip(text.String())
	column := -1
	for _, command := range root.Commands() {
		if command.Hidden || command.Name() == "help" {
			continue
		}
		prefix := "  " + ui.Terminal().Icon(commandEmoji[command.Name()]) + command.Name()
		found := false
		for _, line := range strings.Split(plain, "\n") {
			if !strings.HasPrefix(line, prefix+" ") {
				continue
			}
			found = true
			// An emoji and the space after it take three columns, so the
			// descriptions start in the same column.
			start := ansi.StringWidth(line[:strings.Index(line, command.Short)])
			if column >= 0 && start != column {
				t.Errorf("the description of %s starts in column %d, not %d:\n%s", command.Name(), start, column, plain)
			}
			column = start
		}
		if !found {
			t.Errorf("terminal help has no line %q:\n%s", prefix, plain)
		}
	}

	text.Reset()
	build, _, err := root.Find([]string{"build"})
	if err != nil {
		t.Fatal(err)
	}
	renderCommandHelp(&text, build, ui.Terminal(), 100)
	if want := commandEmoji["build"] + " " + build.Short; !strings.Contains(ansi.Strip(text.String()), "\n"+want+"\n") {
		t.Errorf("terminal help of build has no line %q:\n%s", want, text.String())
	}
	if !strings.Contains(plain, "  ⌨  completion ") {
		t.Errorf("terminal help does not pad the keyboard of completion to the width of an emoji:\n%s", plain)
	}
}

// An emoji with a variation selector or a joiner is one column wide in some
// terminals and two in others, so the commands use single characters: emoji
// on their own, which are two columns wide, or the keyboard, which is one
// column wide without its selector.
func TestEveryCommandHasAnEmojiOfItsOwn(t *testing.T) {
	root := newRootCommand(io.Discard, io.Discard, &cliRuntime{})
	seen := make(map[string]string)
	for _, command := range root.Commands() {
		if command.Hidden || command.Name() == "help" {
			continue
		}
		emoji := commandEmoji[command.Name()]
		if utf8.RuneCountInString(emoji) != 1 {
			t.Errorf("the emoji of %s is %q; give it one character without a variation selector", command.Name(), emoji)
			continue
		}
		if character, _ := utf8.DecodeRuneInString(emoji); character < 0x1F300 && character != '✅' && character != '⌨' {
			t.Errorf("the emoji of %s, %q, is not an emoji without a variation selector", command.Name(), emoji)
		}
		if icon := ui.Terminal().Icon(emoji); ansi.StringWidth(icon) != 3 {
			t.Errorf("the emoji of %s and the space after it, %q, take %d columns, not 3", command.Name(), icon, ansi.StringWidth(icon))
		}
		if other, taken := seen[emoji]; taken {
			t.Errorf("%s and %s share the emoji %s", other, command.Name(), emoji)
		}
		seen[emoji] = command.Name()
	}
	if len(seen) != len(commandEmoji) {
		t.Errorf("commandEmoji names %d commands, the CLI has %d", len(commandEmoji), len(seen))
	}
}
