package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/shore-technologies/teesta/internal/pipeline"
	"github.com/shore-technologies/teesta/internal/ui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	commandGroupBuild = "build"
	commandGroupSign  = "sign"
	commandGroupOther = "other"
	flagGroupPipeline = "Pipeline"
	flagGroupPacker   = "Packer and builder"
	flagGroupPayload  = "Payload and target"
	flagGroupOutput   = "Output"
	flagGroupSigning  = "Signing"
	flagGroupIdentity = "Identity"
	flagGroupSigstore = "Sigstore instance"
	flagGroupTools    = "Tools"
)

func runCobraCLI(args []string, stdout, stderr io.Writer) int {
	state := &cliRuntime{}
	root := newRootCommand(stdout, stderr, state)
	root.SetArgs(args)
	root.SetHelpFunc(func(command *cobra.Command, _ []string) {
		_, _ = io.WriteString(command.OutOrStdout(), renderHelp(command, command.OutOrStdout()))
	})
	root.RunE = func(command *cobra.Command, _ []string) error {
		state.exitCode = 2
		if err := ui.ShowIntro(stderr, os.Stdin, usageText(stderr)); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			state.exitCode = 1
		}
		return nil
	}
	command, err := root.ExecuteC()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		_, _ = fmt.Fprintln(stderr, rootUsageHint(command))
		return 2
	}
	return state.exitCode
}

type cliRuntime struct {
	exitCode int
}

func newRootCommand(stdout, stderr io.Writer, state *cliRuntime) *cobra.Command {
	root := &cobra.Command{
		Use:           "teesta <command>",
		Short:         "Build and verify trusted execution environment images",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       versionLine(),
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetIn(os.Stdin)
	root.SetVersionTemplate("{{.Version}}\n")
	root.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		return err
	})
	root.AddGroup(
		&cobra.Group{ID: commandGroupBuild, Title: "Build"},
		&cobra.Group{ID: commandGroupSign, Title: "Sign and verify"},
		&cobra.Group{ID: commandGroupOther, Title: "Other"},
	)

	list := &cobra.Command{Use: "list", Short: "List available targets", GroupID: commandGroupBuild, Args: cobra.ArbitraryArgs}
	var listPipeline string
	var listExtensions stringListFlag
	addStringFlag(list, &listPipeline, "pipeline-dir", os.Getenv("TEESTA_PIPELINE_DIR"), "use a pipeline checkout instead of the embedded copy", flagGroupPipeline, "DIR")
	addListFlag(list, (*stringListFlag)(&listExtensions), "extension", "extension directory; may be repeated", flagGroupPipeline, "DIR")
	list.ValidArgsFunction = targetCompletion
	setLegacyRun(list, state, func(args []string) int { return runList(args, stdout, stderr) })

	eject := &cobra.Command{Use: "eject [DIR]", Short: "Export the embedded pipeline", Long: "Write the embedded pipeline to DIR (default: teesta-pipeline). The destination must be empty or absent.", GroupID: commandGroupBuild, Args: cobra.ArbitraryArgs}
	setLegacyRun(eject, state, func(args []string) int { return runEject(args, stdout, stderr) })

	build := &cobra.Command{Use: "build <target> [payload]", Short: "Build an image and its records", Long: "Build the selected target from a payload: a directory, a binary, or the name of a container image in the local Docker daemon. The output contains the image artifacts, manifest, measurements and checksums. The build runs in the builder image of the target, which it makes when the Docker daemon does not have it. Without a payload, the command only prepares that builder image and prints its name.", Example: "  teesta build sev-snp ./app\n  teesta build tdx ./service --sign\n  teesta build cvm ./service --profile aws-ec2\n  teesta build sev-snp", GroupID: commandGroupBuild, Args: cobra.ArbitraryArgs}
	registerImageFlags(build, "build")
	build.ValidArgsFunction = targetCompletion
	setLegacyRun(build, state, func(args []string) int { return runBuild(args, stdout, stderr) })

	sign := &cobra.Command{Use: "sign <target|dir|file|image>...", Short: "Sign a build, a file or an image", Long: "Sign with cosign. For a build output, named by its directory or its target: verify the output checksums, create provenance when needed, sign the checksum list and attest the provenance. For a file: write its signature to FILE.sigstore.json. For a container image, named by its digest: store the signature in the registry of the image.", Example: "  teesta sign output/sev-snp --identity-token \"$SIGSTORE_ID_TOKEN\"\n  teesta sign ./app ./appctl\n  teesta sign registry.example/app@sha256:DIGEST --bundle app-image.sigstore.json", GroupID: commandGroupSign, Args: cobra.ArbitraryArgs}
	registerSignVerifyFlags(sign, "sign")
	setLegacyRun(sign, state, func(args []string) int { return runSignVerify("sign", args, stdout, stderr) })

	verify := &cobra.Command{Use: "verify <target|dir|file|image>...", Short: "Verify a signed build, file or image", Long: "Verify with cosign and the identity of the expected signer. For a build output: the signatures of the checksum lists, the provenance attestation and the digests of the output files. For a file: its signature in FILE.sigstore.json. For a container image: its signature in the registry.", Example: "  teesta verify output/sev-snp --certificate-identity-regexp 'https://github.com/.+/.github/workflows/.+' --certificate-oidc-issuer https://token.actions.githubusercontent.com\n  teesta verify output/sev-snp --result verdict.json --certificate-identity builder@example.com --certificate-oidc-issuer https://issuer.example.com\n  teesta verify ./app registry.example/app@sha256:DIGEST --certificate-identity builder@example.com --certificate-oidc-issuer https://issuer.example.com", GroupID: commandGroupSign, Args: cobra.ArbitraryArgs}
	registerSignVerifyFlags(verify, "verify")
	setLegacyRun(verify, state, func(args []string) int { return runSignVerify("verify", args, stdout, stderr) })

	versionCommand := &cobra.Command{Use: "version", Short: "Print version and platform details", Long: "Print the TEESTA version, operating system, architecture, Go version and source revision.", GroupID: commandGroupOther, Args: cobra.ArbitraryArgs}
	setLegacyRun(versionCommand, state, func(args []string) int { return runVersion(args, stdout, stderr) })

	completion := newCompletionCommand(root)
	help := newHelpCommand(root)
	root.AddCommand(list, eject, build, sign, verify, versionCommand, completion, help)
	for _, command := range []*cobra.Command{list, eject, build, sign, verify, versionCommand, completion, help} {
		command.SetOut(stdout)
		command.SetErr(stderr)
	}
	registerHelpFlags(root)
	return root
}

func registerHelpFlags(root *cobra.Command) {
	var register func(*cobra.Command)
	register = func(command *cobra.Command) {
		if command.Flags().Lookup("help") == nil {
			command.Flags().BoolP("help", "h", false, "help for "+command.Name())
			annotateFlag(command, "help", "General", "")
		}
		for _, child := range command.Commands() {
			register(child)
		}
	}
	register(root)
}

func setLegacyRun(command *cobra.Command, state *cliRuntime, handler func([]string) int) {
	command.RunE = func(command *cobra.Command, args []string) error {
		state.exitCode = handler(legacyArguments(command, args))
		return nil
	}
}

func registerImageFlags(command *cobra.Command, kind string) {
	flags := &commandFlags{
		PipelineDir: os.Getenv("TEESTA_PIPELINE_DIR"),
		Output:      "output",
	}
	addStringFlag(command, &flags.Packer, "packer", "", "use this Packer executable instead of the packer of the PATH", flagGroupPacker, "PATH")
	addStringFlag(command, &flags.Cosign, "cosign", "", "use this cosign executable instead of the cosign of the PATH", flagGroupTools, "PATH")
	addStringFlag(command, &flags.PipelineDir, "pipeline-dir", flags.PipelineDir, "use a pipeline checkout instead of the embedded copy", flagGroupPipeline, "DIR")
	addListFlag(command, (*stringListFlag)(&flags.Extensions), "extension", "extension directory; may be repeated", flagGroupPipeline, "DIR")
	if kind == "build" {
		addStringFlag(command, &flags.BuilderImage, "builder-image", "", "run the build in this image instead of the builder image of the target", flagGroupPacker, "IMAGE")
	}
	addStringFlag(command, &flags.Payload, "payload", "", "payload, as an option instead of the second argument", flagGroupPayload, "PATH")
	if kind == "build" {
		_ = command.Flags().MarkHidden("payload")
	}
	addStringFlag(command, &flags.PayloadKind, "payload-kind", "", "payload kind (dir, image or binary) when it should not be detected from the payload", flagGroupPayload, "KIND")
	addListFlag(command, (*stringListFlag)(&flags.Profiles), "profile", "profile of the target to build; may be repeated", flagGroupPayload, "NAME")
	addStringFlag(command, &flags.CacheVolume, "cache-volume", "", "named Docker volume used as the source cache", flagGroupOutput, "NAME")
	addStringFlag(command, &flags.CachePath, "cache-path", "", "host directory used as the source cache", flagGroupOutput, "PATH")
	addStringFlag(command, &flags.Output, "output", flags.Output, "output directory", flagGroupOutput, "DIR")
	addBoolFlag(command, &flags.Privileged, "privileged", false, "run the image-build container in privileged mode", flagGroupPacker)
	addListFlag(command, (*stringListFlag)(&flags.Devices), "device", "host device path to pass to the build container; may be repeated", flagGroupPacker, "PATH")
	addMapFlag(command, (*mapFlag)(&flags.Settings), "setting", "target setting override; may be repeated", flagGroupPayload, "KEY=VALUE")
	addMapFlag(command, (*mapFlag)(&flags.Mounts), "mount", "read-only host mount; may be repeated", flagGroupPipeline, "KEY=PATH")
	addMapFlag(command, (*mapFlag)(&flags.Features), "feature", "feature of the builder image that the build makes; may be repeated", flagGroupPacker, "KEY=VALUE")
	if kind == "build" {
		addBoolFlag(command, &flags.Sign, "sign", false, "sign checksums and attest provenance after a successful build", flagGroupSigning)
		addBoolFlag(command, &flags.VerifyPayload, "verify-payload", false, "verify a binary payload signature before Packer starts", flagGroupSigning)
		addStringFlag(command, &flags.PayloadBundle, "payload-bundle", "", "cosign bundle for --verify-payload; defaults to <payload>.sigstore.json", flagGroupSigning, "FILE")
		addStringFlag(command, &flags.IdentityToken, "identity-token", "", "OIDC identity token for cosign signing", flagGroupSigning, "TOKEN")
		addStringFlag(command, &flags.SigningAlgorithm, "signing-algorithm", "", "cosign signing algorithm for the checksum signatures (defaults to cosign's); requires --sign", flagGroupSigning, "NAME")
		addBoolFlag(command, &flags.AllowUnpinnedCosign, "allow-unpinned-cosign", false, "allow --cosign PATH to be any cosign, not only a 3.x release", flagGroupSigning)
		addBoolFlag(command, &flags.ExperimentalPQC, "experimental-pqc", false, "pass --experimental-pqc to an unpinned cosign when signing (experimental)", flagGroupSigning)
		addStringFlag(command, &flags.PayloadSigstoreInstance, "payload-sigstore-instance", "", "Sigstore instance for payload verification", flagGroupSigning, "NAME")
		addStringFlag(command, &flags.PayloadTrustedRoot, "payload-trusted-root", "", "trusted root file for payload verification", flagGroupSigning, "FILE")
		addStringFlag(command, &flags.Checksums, "checksums", "", "also create SHA384SUMS", flagGroupSigning, "sha384")
		addStringFlag(command, &flags.CertificateIdentity, "certificate-identity", "", "required signer identity for payload verification", flagGroupIdentity, "VALUE")
		addStringFlag(command, &flags.CertificateIdentityRegexp, "certificate-identity-regexp", "", "regular expression for the payload signer identity", flagGroupIdentity, "REGEX")
		addStringFlag(command, &flags.OIDCIssuer, "certificate-oidc-issuer", "", "required OIDC issuer for payload verification", flagGroupIdentity, "VALUE")
		addStringFlag(command, &flags.OIDCIssuerRegexp, "certificate-oidc-issuer-regexp", "", "regular expression for the payload signer OIDC issuer", flagGroupIdentity, "REGEX")
		addStringFlag(command, &flags.SigstoreInstance, "sigstore-instance", "", "Sigstore instance: production (default) or staging", flagGroupSigstore, "NAME")
		addStringFlag(command, &flags.TrustedRoot, "trusted-root", "", "cosign trusted root JSON file of a private Sigstore instance", flagGroupSigstore, "FILE")
		addStringFlag(command, &flags.SigningConfig, "signing-config", "", "cosign signing config JSON for a private Sigstore instance", flagGroupSigstore, "FILE")
	}
	registerValueCompletions(command)
}

func registerSignVerifyFlags(command *cobra.Command, kind string) {
	output := "output"
	cosign := ""
	addStringFlag(command, &output, "output", output, "output root when a target name is given", flagGroupOutput, "DIR")
	addStringFlag(command, &cosign, "cosign", "", "use this cosign executable instead of the cosign of the PATH", flagGroupTools, "PATH")
	if kind == "sign" {
		identityToken := ""
		algorithm, checksums, bundle := "", "", ""
		allowUnpinned := false
		addStringFlag(command, &identityToken, "identity-token", "", "OIDC identity token for cosign blob signing", flagGroupSigning, "TOKEN")
		addStringFlag(command, &algorithm, "signing-algorithm", "", "cosign signing algorithm for blob signatures (defaults to cosign's)", flagGroupSigning, "NAME")
		addStringFlag(command, &bundle, "bundle", "", "write a cosign bundle for one file or image signature", flagGroupSigning, "FILE")
		addStringFlag(command, &checksums, "checksums", "", "write and sign SHA384SUMS in addition to SHA256SUMS", flagGroupSigning, "sha384")
		addBoolFlag(command, &allowUnpinned, "allow-unpinned-cosign", false, "allow --cosign PATH to be any cosign, not only a 3.x release", flagGroupSigning)
		experimentalPQC := false
		addBoolFlag(command, &experimentalPQC, "experimental-pqc", false, "pass --experimental-pqc to an unpinned cosign when signing (experimental)", flagGroupSigning)
	} else {
		identity, identityRE, issuer, issuerRE := "", "", "", ""
		payload, payloadIdentity, payloadIdentityRE, payloadIssuer, payloadIssuerRE := "", "", "", "", ""
		payloadInstance, payloadRoot, checksums := "", "", ""
		bundle := ""
		allowUnpinned := false
		addStringFlag(command, &identity, "certificate-identity", "", "required signing certificate identity", flagGroupIdentity, "VALUE")
		addStringFlag(command, &identityRE, "certificate-identity-regexp", "", "regular expression for the signing certificate identity", flagGroupIdentity, "REGEX")
		addStringFlag(command, &issuer, "certificate-oidc-issuer", "", "required OIDC issuer for the signing certificate", flagGroupIdentity, "VALUE")
		addStringFlag(command, &issuerRE, "certificate-oidc-issuer-regexp", "", "regular expression for the signing certificate OIDC issuer", flagGroupIdentity, "REGEX")
		addStringFlag(command, &bundle, "bundle", "", "cosign bundle to verify for one file; image signatures are read from the registry", flagGroupSigning, "FILE")
		addStringFlag(command, &checksums, "checksums", "", "require SHA384SUMS and its signature bundle", flagGroupSigning, "sha384")
		addBoolFlag(command, &allowUnpinned, "allow-unpinned-cosign", false, "allow --cosign PATH to be any cosign, not only a 3.x release", flagGroupTools)
		experimentalPQCOnly := false
		addBoolFlag(command, &experimentalPQCOnly, "experimental-pqc-only", false, "pass --experimental-pqc-only to an unpinned cosign for the output signatures (experimental)", flagGroupTools)
		addStringFlag(command, &payload, "payload", "", "payload binary to verify again after the build chain", "Payload", "FILE")
		addStringFlag(command, &payloadIdentity, "payload-certificate-identity", "", "required identity for the payload signature", "Payload", "VALUE")
		addStringFlag(command, &payloadIdentityRE, "payload-certificate-identity-regexp", "", "regular expression for the payload signer identity", "Payload", "REGEX")
		addStringFlag(command, &payloadIssuer, "payload-certificate-oidc-issuer", "", "required OIDC issuer for the payload signature", "Payload", "VALUE")
		addStringFlag(command, &payloadIssuerRE, "payload-certificate-oidc-issuer-regexp", "", "regular expression for the payload OIDC issuer", "Payload", "REGEX")
		addStringFlag(command, &payloadInstance, "payload-sigstore-instance", "", "Sigstore instance for payload verification", "Payload", "NAME")
		addStringFlag(command, &payloadRoot, "payload-trusted-root", "", "trusted root for a private payload instance", "Payload", "FILE")
		result := ""
		addStringFlag(command, &result, "result", "", "write the build verdict to a JSON file", flagGroupOutput, "FILE")
	}
	instance, root, signingConfig := "", "", ""
	addStringFlag(command, &instance, "sigstore-instance", "", "Sigstore instance: production (default) or staging", flagGroupSigstore, "NAME")
	addStringFlag(command, &root, "trusted-root", "", "cosign trusted root JSON for a private instance", flagGroupSigstore, "FILE")
	if kind == "sign" {
		addStringFlag(command, &signingConfig, "signing-config", "", "cosign signing config JSON for a private instance", flagGroupSigstore, "FILE")
	}
	registerValueCompletions(command)
}

func addStringFlag(command *cobra.Command, target *string, name, value, usage, group, placeholder string) {
	command.Flags().StringVar(target, name, value, usage)
	annotateFlag(command, name, group, placeholder)
}

func addBoolFlag(command *cobra.Command, target *bool, name string, value bool, usage, group string) {
	command.Flags().BoolVar(target, name, value, usage)
	annotateFlag(command, name, group, "")
}

func addListFlag(command *cobra.Command, target *stringListFlag, name, usage, group, placeholder string) {
	command.Flags().Var(target, name, usage)
	annotateFlag(command, name, group, placeholder)
}

func addMapFlag(command *cobra.Command, target *mapFlag, name, usage, group, placeholder string) {
	command.Flags().Var(target, name, usage)
	annotateFlag(command, name, group, placeholder)
}

func annotateFlag(command *cobra.Command, name, group, placeholder string) {
	flag := command.Flags().Lookup(name)
	if flag == nil {
		return
	}
	flag.Annotations = map[string][]string{"group": {group}}
	if placeholder != "" {
		flag.Annotations["placeholder"] = []string{placeholder}
	}
}

func legacyArguments(command *cobra.Command, positionals []string) []string {
	var result []string
	command.Flags().Visit(func(flag *pflag.Flag) {
		switch value := flag.Value.(type) {
		case *stringListFlag:
			for _, item := range *value {
				result = append(result, "--"+flag.Name+"="+item)
			}
		case *mapFlag:
			keys := make([]string, 0, len(*value))
			for key := range *value {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				result = append(result, "--"+flag.Name+"="+key+"="+(*value)[key])
			}
		default:
			if flag.NoOptDefVal != "" && flag.Value.String() == flag.NoOptDefVal {
				result = append(result, "--"+flag.Name)
			} else {
				result = append(result, "--"+flag.Name+"="+flag.Value.String())
			}
		}
	})
	return append(result, positionals...)
}

func targetCompletion(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	source, _, err := sourceFS(os.Getenv("TEESTA_PIPELINE_DIR"))
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	targets, err := pipeline.ListTargets(source)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	values := make([]string, 0, len(targets))
	for _, target := range targets {
		values = append(values, target.Name)
	}
	return values, cobra.ShellCompDirectiveNoFileComp
}

func newCompletionCommand(root *cobra.Command) *cobra.Command {
	command := &cobra.Command{
		Use:       "completion <bash|zsh|fish|powershell>",
		Short:     "Generate shell completion scripts",
		GroupID:   commandGroupOther,
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		Args:      cobra.ExactArgs(1),
	}
	command.RunE = func(command *cobra.Command, args []string) error {
		switch args[0] {
		case "bash":
			return root.GenBashCompletionV2(command.OutOrStdout(), true)
		case "zsh":
			return root.GenZshCompletion(command.OutOrStdout())
		case "fish":
			return root.GenFishCompletion(command.OutOrStdout(), true)
		case "powershell":
			return root.GenPowerShellCompletionWithDesc(command.OutOrStdout())
		default:
			return fmt.Errorf("unsupported shell %q", args[0])
		}
	}
	return command
}

func newHelpCommand(root *cobra.Command) *cobra.Command {
	command := &cobra.Command{
		Use:    "help [command]",
		Short:  "Show help for a command",
		Hidden: true,
		Args:   cobra.ArbitraryArgs,
	}
	command.RunE = func(command *cobra.Command, args []string) error {
		if len(args) == 0 {
			return ui.ShowIntro(command.OutOrStdout(), os.Stdin, usageText(command.OutOrStdout()))
		}
		target, remaining, err := root.Find(args)
		if err != nil || target == root || len(remaining) != 0 {
			return fmt.Errorf("unknown help topic %q", strings.Join(args, " "))
		}
		return target.Help()
	}
	return command
}

func registerValueCompletions(command *cobra.Command) {
	_ = command.RegisterFlagCompletionFunc("payload-kind", cobra.FixedCompletions([]string{"dir", "image", "binary"}, cobra.ShellCompDirectiveNoFileComp))
	_ = command.RegisterFlagCompletionFunc("checksums", cobra.FixedCompletions([]string{"sha384"}, cobra.ShellCompDirectiveNoFileComp))
	_ = command.RegisterFlagCompletionFunc("sigstore-instance", cobra.FixedCompletions([]string{"production", "staging"}, cobra.ShellCompDirectiveNoFileComp))
	_ = command.RegisterFlagCompletionFunc("payload-sigstore-instance", cobra.FixedCompletions([]string{"production", "staging"}, cobra.ShellCompDirectiveNoFileComp))
}

func rootUsageHint(command *cobra.Command) string {
	if command == nil || command == command.Root() {
		return `Run "teesta --help" for usage.`
	}
	return fmt.Sprintf("Run %q for usage.", command.CommandPath()+" --help")
}
