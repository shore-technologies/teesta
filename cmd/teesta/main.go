package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	teesta "github.com/shore-technologies/teesta"
	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/ciutil"
	"github.com/shore-technologies/teesta/internal/pipeline"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
	"github.com/shore-technologies/teesta/internal/ui"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := ui.ShowIntro(stderr, os.Stdin, usageText(stderr)); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if err := ui.ShowIntro(stdout, os.Stdin, usageText(stdout)); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	switch args[0] {
	case "list":
		return runList(args[1:], stdout, stderr)
	case "eject":
		return runEject(args[1:], stdout, stderr)
	case "builder", "build":
		return runImageCommand(args[0], args[1:], stdout, stderr)
	case "sign", "verify":
		return runSignVerify(args[0], args[1:], stdout, stderr)
	case "attest":
		return runAttest(args[1:], stdout, stderr)
	case "emulate":
		return runEmulate(args[1:], stdout, stderr)
	case "launch":
		return runLaunch(args[1:], stdout, stderr)
	case "version", "--version":
		return runVersion(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

type commandFlags struct {
	ToolsDir                  string
	PackerVersion             string
	Packer                    string
	CosignVersion             string
	Cosign                    string
	PipelineDir               string
	Extensions                []string
	Family                    string
	BuilderImage              string
	Payload                   string
	PayloadKind               string
	CacheVolume               string
	CachePath                 string
	Output                    string
	Privileged                bool
	Devices                   []string
	Sign                      bool
	VerifyPayload             bool
	IdentityToken             string
	PayloadBundle             string
	GuestTool                 string
	Services                  []string
	CertificateIdentity       string
	CertificateIdentityRegexp string
	OIDCIssuer                string
	OIDCIssuerRegexp          string
	SigstoreInstance          string
	TrustedRoot               string
	SigningConfig             string
	Settings                  map[string]string
	Mounts                    map[string]string
	Features                  map[string]string
	PayloadSet                bool
	PayloadKindSet            bool
}

type mapFlag map[string]string

type stringListFlag []string

func (values *stringListFlag) String() string {
	return strings.Join(*values, ",")
}

func (values *stringListFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("value must not be empty")
	}
	*values = append(*values, value)
	return nil
}

func (values *mapFlag) String() string {
	return fmt.Sprint(map[string]string(*values))
}

func (values *mapFlag) Set(value string) error {
	key, item, err := pipeline.ParseKeyValue(value)
	if err != nil {
		return err
	}
	if *values == nil {
		*values = make(map[string]string)
	}
	(*values)[key] = item
	return nil
}

func parseCommandFlags(command string, args []string, stderr io.Writer) (commandFlags, []string, int) {
	var flags commandFlags
	flags.ToolsDir = ".tools"
	flags.PackerVersion = ciutil.DefaultPackerVersion
	flags.CosignVersion = ciutil.DefaultCosignVersion
	flags.PipelineDir = os.Getenv("TEESTA_PIPELINE_DIR")
	flags.Output = "output"
	flagSet := flag.NewFlagSet(command, flag.ContinueOnError)
	flagSet.SetOutput(stderr)
	flagSet.StringVar(&flags.ToolsDir, "tools-dir", flags.ToolsDir, "directory for Packer and materialized pipeline files")
	flagSet.StringVar(&flags.PackerVersion, "packer-version", flags.PackerVersion, "Packer version to install if needed")
	flagSet.StringVar(&flags.Packer, "packer", "", "use this Packer executable instead of downloading one")
	flagSet.StringVar(&flags.CosignVersion, "cosign-version", flags.CosignVersion, "cosign version to install if needed")
	flagSet.StringVar(&flags.Cosign, "cosign", "", "use this cosign executable instead of downloading one")
	flagSet.StringVar(&flags.PipelineDir, "pipeline-dir", flags.PipelineDir, "use a pipeline checkout instead of the embedded copy")
	flagSet.Var((*stringListFlag)(&flags.Extensions), "extension", "extension directory; may be repeated")
	flagSet.StringVar(&flags.Family, "family", "", "builder family (builder command only)")
	flagSet.StringVar(&flags.BuilderImage, "builder-image", "", "override the builder image for this build")
	flagSet.StringVar(&flags.Payload, "payload", "", "payload path or image reference")
	flagSet.StringVar(&flags.PayloadKind, "payload-kind", "", "payload kind: dir, image, or binary")
	flagSet.StringVar(&flags.GuestTool, "guest-tool", "", "static Linux teesta binary to package as the guest tool; defaults to this executable")
	flagSet.Var((*stringListFlag)(&flags.Services), "service", "service profile to build for; may be repeated (targets with services only)")
	flagSet.StringVar(&flags.CacheVolume, "cache-volume", "", "named Docker volume used as the source cache")
	flagSet.StringVar(&flags.CachePath, "cache-path", "", "host directory used as the source cache")
	flagSet.StringVar(&flags.Output, "output", flags.Output, "output directory")
	flagSet.BoolVar(&flags.Privileged, "privileged", false, "run the image build container in privileged mode")
	flagSet.Var((*stringListFlag)(&flags.Devices), "device", "host device path to pass to the image build container; may be repeated")
	flagSet.BoolVar(&flags.Sign, "sign", false, "sign SHA256SUMS with cosign after a successful build")
	flagSet.BoolVar(&flags.VerifyPayload, "verify-payload", false, "verify a binary payload signature before running Packer")
	flagSet.StringVar(&flags.PayloadBundle, "payload-bundle", "", "cosign bundle for --verify-payload; defaults to <payload>.sigstore.json")
	flagSet.StringVar(&flags.IdentityToken, "identity-token", "", "OIDC identity token for cosign blob signing")
	flagSet.StringVar(&flags.CertificateIdentity, "certificate-identity", "", "required signing certificate identity")
	flagSet.StringVar(&flags.CertificateIdentityRegexp, "certificate-identity-regexp", "", "regular expression for required signing certificate identity")
	flagSet.StringVar(&flags.OIDCIssuer, "certificate-oidc-issuer", "", "required OIDC issuer for signing certificate")
	flagSet.StringVar(&flags.OIDCIssuerRegexp, "certificate-oidc-issuer-regexp", "", "regular expression for required OIDC issuer")
	registerSigstoreFlags(flagSet, &flags.SigstoreInstance, &flags.TrustedRoot, &flags.SigningConfig, true)
	flagSet.Var((*mapFlag)(&flags.Settings), "setting", "setting override in KEY=VALUE form; may be repeated")
	flagSet.Var((*mapFlag)(&flags.Mounts), "mount", "read-only host mount in KEY=PATH form; may be repeated")
	flagSet.Var((*mapFlag)(&flags.Features), "feature", "builder feature in KEY=VALUE form; may be repeated")
	if err := flagSet.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return flags, nil, 0
		}
		return flags, nil, 2
	}
	flagSet.Visit(func(item *flag.Flag) {
		if item.Name == "payload" {
			flags.PayloadSet = true
		}
		if item.Name == "payload-kind" {
			flags.PayloadKindSet = true
		}
	})
	return flags, flagSet.Args(), -1
}

func sourceFS(pipelineDir string) (fs.FS, string, error) {
	if pipelineDir == "" {
		return teesta.Pipeline, "", nil
	}
	absolute, err := filepath.Abs(pipelineDir)
	if err != nil {
		return nil, "", fmt.Errorf("resolve pipeline directory: %w", err)
	}
	for _, required := range []string{"packer/build", "packer/builder", "extensions", "scripts"} {
		if info, err := os.Stat(filepath.Join(absolute, required)); err != nil || !info.IsDir() {
			return nil, "", fmt.Errorf("pipeline directory %s is missing %s", absolute, required)
		}
	}
	return os.DirFS(absolute), absolute, nil
}

func runList(args []string, stdout, stderr io.Writer) int {
	flags, remaining, code := parseCommandFlags("list", args, stderr)
	if code >= 0 {
		return code
	}
	if len(remaining) != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(remaining, " "))
		return 2
	}
	source, _, err := sourceFS(flags.PipelineDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	extensions, err := pipeline.LoadExtensions(flags.Extensions)
	if err == nil {
		err = pipeline.ValidateExtensions(source, extensions)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	targets, err := pipeline.ListTargetsWithExtensions(source, extensions)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	styles := ui.New(stdout)
	width := 14
	for _, target := range targets {
		if len(target.Name) > width {
			width = len(target.Name)
		}
	}
	familyWidth := 0
	for _, target := range targets {
		if len(target.Services) != 0 && len(target.Family) > familyWidth {
			familyWidth = len(target.Family)
		}
	}
	for _, target := range targets {
		line := styles.TargetColumn(target.Name, target.Family, width)
		if len(target.Services) != 0 {
			line += strings.Repeat(" ", familyWidth-len(target.Family)) + "  services: " + strings.Join(target.Services, " ")
		}
		fmt.Fprintln(stdout, line)
	}
	return 0
}

func runEject(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "Usage: teesta eject [DIR]")
		fmt.Fprintln(stdout, "  write the embedded pipeline to DIR (default: teesta-pipeline)")
		return 0
	}
	if len(args) > 1 {
		fmt.Fprintln(stderr, "eject accepts at most one destination directory")
		return 2
	}
	destination := "teesta-pipeline"
	if len(args) == 1 {
		destination = args[0]
	}
	if err := pipeline.Eject(teesta.Pipeline, destination); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	absolute, err := filepath.Abs(destination)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	styles := ui.New(stdout)
	fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Pipeline exported to %s", absolute)))
	fmt.Fprintf(stdout, "Use %s %s to build from the exported pipeline.\n", styles.Command("--pipeline-dir"), absolute)
	return 0
}

func runImageCommand(command string, args []string, stdout, stderr io.Writer) int {
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	flags, remaining, code := parseCommandFlags(command, args, stderr)
	if code >= 0 {
		return code
	}
	positional = append(positional, remaining...)
	if len(positional) > 1 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(positional[1:], " "))
		return 2
	}
	source, checkoutDir, err := sourceFS(flags.PipelineDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	extensions, err := pipeline.LoadExtensions(flags.Extensions)
	if err == nil {
		err = pipeline.ValidateExtensions(source, extensions)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if command == "builder" {
		if flags.Sign || flags.VerifyPayload || flags.PayloadBundle != "" || flags.SigstoreInstance != "" || flags.TrustedRoot != "" || flags.SigningConfig != "" {
			fmt.Fprintln(stderr, "signing options are only valid for build")
			return 2
		}
		if flags.Privileged || len(flags.Devices) != 0 {
			fmt.Fprintln(stderr, "--privileged and --device are only valid for build")
			return 2
		}
		if flags.GuestTool != "" {
			fmt.Fprintln(stderr, "--guest-tool is only valid for build")
			return 2
		}
		if len(flags.Services) != 0 {
			fmt.Fprintln(stderr, "--service is only valid for build")
			return 2
		}
		if len(positional) == 1 && flags.Family != "" {
			fmt.Fprintln(stderr, "specify either a target or --family, not both")
			return 2
		}
		if len(positional) == 0 && flags.Family == "" {
			fmt.Fprintln(stderr, "builder requires a target or --family FAMILY")
			return 2
		}
	} else if len(positional) != 1 {
		fmt.Fprintln(stderr, "build requires a target or target file")
		return 2
	}

	var target pipeline.Target
	var family string
	var familyVars string
	var familyDir string
	if command == "builder" && flags.Family != "" {
		family = flags.Family
		familyVars, familyDir, err = pipeline.FamilyBuilderVarsWithExtensions(source, family, extensions)
	} else {
		target, err = pipeline.ResolveTargetWithExtensions(source, positional[0], extensions)
		if err == nil {
			family = target.Family
			familyVars, familyDir, err = pipeline.FamilyBuilderVarsWithExtensions(source, family, extensions)
			if err == nil && filepath.IsAbs(target.FamilyDir) {
				candidate := filepath.Join(target.FamilyDir, "builder.pkrvars.hcl")
				if _, statErr := os.Stat(candidate); statErr == nil {
					familyVars, familyDir = candidate, target.FamilyDir
				}
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := imageCommandPreflight(ctx, command, flags); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pipelineRoot := checkoutDir
	if pipelineRoot == "" {
		pipelineRoot, err = pipeline.Materialize(teesta.Pipeline, flags.ToolsDir)
		if err == nil {
			pipelineRoot, err = filepath.Abs(pipelineRoot)
		}
		if err != nil {
			fmt.Fprintf(stderr, "materialize pipeline: %v\n", err)
			return 1
		}
	}
	familyDir = pipelineAbsolutePath(pipelineRoot, familyDir)
	if command == "builder" {
		packerPath, err := selectPacker(ctx, flags)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		packerEnv := packerEnvironment(flags.ToolsDir)
		for _, initArgs := range pipeline.InitArgs(pipelineRoot) {
			if code := execute(ctx, packerPath, initArgs, packerEnv, stdout, stderr); code != 0 {
				return code
			}
		}
		builderArgs := pipeline.BuilderArgs(pipelineRoot, familyVars, familyDir, flags.Features, pipeline.BuilderExtensionScripts(extensions))
		return execute(ctx, packerPath, builderArgs, packerEnv, stdout, stderr)
	}

	if services, err := pipeline.SelectServices(target, flags.Services); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	} else if services != "" {
		if _, set := flags.Settings["services"]; set {
			fmt.Fprintln(stderr, "--service cannot be combined with --setting services=...")
			return 2
		}
		if flags.Settings == nil {
			flags.Settings = map[string]string{}
		}
		flags.Settings["services"] = services
	}
	options := pipeline.BuildOptions{
		BuilderImage:   flags.BuilderImage,
		Payload:        flags.Payload,
		PayloadSet:     flags.PayloadSet,
		PayloadKind:    flags.PayloadKind,
		PayloadKindSet: flags.PayloadKindSet,
		CacheVolume:    flags.CacheVolume,
		CachePath:      flags.CachePath,
		Settings:       flags.Settings,
		Mounts:         flags.Mounts,
		FamilyDir:      familyDir,
		Extensions:     pipeline.ExtensionMounts(extensions),
		Privileged:     flags.Privileged,
		Devices:        flags.Devices,
		Output:         flags.Output,
		OutputUID:      strconv.Itoa(os.Getuid()),
		OutputGID:      strconv.Itoa(os.Getgid()),
	}
	if err := selectGuestTool(target, flags.GuestTool, &options, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if flags.PayloadBundle != "" && !flags.VerifyPayload {
		fmt.Fprintln(stderr, "--payload-bundle requires --verify-payload")
		return 2
	}
	var instance signing.Instance
	if flags.Sign || flags.VerifyPayload {
		instance, err = signing.ResolveInstance(flags.SigstoreInstance, os.Getenv(signing.InstanceEnvVar), flags.TrustedRoot, flags.SigningConfig)
		if err == nil && flags.Sign {
			err = instance.CheckSigning()
		}
		if err == nil && flags.SigningConfig != "" && !flags.Sign {
			err = fmt.Errorf("--signing-config requires --sign")
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else if flags.SigstoreInstance != "" || flags.TrustedRoot != "" || flags.SigningConfig != "" {
		fmt.Fprintln(stderr, "--sigstore-instance, --trusted-root and --signing-config require --sign or --verify-payload")
		return 2
	}
	var payloadVerification *provenance.PayloadVerification
	if flags.VerifyPayload {
		originalPayload := options.Payload
		if originalPayload == "" {
			originalPayload = target.PayloadSource
		}
		kind := target.PayloadKind
		if options.PayloadKindSet || options.PayloadKind != "" {
			kind = options.PayloadKind
		}
		if kind != "binary" || originalPayload == "" {
			_, code := verifyPayload(ctx, flags, target, options, instance, stdout, stderr)
			return code
		}
		options.Payload = originalPayload
		options.PayloadSet = true
		if flags.PayloadBundle == "" {
			flags.PayloadBundle = originalPayload + ".sigstore.json"
		}
		snapshot, cleanupSnapshot, err := snapshotPayload(originalPayload, flags.ToolsDir)
		if err != nil {
			fmt.Fprintf(stderr, "snapshot binary payload: %v\n", err)
			return 2
		}
		defer cleanupSnapshot()
		options.Payload = snapshot
		options.PayloadSet = true
		if options.PayloadRef == "" {
			options.PayloadRef = filepath.Base(originalPayload)
		}
		var code int
		payloadVerification, code = verifyPayload(ctx, flags, target, options, instance, stdout, stderr)
		if code != 0 {
			return code
		}
	}
	packerPath, err := selectPacker(ctx, flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	packerEnv := packerEnvironment(flags.ToolsDir)
	for _, initArgs := range pipeline.InitArgs(pipelineRoot) {
		if code := execute(ctx, packerPath, initArgs, packerEnv, stdout, stderr); code != 0 {
			return code
		}
	}
	outputDir := filepath.Join(options.Output, target.Name)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(stderr, "create output directory: %v\n", err)
		return 1
	}
	if err := removeStaleBuildFiles(outputDir); err != nil {
		fmt.Fprintf(stderr, "remove previous signing files: %v\n", err)
		return 1
	}
	if options.BuilderImage == "" {
		defaultImage := "tee-builder-" + family + ":latest"
		exists, err := ciutil.ImageExists(ctx, defaultImage)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if !exists {
			fmt.Fprintf(stdout, "Building missing builder image %s\n", defaultImage)
			builderArgs := pipeline.BuilderArgs(pipelineRoot, familyVars, familyDir, flags.Features, pipeline.BuilderExtensionScripts(extensions))
			if code := execute(ctx, packerPath, builderArgs, packerEnv, stdout, stderr); code != 0 {
				return code
			}
		}
	}
	buildArgs := pipeline.BuildArgs(pipelineRoot, target, options)
	buildStarted := time.Now().UTC()
	provenanceCosignVersion := ""
	if flags.Sign || flags.VerifyPayload {
		provenanceCosignVersion = flags.CosignVersion
	}
	if code := execute(ctx, packerPath, buildArgs, packerEnv, stdout, stderr); code != 0 {
		return code
	}
	if payloadVerification != nil {
		payload := options.Payload
		bundle := flags.PayloadBundle
		if bundle == "" {
			bundle = payload + ".sigstore.json"
		}
		if err := copyFileAtomically(bundle, filepath.Join(outputDir, provenance.PayloadBundle)); err != nil {
			fmt.Fprintf(stderr, "copy verified payload bundle: %v\n", err)
			return 1
		}
		payloadVerification.Bundle = provenance.PayloadBundle
		if err := signing.AddFileToChecksums(outputDir, provenance.PayloadBundle); err != nil {
			fmt.Fprintf(stderr, "add verified payload bundle to SHA256SUMS: %v\n", err)
			return 1
		}
	}
	if _, err := provenance.Create(outputDir, provenance.Options{
		TeestaVersion: version,
		CosignVersion: provenanceCosignVersion,
		Settings:      flags.Settings,
		StartedOn:     buildStarted,
		Payload:       payloadVerification,
	}); err != nil {
		fmt.Fprintf(stderr, "create build provenance: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote build provenance -> %s\n", filepath.Join(outputDir, provenance.StatementFilename))
	if flags.Sign {
		cosignPath, err := selectCosign(ctx, flags.Cosign, flags.CosignVersion, flags.ToolsDir)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		checksumsPath := filepath.Join(outputDir, "SHA256SUMS")
		bundlePath := filepath.Join(outputDir, signing.BundleFilename)
		if code := runCosign(ctx, cosignPath, flags.ToolsDir, instance, signing.BuildSignArgs(checksumsPath, bundlePath, flags.IdentityToken, instance), stdout, stderr); code != 0 {
			return code
		}
		fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Signed SHA256SUMS -> %s%s", filepath.Join(outputDir, signing.BundleFilename), instanceSuffix(instance))))
		attestationPath := filepath.Join(outputDir, provenance.BundleFilename)
		attestArgs := signing.BuildAttestArgs(checksumsPath, filepath.Join(outputDir, provenance.StatementFilename), attestationPath, flags.IdentityToken, instance)
		if code := runCosign(ctx, cosignPath, flags.ToolsDir, instance, attestArgs, stdout, stderr); code != 0 {
			return code
		}
		fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Attested build provenance -> %s%s", attestationPath, instanceSuffix(instance))))
	}
	return 0
}

var (
	executablePath = os.Executable
	hostPlatform   = func() (string, string) { return runtime.GOOS, runtime.GOARCH }
)

// selectGuestTool decides which teesta binary a build packages as the guest
// tool of the image: --guest-tool, or the running executable.
func selectGuestTool(target pipeline.Target, guestTool string, options *pipeline.BuildOptions, stdout io.Writer) error {
	if target.GuestTool == "" {
		if guestTool != "" {
			return fmt.Errorf("target %s packages no guest tool; --guest-tool does not apply", target.Name)
		}
		return nil
	}
	guestArch, err := pipeline.GuestToolArch(target.GuestTool)
	if err != nil {
		return err
	}
	if guestTool != "" {
		resolved, err := filepath.Abs(guestTool)
		if err == nil {
			err = pipeline.CheckStaticBinary(resolved, guestArch)
		}
		if err != nil {
			return fmt.Errorf("--guest-tool %s cannot run in the guest: %v", guestTool, err)
		}
		options.GuestTool = resolved
	} else {
		goos, goarch := hostPlatform()
		executable, err := executablePath()
		if err == nil {
			executable, err = pipeline.SelfGuestTool(target.GuestTool, goos, goarch, executable)
		}
		if err != nil {
			return fmt.Errorf("target %s packages the teesta guest tool into its image, but this executable cannot run in the guest: %v\nDownload the release asset %s from %s and pass it with --guest-tool %s",
				target.Name, err, target.GuestTool, pipeline.ReleasesURL, target.GuestTool)
		}
		options.GuestTool = executable
	}
	fmt.Fprintf(stdout, "Guest tool: %s\n", options.GuestTool)
	if !options.PayloadSet && target.PayloadSource == "" {
		fmt.Fprintln(stdout, "No payload: the image only runs the guest tool")
	}
	return nil
}

var safeTargetName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func runSignVerify(command string, args []string, stdout, stderr io.Writer) int {
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	output := "output"
	toolsDir := ".tools"
	cosign := ""
	cosignVersion := ciutil.DefaultCosignVersion
	identityToken := ""
	certificateIdentity := ""
	certificateIdentityRegexp := ""
	oidcIssuer := ""
	oidcIssuerRegexp := ""
	sigstoreInstance := ""
	trustedRoot := ""
	signingConfig := ""
	payloadPath := ""
	payloadIdentity := ""
	payloadIdentityRegexp := ""
	payloadIssuer := ""
	payloadIssuerRegexp := ""
	var runtimeOptions evidenceOptions
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&output, "output", output, "output directory")
	flags.StringVar(&toolsDir, "tools-dir", toolsDir, "directory for cosign and Sigstore trust data")
	flags.StringVar(&cosign, "cosign", "", "use this cosign executable instead of downloading one")
	flags.StringVar(&cosignVersion, "cosign-version", cosignVersion, "cosign version to install if needed")
	flags.StringVar(&identityToken, "identity-token", "", "OIDC identity token for cosign blob signing")
	flags.StringVar(&certificateIdentity, "certificate-identity", "", "required signing certificate identity")
	flags.StringVar(&certificateIdentityRegexp, "certificate-identity-regexp", "", "regular expression for the required signing certificate identity")
	flags.StringVar(&oidcIssuer, "certificate-oidc-issuer", "", "required OIDC issuer for the signing certificate")
	flags.StringVar(&oidcIssuerRegexp, "certificate-oidc-issuer-regexp", "", "regular expression for the required OIDC issuer")
	if command == "verify" {
		flags.StringVar(&payloadPath, "payload", "", "payload binary to verify again after validating the build provenance")
		flags.StringVar(&payloadIdentity, "payload-certificate-identity", "", "required signer identity for the payload signature")
		flags.StringVar(&payloadIdentityRegexp, "payload-certificate-identity-regexp", "", "regular expression for the required payload signer identity")
		flags.StringVar(&payloadIssuer, "payload-certificate-oidc-issuer", "", "required OIDC issuer for the payload signature")
		flags.StringVar(&payloadIssuerRegexp, "payload-certificate-oidc-issuer-regexp", "", "regular expression for the required payload OIDC issuer")
		runtimeOptions.register(flags, true)
	}
	registerSigstoreFlags(flags, &sigstoreInstance, &trustedRoot, &signingConfig, command == "sign")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	positional = append(positional, flags.Args()...)
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "%s requires a target name or output directory\n", command)
		return 2
	}
	identity := signing.CertificateIdentity{
		Identity:         certificateIdentity,
		IdentityRegexp:   certificateIdentityRegexp,
		OIDCIssuer:       oidcIssuer,
		OIDCIssuerRegexp: oidcIssuerRegexp,
	}
	instance, err := signing.ResolveInstance(sigstoreInstance, os.Getenv(signing.InstanceEnvVar), trustedRoot, signingConfig)
	if err == nil && command == "sign" {
		err = instance.CheckSigning()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if command == "verify" {
		if _, err := signing.BuildVerifyArgs("SHA256SUMS", signing.BundleFilename, identity, instance); err != nil {
			fmt.Fprintf(stderr, "verify requires a certificate identity and OIDC issuer: %v\n", err)
			return 2
		}
		payloadIdentityPolicy := signing.CertificateIdentity{
			Identity: payloadIdentity, IdentityRegexp: payloadIdentityRegexp,
			OIDCIssuer: payloadIssuer, OIDCIssuerRegexp: payloadIssuerRegexp,
		}
		if payloadIdentity != "" || payloadIdentityRegexp != "" || payloadIssuer != "" || payloadIssuerRegexp != "" {
			if _, err := signing.BuildVerifyArgs("payload", provenance.PayloadBundle, payloadIdentityPolicy, instance); err != nil {
				fmt.Fprintf(stderr, "payload verification options are incomplete: %v\n", err)
				return 2
			}
		}
	}
	var appraisal attest.Options
	var nonce []byte
	if runtimeOptions.used() {
		if runtimeOptions.Evidence == "" {
			fmt.Fprintln(stderr, "--service, --nonce, --key-hash, --emulation-root, --reference, --collateral, --min-tcb and --result apply to --evidence FILE")
			return 2
		}
		if runtimeOptions.Nonce == "" {
			fmt.Fprintln(stderr, "--evidence requires --nonce HEX, the nonce the evidence was requested with")
			return 2
		}
		if appraisal, nonce, err = runtimeOptions.resolve(toolsDir); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	dir, err := resolveArtifactOutputDir(output, positional[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if runtimeOptions.Evidence != "" {
		if err := checkServiceOption(dir, runtimeOptions.Service); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if cosign != "" {
		if err := ciutil.CheckRequirements(ctx, ciutil.Requirement{
			Name: "cosign",
			Check: func(ctx context.Context) error {
				return ciutil.CheckCosignExecutable(ctx, cosign, cosignVersion)
			},
			Fix: "install the matching cosign version or omit --cosign to use the pinned download",
		}); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	checksumsPath := filepath.Join(dir, "SHA256SUMS")
	bundlePath := filepath.Join(dir, signing.BundleFilename)
	statementPath := filepath.Join(dir, provenance.StatementFilename)
	attestationPath := filepath.Join(dir, provenance.BundleFilename)
	if command == "verify" {
		if _, err := os.Stat(bundlePath); err != nil {
			fmt.Fprintf(stderr, "read cosign bundle: %v\n", err)
			return 1
		}
		if _, err := os.Stat(checksumsPath); err != nil {
			fmt.Fprintf(stderr, "read SHA256SUMS: %v\n", err)
			return 1
		}
		if _, err := os.Stat(statementPath); err != nil {
			fmt.Fprintf(stderr, "read provenance statement: %v\n", err)
			return 1
		}
		if _, err := os.Stat(attestationPath); err != nil {
			fmt.Fprintf(stderr, "read provenance cosign bundle: %v\n", err)
			return 1
		}
	}
	cosignPath, err := selectCosign(ctx, cosign, cosignVersion, toolsDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if command == "sign" {
		if err := signing.VerifyChecksums(dir); err != nil {
			fmt.Fprintf(stderr, "validate output checksums before signing: %v\n", err)
			return 1
		}
		if _, err := os.Stat(statementPath); err == nil {
			statement, readErr := provenance.ReadStatement(statementPath)
			if readErr != nil {
				fmt.Fprintf(stderr, "read existing provenance: %v\n", readErr)
				return 1
			}
			if _, validateErr := provenance.Validate(dir, statement, statement); validateErr != nil {
				fmt.Fprintf(stderr, "validate existing provenance before signing: %v\n", validateErr)
				return 1
			}
			settingNames, settingsDigest, summaryErr := provenance.SettingsSummaryFromStatement(statement)
			if summaryErr != nil {
				fmt.Fprintf(stderr, "read build settings summary: %v\n", summaryErr)
				return 1
			}
			payloadRecord, recordErr := provenance.PayloadRecord(statement)
			if recordErr != nil {
				fmt.Fprintf(stderr, "read payload verification record: %v\n", recordErr)
				return 1
			}
			buildStarted := time.Time{}
			if statement.Predicate.RunDetails.Metadata.StartedOn != nil {
				buildStarted = *statement.Predicate.RunDetails.Metadata.StartedOn
			}
			buildVersion := statement.Predicate.RunDetails.Builder.Version["teesta"]
			if buildVersion == "" {
				buildVersion = version
			}
			if _, err := provenance.Create(dir, provenance.Options{
				TeestaVersion:  buildVersion,
				CosignVersion:  cosignVersion,
				SettingNames:   settingNames,
				SettingsDigest: settingsDigest,
				StartedOn:      buildStarted,
				Payload:        payloadRecord,
			}); err != nil {
				fmt.Fprintf(stderr, "refresh build provenance before signing: %v\n", err)
				return 1
			}
		} else if !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "inspect existing provenance: %v\n", err)
			return 1
		} else if _, err := provenance.Create(dir, provenance.Options{TeestaVersion: version, CosignVersion: cosignVersion}); err != nil {
			fmt.Fprintf(stderr, "create build provenance: %v\n", err)
			return 1
		}
		if err := removeFileIfExists(bundlePath); err != nil {
			fmt.Fprintf(stderr, "remove previous checksum signature: %v\n", err)
			return 1
		}
		if err := removeFileIfExists(attestationPath); err != nil {
			fmt.Fprintf(stderr, "remove previous provenance signature: %v\n", err)
			return 1
		}
		if code := runCosign(ctx, cosignPath, toolsDir, instance, signing.BuildSignArgs(checksumsPath, bundlePath, identityToken, instance), stdout, stderr); code != 0 {
			return code
		}
		fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Signed SHA256SUMS -> %s%s", filepath.Join(dir, signing.BundleFilename), instanceSuffix(instance))))
		attestArgs := signing.BuildAttestArgs(checksumsPath, statementPath, attestationPath, identityToken, instance)
		if code := runCosign(ctx, cosignPath, toolsDir, instance, attestArgs, stdout, stderr); code != 0 {
			return code
		}
		fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Attested build provenance -> %s%s", attestationPath, instanceSuffix(instance))))
		return 0
	}
	if _, err := os.Stat(bundlePath); err != nil {
		fmt.Fprintf(stderr, "read cosign bundle: %v\n", err)
		return 1
	}
	verifyArgs, err := signing.BuildVerifyArgs(checksumsPath, bundlePath, identity, instance)
	if err != nil {
		fmt.Fprintf(stderr, "configure cosign verification: %v\n", err)
		return 2
	}
	if code := runCosign(ctx, cosignPath, toolsDir, instance, verifyArgs, stdout, stderr); code != 0 {
		return code
	}
	if err := signing.VerifyChecksums(dir); err != nil {
		fmt.Fprintf(stderr, "verify output checksums: %v\n", err)
		return 1
	}
	attestArgs, err := signing.BuildVerifyAttestationArgs(checksumsPath, attestationPath, identity, instance)
	if err != nil {
		fmt.Fprintf(stderr, "configure provenance verification: %v\n", err)
		return 2
	}
	if code := runCosign(ctx, cosignPath, toolsDir, instance, attestArgs, stdout, stderr); code != 0 {
		return code
	}
	statement, err := provenance.ReadStatement(statementPath)
	if err != nil {
		fmt.Fprintf(stderr, "read provenance statement: %v\n", err)
		return 1
	}
	signedStatement, err := provenance.ReadBundleStatement(attestationPath)
	if err != nil {
		fmt.Fprintf(stderr, "read signed provenance: %v\n", err)
		return 1
	}
	payloadRecord, err := provenance.Validate(dir, statement, signedStatement)
	if err != nil {
		fmt.Fprintf(stderr, "verify build provenance chain: %v\n", err)
		return 1
	}
	if payloadPath != "" && payloadRecord == nil {
		fmt.Fprintln(stderr, "--payload was provided, but the signed provenance has no verified payload record")
		return 2
	}
	if payloadRecord != nil {
		if payloadRecord.Instance != instance.Name {
			fmt.Fprintf(stderr, "payload was verified against %s, but this command selected %s\n", payloadRecord.Instance, instance.Name)
			return 1
		}
		if payloadPath == "" {
			fmt.Fprintln(stdout, "Payload signature was verified during the build; payload bytes were not re-verified (pass --payload FILE to verify them again)")
		} else {
			payloadPolicy := signing.CertificateIdentity{
				Identity: payloadRecord.RequiredIdentity, IdentityRegexp: payloadRecord.RequiredIdentityRegexp,
				OIDCIssuer: payloadRecord.RequiredOIDCIssuer, OIDCIssuerRegexp: payloadRecord.RequiredOIDCIssuerRegexp,
			}
			suppliedPolicy := signing.CertificateIdentity{
				Identity: payloadIdentity, IdentityRegexp: payloadIdentityRegexp,
				OIDCIssuer: payloadIssuer, OIDCIssuerRegexp: payloadIssuerRegexp,
			}
			if payloadIdentity != "" || payloadIdentityRegexp != "" || payloadIssuer != "" || payloadIssuerRegexp != "" {
				payloadPolicy = suppliedPolicy
			}
			payloadDigest, err := sha256File(payloadPath)
			if err != nil {
				fmt.Fprintf(stderr, "read payload for verification: %v\n", err)
				return 1
			}
			if "sha256:"+payloadDigest != payloadRecord.PayloadDigest {
				fmt.Fprintln(stderr, "payload digest does not match the build provenance")
				return 1
			}
			payloadBundlePath := filepath.Join(dir, payloadRecord.Bundle)
			payloadArgs, err := signing.BuildVerifyArgs(payloadPath, payloadBundlePath, payloadPolicy, instance)
			if err != nil {
				fmt.Fprintf(stderr, "configure payload verification: %v\n", err)
				return 1
			}
			if code := runCosign(ctx, cosignPath, toolsDir, instance, payloadArgs, stdout, stderr); code != 0 {
				return code
			}
			fmt.Fprintln(stdout, "Verified payload signature and digest")
		}
	}
	fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Verified %s with cosign%s", dir, instanceSuffix(instance))))
	if runtimeOptions.Evidence != "" {
		return verifyRuntime(ctx, dir, runtimeOptions, appraisal, nonce, stdout, stderr)
	}
	return 0
}

func verifyPayload(ctx context.Context, flags commandFlags, target pipeline.Target, options pipeline.BuildOptions, instance signing.Instance, stdout, stderr io.Writer) (*provenance.PayloadVerification, int) {
	kind := target.PayloadKind
	if options.PayloadKindSet || options.PayloadKind != "" {
		kind = options.PayloadKind
	}
	if kind != "binary" {
		fmt.Fprintf(stderr, "--verify-payload requires a binary payload, got %q\n", kind)
		return nil, 2
	}
	payload := options.Payload
	if payload == "" {
		payload = target.PayloadSource
	}
	if payload == "" {
		fmt.Fprintln(stderr, "--verify-payload requires --payload or a target with payload_source")
		return nil, 2
	}
	info, err := os.Stat(payload)
	if err != nil {
		fmt.Fprintf(stderr, "inspect binary payload %q: %v\n", payload, err)
		return nil, 2
	}
	if !info.Mode().IsRegular() {
		fmt.Fprintln(stderr, "--verify-payload does not support directory payloads")
		return nil, 2
	}
	if info.Mode().Perm()&0111 == 0 {
		fmt.Fprintf(stderr, "binary payload %q is not executable\n", payload)
		return nil, 2
	}
	bundle := flags.PayloadBundle
	if bundle == "" {
		bundle = payload + ".sigstore.json"
	}
	verifyArgs, err := signing.BuildVerifyArgs(payload, bundle, signing.CertificateIdentity{
		Identity:         flags.CertificateIdentity,
		IdentityRegexp:   flags.CertificateIdentityRegexp,
		OIDCIssuer:       flags.OIDCIssuer,
		OIDCIssuerRegexp: flags.OIDCIssuerRegexp,
	}, instance)
	if err != nil {
		fmt.Fprintf(stderr, "--verify-payload requires a certificate identity and OIDC issuer: %v\n", err)
		return nil, 2
	}
	cosignPath, err := selectCosign(ctx, flags.Cosign, flags.CosignVersion, flags.ToolsDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, 1
	}
	if code := runCosign(ctx, cosignPath, flags.ToolsDir, instance, verifyArgs, stdout, stderr); code != 0 {
		return nil, code
	}
	signerIdentity, signerIssuer, err := provenance.ReadBundleCertificateIdentity(bundle)
	if err != nil {
		fmt.Fprintf(stderr, "read verified payload signer: %v\n", err)
		return nil, 1
	}
	payloadDigest, err := sha256File(payload)
	if err != nil {
		fmt.Fprintf(stderr, "hash verified payload %q: %v\n", payload, err)
		return nil, 1
	}
	bundleDigest, err := sha256File(bundle)
	if err != nil {
		fmt.Fprintf(stderr, "hash verified payload bundle %q: %v\n", bundle, err)
		return nil, 1
	}
	return &provenance.PayloadVerification{
		Verified:                 true,
		PayloadDigest:            "sha256:" + payloadDigest,
		BundleDigest:             "sha256:" + bundleDigest,
		Bundle:                   provenance.PayloadBundle,
		Instance:                 instance.Name,
		RequiredIdentity:         flags.CertificateIdentity,
		RequiredIdentityRegexp:   flags.CertificateIdentityRegexp,
		RequiredOIDCIssuer:       flags.OIDCIssuer,
		RequiredOIDCIssuerRegexp: flags.OIDCIssuerRegexp,
		SignerIdentity:           signerIdentity,
		SignerOIDCIssuer:         signerIssuer,
	}, 0
}

func snapshotPayload(source, toolsDir string) (string, func(), error) {
	sourceFile, err := os.Open(source)
	if err != nil {
		return "", nil, err
	}
	defer sourceFile.Close()
	info, err := sourceFile.Stat()
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%q is not a regular file", source)
	}
	if info.Mode().Perm()&0111 == 0 {
		return "", nil, fmt.Errorf("%q is not executable", source)
	}
	directory, err := filepath.Abs(toolsDir)
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", nil, err
	}
	snapshot, err := os.CreateTemp(directory, ".payload-snapshot-*")
	if err != nil {
		return "", nil, err
	}
	path := snapshot.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := snapshot.Chmod(0755); err != nil {
		_ = snapshot.Close()
		cleanup()
		return "", nil, err
	}
	if _, err := io.Copy(snapshot, sourceFile); err != nil {
		_ = snapshot.Close()
		cleanup()
		return "", nil, err
	}
	if err := snapshot.Sync(); err != nil {
		_ = snapshot.Close()
		cleanup()
		return "", nil, err
	}
	if err := snapshot.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func registerSigstoreFlags(flagSet *flag.FlagSet, instance, trustedRoot, signingConfig *string, signs bool) {
	flagSet.StringVar(instance, "sigstore-instance", "", "Sigstore instance: production (default) or staging; overrides "+signing.InstanceEnvVar)
	flagSet.StringVar(trustedRoot, "trusted-root", "", "cosign trusted root JSON file of a private Sigstore instance")
	if signs {
		flagSet.StringVar(signingConfig, "signing-config", "", "cosign signing config JSON file of a private Sigstore instance; requires --trusted-root")
	}
}

func runCosign(ctx context.Context, cosignPath, toolsDir string, instance signing.Instance, args []string, stdout, stderr io.Writer) int {
	env := cosignEnvironment(toolsDir, instance)
	if !instance.IsProduction() {
		fmt.Fprintf(stdout, "Using %s, not production\n", instance.Description())
	}
	if initArgs := instance.InitializeArgs(); initArgs != nil {
		if code := execute(ctx, cosignPath, initArgs, env, stdout, stderr); code != 0 {
			fmt.Fprintf(stderr, "initialize trust data of %s: cosign exited with %d\n", instance.Description(), code)
			return code
		}
	}
	return execute(ctx, cosignPath, args, env, stdout, stderr)
}

func instanceSuffix(instance signing.Instance) string {
	if instance.IsProduction() {
		return ""
	}
	return " (" + instance.Description() + ")"
}

func resolveArtifactOutputDir(output, targetOrDir string) (string, error) {
	if info, err := os.Stat(targetOrDir); err == nil && info.IsDir() {
		if _, sumsErr := os.Stat(filepath.Join(targetOrDir, "SHA256SUMS")); sumsErr == nil {
			absolute, absErr := filepath.Abs(targetOrDir)
			if absErr != nil {
				return "", fmt.Errorf("resolve output directory: %w", absErr)
			}
			return absolute, nil
		}
		if filepath.Base(targetOrDir) != targetOrDir {
			return "", fmt.Errorf("output directory %q does not contain SHA256SUMS", targetOrDir)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect output path %q: %w", targetOrDir, err)
	}
	if !safeTargetName.MatchString(targetOrDir) {
		return "", fmt.Errorf("target %q is not a valid name or existing output directory", targetOrDir)
	}
	return filepath.Join(output, targetOrDir), nil
}

func removeStaleBuildFiles(outputDir string) error {
	for _, name := range []string{signing.BundleFilename, provenance.StatementFilename, provenance.BundleFilename, provenance.PayloadBundle} {
		if err := removeFileIfExists(filepath.Join(outputDir, name)); err != nil {
			return err
		}
	}
	return nil
}

func removeFileIfExists(path string) error {
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func copyFileAtomically(source, destination string) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer sourceFile.Close()
	info, err := sourceFile.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", source)
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".payload-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.Copy(temporary, sourceFile); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), destination)
}

func sha256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func pipelineAbsolutePath(pipelineRoot, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(pipelineRoot, filepath.FromSlash(path))
}

func selectPacker(ctx context.Context, flags commandFlags) (string, error) {
	if flags.Packer == "" {
		return ciutil.EnsurePacker(ctx, ciutil.PackerConfig{
			Version:     flags.PackerVersion,
			ToolsDir:    flags.ToolsDir,
			ReleasesURL: os.Getenv("PACKER_RELEASES_URL"),
			SHA256:      os.Getenv("PACKER_SHA256"),
		})
	}
	return checkPackerExecutable(ctx, flags.Packer)
}

func checkPackerExecutable(ctx context.Context, name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("Packer executable %q is unavailable: %w", name, err)
	}
	output, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("run Packer version command: %s", strings.TrimSpace(string(output)))
	}
	if !strings.HasPrefix(strings.TrimSpace(string(output)), "Packer v") {
		return "", fmt.Errorf("unexpected Packer version output: %s", strings.TrimSpace(string(output)))
	}
	return path, nil
}

func imageCommandPreflight(ctx context.Context, command string, flags commandFlags) error {
	requirements := []ciutil.Requirement{ciutil.DockerRequirement()}
	if flags.Packer != "" {
		requirements = append(requirements, ciutil.Requirement{
			Name: "Packer",
			Check: func(ctx context.Context) error {
				_, err := checkPackerExecutable(ctx, flags.Packer)
				return err
			},
			Fix: "install Packer or omit --packer to use the pinned download",
		})
	}
	if command == "build" && (flags.Sign || flags.VerifyPayload) && flags.Cosign != "" {
		requirements = append(requirements, ciutil.Requirement{
			Name: "cosign",
			Check: func(ctx context.Context) error {
				return ciutil.CheckCosignExecutable(ctx, flags.Cosign, flags.CosignVersion)
			},
			Fix: "install the matching cosign version or omit --cosign to use the pinned download",
		})
	}
	return ciutil.CheckRequirements(ctx, requirements...)
}

func selectCosign(ctx context.Context, path, version, toolsDir string) (string, error) {
	if path == "" {
		return ciutil.EnsureCosign(ctx, ciutil.CosignConfig{
			Version:     version,
			ToolsDir:    toolsDir,
			ReleasesURL: os.Getenv("COSIGN_RELEASES_URL"),
			SHA256:      os.Getenv("COSIGN_SHA256"),
		})
	}
	resolved, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("cosign executable %q is unavailable: %w", path, err)
	}
	if err := ciutil.CheckCosignExecutable(ctx, resolved, version); err != nil {
		return "", fmt.Errorf("validate cosign executable %q: %w", resolved, err)
	}
	return resolved, nil
}

func packerEnvironment(toolsDir string) []string {
	values := map[string]string{
		"PACKER_CONFIG_DIR":  filepath.Join(toolsDir, "packer.d"),
		"PACKER_PLUGIN_PATH": filepath.Join(toolsDir, "packer.d", "plugins"),
		"CHECKPOINT_DISABLE": "1",
	}
	result := make([]string, 0, len(os.Environ())+len(values))
	for _, item := range os.Environ() {
		key, _, ok := strings.Cut(item, "=")
		if _, replaced := values[key]; ok && replaced {
			continue
		}
		result = append(result, item)
	}
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func cosignEnvironment(toolsDir string, instance signing.Instance) []string {
	values := map[string]string{"TUF_ROOT": instance.CacheDir(toolsDir)}
	result := make([]string, 0, len(os.Environ())+len(values))
	for _, item := range os.Environ() {
		key, _, ok := strings.Cut(item, "=")
		if _, replaced := values[key]; ok && replaced {
			continue
		}
		if !instance.IsProduction() && (key == "TUF_MIRROR" || key == "TUF_ROOT_JSON") {
			continue
		}
		result = append(result, item)
	}
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func execute(ctx context.Context, executable string, args, env []string, stdout, stderr io.Writer) int {
	command := exec.CommandContext(ctx, executable, args...)
	command.Env = env
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			return exitError.ExitCode()
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	printBanner(w)
	fmt.Fprint(w, usageText(w))
}

func usageText(output io.Writer) string {
	styles := ui.New(output)
	w := &strings.Builder{}
	fmt.Fprintf(w, "%s %s\n", styles.Heading("Usage:"), styles.Command("teesta")+" <list|eject|builder|build|sign|verify|attest|emulate|launch|version> [arguments] [options]")
	fmt.Fprintf(w, "  %s                                      list available targets\n", styles.Command("list"))
	fmt.Fprintf(w, "  %s [DIR]                               export the embedded pipeline for customization\n", styles.Command("eject"))
	fmt.Fprintf(w, "  %s <target> | %s --family F     build a family builder image\n", styles.Command("builder"), styles.Command("builder"))
	fmt.Fprintf(w, "  %s <target> [build options]            build an image and provenance; --sign signs and attests\n", styles.Command("build"))
	fmt.Fprintf(w, "  %s <target|dir>                         sign SHA256SUMS and attest build provenance\n", styles.Command("sign"))
	fmt.Fprintf(w, "  %s <target|dir> [identity options]    verify signatures, provenance and output digests\n", styles.Command("verify"))
	fmt.Fprintf(w, "  %s <evidence|request|inspect>         collect, request or appraise TEE evidence\n", styles.Command("attest"))
	fmt.Fprintf(w, "  %s <target|dir>                      boot an image outside a TEE with a test-only signer\n", styles.Command("emulate"))
	fmt.Fprintf(w, "  %s <target|dir>                       boot an image in the TEE of this host\n", styles.Command("launch"))
	fmt.Fprintf(w, "  %s                                   print the TEESTA version and platform\n", styles.Command("version"))
	fmt.Fprintln(w, "Options: --pipeline-dir DIR --tools-dir DIR --packer-version VERSION --packer PATH --cosign-version VERSION --cosign PATH")
	fmt.Fprintln(w, "Build options: --payload PATH --payload-kind KIND --guest-tool PATH --service NAME --setting KEY=VALUE --mount KEY=PATH --extension DIR --cache-volume NAME --cache-path PATH --output DIR --builder-image IMAGE --privileged --device PATH --feature KEY=VALUE --verify-payload --payload-bundle FILE --sign --identity-token TOKEN")
	fmt.Fprintln(w, "Pipeline options: --pipeline-dir DIR --extension DIR (repeatable)")
	fmt.Fprintln(w, "Signing options: --output DIR --tools-dir DIR --cosign PATH --cosign-version VERSION --identity-token TOKEN")
	fmt.Fprintln(w, "Verify options: --output DIR --tools-dir DIR --cosign PATH --certificate-identity VALUE|--certificate-identity-regexp REGEX --certificate-oidc-issuer VALUE|--certificate-oidc-issuer-regexp REGEX")
	fmt.Fprintln(w, "Payload verification: --payload FILE --payload-certificate-identity VALUE|--payload-certificate-identity-regexp REGEX --payload-certificate-oidc-issuer VALUE|--payload-certificate-oidc-issuer-regexp REGEX")
	fmt.Fprintln(w, "Runtime verification (verify): --evidence FILE --service NAME --nonce HEX --key-hash HEX --emulation-root FILE|--allow-unsigned --reference NAME=HEX --collateral DIR --min-tcb HEX --result FILE")
	fmt.Fprintln(w, "Guest options (emulate, launch): --output DIR --tools-dir DIR --nonce HEX --key-hash HEX --user-data FILE --evidence-out FILE --memory MIB --timeout DURATION --qemu PATH")
	fmt.Fprintln(w, "Host options (launch): --cbitpos N --reduced-phys-bits N --quote-generation unix:PATH|vsock:CID:PORT")
	fmt.Fprintln(w, "Sigstore options (build --sign, build --verify-payload, sign, verify): --sigstore-instance production|staging (or "+signing.InstanceEnvVar+") --trusted-root FILE --signing-config FILE")
	return w.String()
}
