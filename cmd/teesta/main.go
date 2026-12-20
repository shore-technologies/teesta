package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	teesta "github.com/shore-technologies/teesta"
	"github.com/shore-technologies/teesta/internal/hosttools"
	"github.com/shore-technologies/teesta/internal/pipeline"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
	"github.com/shore-technologies/teesta/internal/ui"
	"github.com/shore-technologies/teesta/internal/workdir"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runCobraCLI(args, stdout, stderr)
}

type commandFlags struct {
	// CacheDir is the directory of the working files. No option names it:
	// a build takes it from workdir.Locate.
	CacheDir                  string
	Packer                    string
	Cosign                    string
	PipelineDir               string
	Extensions                []string
	BuilderImage              string
	Payload                   string
	PayloadKind               string
	CacheVolume               string
	CachePath                 string
	Output                    string
	Privileged                bool
	Devices                   []string
	Sign                      bool
	SigningAlgorithm          string
	AllowUnpinnedCosign       bool
	ExperimentalPQC           bool
	Checksums                 string
	VerifyPayload             bool
	IdentityToken             string
	PayloadBundle             string
	PayloadSigstoreInstance   string
	PayloadTrustedRoot        string
	Profiles                  []string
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
	SigningAlgorithmSet       bool
	// Given holds the names of the options that the command line names.
	Given map[string]bool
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

func (*stringListFlag) Type() string {
	return "stringList"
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

func (*mapFlag) Type() string {
	return "keyValue"
}

func parseCommandFlags(command string, args []string, stderr io.Writer) (commandFlags, []string, int) {
	var flags commandFlags
	flags.PipelineDir = os.Getenv("TEESTA_PIPELINE_DIR")
	flags.Output = "output"
	flagSet := flag.NewFlagSet(command, flag.ContinueOnError)
	flagSet.SetOutput(stderr)
	flagSet.StringVar(&flags.Packer, "packer", "", "use this Packer executable")
	flagSet.StringVar(&flags.Cosign, "cosign", "", "use this cosign executable")
	flagSet.StringVar(&flags.PipelineDir, "pipeline-dir", flags.PipelineDir, "use a pipeline checkout instead of the embedded copy")
	flagSet.Var((*stringListFlag)(&flags.Extensions), "extension", "extension directory; may be repeated")
	flagSet.StringVar(&flags.BuilderImage, "builder-image", "", "override the builder image for this build")
	flagSet.StringVar(&flags.Payload, "payload", "", "payload path or image reference")
	flagSet.StringVar(&flags.PayloadKind, "payload-kind", "", "payload kind: dir, image, or binary; detected from the payload when omitted")
	flagSet.Var((*stringListFlag)(&flags.Profiles), "profile", "profile of the target to build; may be repeated")
	flagSet.StringVar(&flags.CacheVolume, "cache-volume", "", "named Docker volume used as the source cache")
	flagSet.StringVar(&flags.CachePath, "cache-path", "", "host directory used as the source cache")
	flagSet.StringVar(&flags.Output, "output", flags.Output, "output directory")
	flagSet.BoolVar(&flags.Privileged, "privileged", false, "run the image build container in privileged mode")
	flagSet.Var((*stringListFlag)(&flags.Devices), "device", "host device path to pass to the image build container; may be repeated")
	flagSet.BoolVar(&flags.Sign, "sign", false, "sign SHA256SUMS with cosign after a successful build")
	if command == "build" {
		flagSet.StringVar(&flags.SigningAlgorithm, "signing-algorithm", "", "cosign signing algorithm for the checksum signatures (defaults to cosign's); requires --sign")
		flagSet.BoolVar(&flags.AllowUnpinnedCosign, "allow-unpinned-cosign", false, "allow --cosign PATH to be any cosign, not only a 3.x release")
		flagSet.BoolVar(&flags.ExperimentalPQC, "experimental-pqc", false, "pass --experimental-pqc to cosign when signing; requires --sign and an unpinned cosign")
		flagSet.StringVar(&flags.PayloadSigstoreInstance, "payload-sigstore-instance", "", "Sigstore instance for payload verification; defaults to the build signing instance")
		flagSet.StringVar(&flags.PayloadTrustedRoot, "payload-trusted-root", "", "trusted root file for a private payload Sigstore instance")
		flagSet.StringVar(&flags.Checksums, "checksums", "", "write SHA-384 checksums in addition to SHA256SUMS")
	}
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
	flags.Given = map[string]bool{}
	flagSet.Visit(func(item *flag.Flag) {
		flags.Given[item.Name] = true
		if item.Name == "payload" {
			flags.PayloadSet = true
		}
		if item.Name == "payload-kind" {
			flags.PayloadKindSet = true
		}
		if item.Name == "signing-algorithm" {
			flags.SigningAlgorithmSet = true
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
	for _, required := range []string{"images/build", "images/builder", "images/scripts", "extensions"} {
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
		if _, err := fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(remaining, " ")); err != nil {
			return 1
		}
		return 2
	}
	source, _, err := sourceFS(flags.PipelineDir)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	extensions, err := pipeline.LoadExtensions(flags.Extensions)
	if err == nil {
		err = pipeline.ValidateExtensions(source, extensions)
	}
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	targets, err := pipeline.ListTargetsWithExtensions(source, extensions)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	styles := ui.New(stdout)
	width := 14
	for _, target := range targets {
		if len(target.Name) > width {
			width = len(target.Name)
		}
	}
	for _, target := range targets {
		line := styles.Target(target.Name)
		if len(target.Profiles) != 0 {
			line = styles.TargetColumn(target.Name, width)
			line += "  profiles: " + strings.Join(target.Profiles, " ")
		}
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return 1
		}
	}
	return 0
}

func runEject(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		if _, err := fmt.Fprintln(stdout, "Usage: teesta eject [DIR]"); err != nil {
			return 1
		}
		if _, err := fmt.Fprintln(stdout, "  write the embedded pipeline to DIR (default: teesta-pipeline)"); err != nil {
			return 1
		}
		return 0
	}
	if len(args) > 1 {
		if _, err := fmt.Fprintln(stderr, "eject accepts at most one destination directory"); err != nil {
			return 1
		}
		return 2
	}
	destination := "teesta-pipeline"
	if len(args) == 1 {
		destination = args[0]
	}
	if err := pipeline.Eject(teesta.Pipeline, destination); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	absolute, err := filepath.Abs(destination)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	styles := ui.New(stdout)
	if _, err := fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Pipeline exported to %s", absolute))); err != nil {
		return 1
	}
	if _, err := fmt.Fprintf(stdout, "Use %s %s to build from the exported pipeline.\n", styles.Command("--pipeline-dir"), absolute); err != nil {
		return 1
	}
	return 0
}

// The options of teesta build that describe an image build. Without a
// payload a build only prepares the builder image, and these have no meaning.
var imageBuildOptions = []string{
	"sign", "verify-payload", "payload-bundle", "payload-kind", "payload-sigstore-instance", "payload-trusted-root",
	"profile", "setting", "mount", "output", "checksums", "privileged", "device", "cache-volume", "cache-path",
	"identity-token", "signing-algorithm", "certificate-identity", "certificate-identity-regexp",
	"certificate-oidc-issuer", "certificate-oidc-issuer-regexp", "sigstore-instance", "trusted-root", "signing-config",
	"allow-unpinned-cosign", "experimental-pqc",
}

func runBuild(args []string, stdout, stderr io.Writer) int {
	const command = "build"
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	flags, remaining, code := parseCommandFlags(command, args, stderr)
	if code >= 0 {
		return code
	}
	if flags.SigningAlgorithmSet {
		if !flags.Sign {
			if _, err := fmt.Fprintln(stderr, "--signing-algorithm requires --sign"); err != nil {
				return 1
			}
			return 2
		}
		if err := signing.ValidateSigningAlgorithm(flags.SigningAlgorithm); err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
	}
	if flags.Checksums != "" && flags.Checksums != "sha384" {
		if _, err := fmt.Fprintf(stderr, "unsupported checksum list %q; supported value is sha384\n", flags.Checksums); err != nil {
			return 1
		}
		return 2
	}
	if flags.AllowUnpinnedCosign && flags.Cosign == "" {
		if _, err := fmt.Fprintln(stderr, "--allow-unpinned-cosign requires --cosign PATH"); err != nil {
			return 1
		}
		return 2
	}
	if flags.ExperimentalPQC {
		if message := checkExperimentalPQC(signing.ExperimentalPQCFlag, flags.Sign, flags.AllowUnpinnedCosign, flags.SigningAlgorithmSet); message != "" {
			if _, err := fmt.Fprintln(stderr, message); err != nil {
				return 1
			}
			return 2
		}
	}
	positional = append(positional, remaining...)
	// The payload of a build is its second argument: a directory or a binary.
	if len(positional) >= 2 {
		if flags.PayloadSet {
			if _, err := fmt.Fprintln(stderr, "the payload was given twice: as an argument and with --payload"); err != nil {
				return 1
			}
			return 2
		}
		flags.Payload, flags.PayloadSet = positional[1], true
		positional = append(positional[:1], positional[2:]...)
	}
	if len(positional) > 1 {
		if _, err := fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(positional[1:], " ")); err != nil {
			return 1
		}
		return 2
	}
	// A payload that is named and empty is a mistake, such as an unset
	// variable in a script, and not a request to prepare the builder image.
	if flags.PayloadSet && flags.Payload == "" {
		if _, err := fmt.Fprintln(stderr, "the payload is empty: name a directory or a binary after the target, or leave the payload out to prepare the builder image only"); err != nil {
			return 1
		}
		return 2
	}
	if flags.BuilderImage != "" && len(flags.Features) != 0 {
		if _, err := fmt.Fprintln(stderr, "--feature cannot be combined with --builder-image: a feature changes the builder image that teesta builds"); err != nil {
			return 1
		}
		return 2
	}
	source, checkoutDir, err := sourceFS(flags.PipelineDir)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	extensions, err := pipeline.LoadExtensions(flags.Extensions)
	if err == nil {
		err = pipeline.ValidateExtensions(source, extensions)
	}
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 2
	}
	if len(positional) != 1 {
		if _, err := fmt.Fprintln(stderr, "build requires a target or target file"); err != nil {
			return 1
		}
		return 2
	}

	var target pipeline.Target
	target, err = pipeline.ResolveTargetWithExtensions(source, positional[0], extensions)
	var builderVars, targetDir string
	if err == nil {
		builderVars, targetDir, err = pipeline.BuilderVarsFor(source, target.Pipeline, extensions)
	}
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 2
	}

	// Without a payload, a build of a target that needs one prepares the
	// builder image and stops.
	prepare := target.PayloadRequired && !flags.PayloadSet && target.PayloadSource == ""
	if prepare {
		var given []string
		for _, name := range imageBuildOptions {
			if flags.Given[name] {
				given = append(given, "--"+name)
			}
		}
		if len(given) != 0 {
			verb := "needs"
			if len(given) > 1 {
				verb = "need"
			}
			if _, err := fmt.Fprintf(stderr, "%s %s a payload: name a directory or a binary after the target, as in `teesta build %s ./app`; without one, the build only prepares the builder image\n", strings.Join(given, ", "), verb, target.Name); err != nil {
				return 1
			}
			return 2
		}
	} else {
		_, profilesSet := flags.Settings["profiles"]
		profiles, err := pipeline.SelectProfiles(target, flags.Profiles, profilesSet)
		if err == nil && profiles != "" && profilesSet {
			err = errors.New("--profile cannot be combined with the setting profiles")
		}
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
		if profiles != "" {
			if flags.Settings == nil {
				flags.Settings = map[string]string{}
			}
			flags.Settings["profiles"] = profiles
		}
	}

	flags.CacheDir, err = workdir.Locate()
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	builder := builderRequest{
		Pipeline:     target.Pipeline,
		VarsFile:     builderVars,
		BuilderImage: flags.BuilderImage,
		Features:     flags.Features,
		Scripts:      pipeline.BuilderExtensionScripts(extensions),
		// The builder image that the release of this CLI published fits a
		// pipeline whose builder files are those of the CLI: the embedded
		// pipeline, or an exported one in which they are unchanged. The
		// target of an extension has no published image.
		Released:            !filepath.IsAbs(builderVars) && pipeline.BuilderFilesEqual(source, teesta.Pipeline, target.Pipeline),
		Version:             version,
		CacheDir:            flags.CacheDir,
		Cosign:              flags.Cosign,
		AllowUnpinnedCosign: flags.AllowUnpinnedCosign,
		PackerEnv:           packerEnvironment(flags.CacheDir),
	}
	verifiesBuilder, err := builder.needsCosign()
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := imageCommandPreflight(ctx, flags, verifiesBuilder); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	// Nothing is created before the prerequisites are there.
	if err := workdir.Create(flags.CacheDir); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	pipelineRoot := checkoutDir
	if pipelineRoot == "" {
		pipelineRoot, err = pipeline.Materialize(teesta.Pipeline, flags.CacheDir)
		if err == nil {
			pipelineRoot, err = filepath.Abs(pipelineRoot)
		}
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "materialize pipeline: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
	}
	targetDir = pipelineAbsolutePath(pipelineRoot, targetDir)
	builder.PipelineRoot, builder.TargetDir = pipelineRoot, targetDir
	if prepare {
		builder.PackerPath, err = selectPacker(ctx, flags)
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 1
		}
		selection, code := prepareBuilder(ctx, builder, stdout, stderr)
		if code != 0 {
			return code
		}
		// The reference is the last line of standard output, for a script
		// that takes it from there.
		if _, err := fmt.Fprintf(stdout, "Builder image: %s\n", selection.Image); err != nil {
			return 1
		}
		if _, err := fmt.Fprintf(stderr, "No payload: prepared the builder image only. Name a directory or a binary after the target to build an image, as in `teesta build %s ./app`\n", target.Name); err != nil {
			return 1
		}
		return 0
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
		TargetDir:      target.Dir,
		Extensions:     pipeline.ExtensionMounts(extensions),
		Privileged:     flags.Privileged,
		Devices:        flags.Devices,
		Output:         flags.Output,
		OutputUID:      strconv.Itoa(os.Getuid()),
		OutputGID:      strconv.Itoa(os.Getgid()),
	}
	// The kind of a payload follows from what it is, unless the caller names it.
	if options.PayloadSet && options.Payload != "" && !options.PayloadKindSet {
		kind, err := pipeline.DetectPayloadKind(options.Payload)
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
		options.PayloadKind = kind
	}
	if flags.PayloadBundle != "" && !flags.VerifyPayload {
		if _, err := fmt.Fprintln(stderr, "--payload-bundle requires --verify-payload"); err != nil {
			return 1
		}
		return 2
	}
	if (flags.PayloadSigstoreInstance != "" || flags.PayloadTrustedRoot != "") && !flags.VerifyPayload {
		if _, err := fmt.Fprintln(stderr, "--payload-sigstore-instance and --payload-trusted-root require --verify-payload"); err != nil {
			return 1
		}
		return 2
	}
	if flags.AllowUnpinnedCosign && !flags.Sign && !flags.VerifyPayload {
		if _, err := fmt.Fprintln(stderr, "--allow-unpinned-cosign requires --sign or --verify-payload"); err != nil {
			return 1
		}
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
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
	} else if flags.SigstoreInstance != "" || flags.TrustedRoot != "" || flags.SigningConfig != "" {
		if _, err := fmt.Fprintln(stderr, "--sigstore-instance, --trusted-root and --signing-config require --sign or --verify-payload"); err != nil {
			return 1
		}
		return 2
	}
	payloadInstance := instance
	if flags.VerifyPayload && (flags.PayloadSigstoreInstance != "" || flags.PayloadTrustedRoot != "") {
		payloadInstance, err = signing.ResolveInstance(flags.PayloadSigstoreInstance, "", flags.PayloadTrustedRoot, "")
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
	}
	cosignPath, provenanceCosignVersion := "", ""
	if flags.Sign || flags.VerifyPayload {
		cosignPath, provenanceCosignVersion, err = selectCosign(ctx, flags.Cosign, flags.AllowUnpinnedCosign)
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 1
		}
		if flags.AllowUnpinnedCosign {
			if _, err := fmt.Fprintf(stderr, "Warning: using unpinned cosign version %s from %s\n", provenanceCosignVersion, cosignPath); err != nil {
				return 1
			}
		}
		if flags.ExperimentalPQC {
			if err := warnExperimentalPQC(stderr, signing.ExperimentalPQCFlag); err != nil {
				return 1
			}
		}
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
		if kind == "dir" && originalPayload != "" {
			if flags.PayloadBundle != "" {
				if _, writeErr := fmt.Fprintln(stderr, "--payload-bundle cannot be used with a directory payload; each signed file needs its adjacent .sigstore.json bundle"); writeErr != nil {
					return 1
				}
				return 2
			}
			if options.PayloadRef == "" {
				options.PayloadRef = filepath.Base(originalPayload)
			}
			snapshot, cleanupSnapshot, err := snapshotPayloadDirectory(originalPayload, flags.CacheDir)
			if err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "snapshot directory payload: %v\n", err); writeErr != nil {
					return 1
				}
				return 2
			}
			defer cleanupSnapshot()
			options.Payload = snapshot
			options.PayloadSet = true
			var code int
			payloadVerification, code = verifyPayload(ctx, flags, target, options, payloadInstance, cosignPath, stdout, stderr)
			if code != 0 {
				return code
			}
		} else if kind == "binary" && originalPayload != "" {
			options.Payload = originalPayload
			options.PayloadSet = true
			if flags.PayloadBundle == "" {
				flags.PayloadBundle = originalPayload + signing.BlobBundleSuffix
			}
			snapshot, cleanupSnapshot, err := snapshotPayload(originalPayload, flags.CacheDir)
			if err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "snapshot binary payload: %v\n", err); writeErr != nil {
					return 1
				}
				return 2
			}
			defer cleanupSnapshot()
			options.Payload = snapshot
			options.PayloadSet = true
			if options.PayloadRef == "" {
				options.PayloadRef = filepath.Base(originalPayload)
			}
			var code int
			payloadVerification, code = verifyPayload(ctx, flags, target, options, payloadInstance, cosignPath, stdout, stderr)
			if code != 0 {
				return code
			}
		} else {
			_, code := verifyPayload(ctx, flags, target, options, payloadInstance, cosignPath, stdout, stderr)
			return code
		}
	}
	packerPath, err := selectPacker(ctx, flags)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	packerEnv := builder.PackerEnv
	builder.PackerPath = packerPath
	selection, code := prepareBuilder(ctx, builder, stdout, stderr)
	if code != 0 {
		return code
	}
	if _, err := fmt.Fprintf(stdout, "Builder image: %s\n", selection.Image); err != nil {
		return 1
	}
	options.BuilderImage = selection.Image
	options.BuilderImageRef, options.BuilderImageDigest = selection.Reference, selection.Digest
	options.BuilderBaseRef, options.BuilderBaseDigest = selection.BaseRef, selection.BaseDigest
	outputDir := filepath.Join(options.Output, target.Name)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "create output directory: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	if err := removeStaleBuildFiles(outputDir); err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "remove previous signing files: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	buildArgs := pipeline.BuildArgs(pipelineRoot, target, options)
	buildStarted := time.Now().UTC()
	if code := execute(ctx, packerPath, buildArgs, packerEnv, stdout, stderr); code != 0 {
		return code
	}
	if payloadVerification != nil {
		for _, component := range payloadVerification.Components {
			destination := filepath.Join(outputDir, filepath.FromSlash(component.Bundle))
			if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "create payload bundle directory: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
			if err := copyFileAtomically(component.SourceBundle, destination, 0644); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "copy verified payload bundle: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
			if err := signing.AddFileToChecksums(outputDir, filepath.ToSlash(filepath.FromSlash(component.Bundle))); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "add verified payload bundle to SHA256SUMS: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
		}
	}
	if flags.Checksums == "sha384" {
		if err := prepareSHA384ChecksumList(outputDir); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "create SHA384SUMS: %v\n", err); writeErr != nil {
				return 1
			}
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
		if _, writeErr := fmt.Fprintf(stderr, "create build provenance: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	if _, err := fmt.Fprintf(stdout, "Wrote build provenance -> %s\n", filepath.Join(outputDir, provenance.StatementFilename)); err != nil {
		return 1
	}
	if flags.Sign {
		checksumsPath := filepath.Join(outputDir, "SHA256SUMS")
		bundlePath := filepath.Join(outputDir, signing.BundleFilename)
		if code := runCosign(ctx, cosignPath, flags.CacheDir, instance, pqcArgs(signing.BuildSignArgs(checksumsPath, bundlePath, flags.IdentityToken, flags.SigningAlgorithm, instance), flags.ExperimentalPQC, signing.ExperimentalPQCFlag), stdout, stderr); code != 0 {
			return code
		}
		if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Signed SHA256SUMS -> %s%s", filepath.Join(outputDir, signing.BundleFilename), instanceSuffix(instance)))); err != nil {
			return 1
		}
		if flags.Checksums == "sha384" {
			sha384Path := filepath.Join(outputDir, signing.SHA384SumsFilename)
			sha384BundlePath := filepath.Join(outputDir, signing.SHA384BundleFilename)
			if code := runCosign(ctx, cosignPath, flags.CacheDir, instance, pqcArgs(signing.BuildSignArgs(sha384Path, sha384BundlePath, flags.IdentityToken, flags.SigningAlgorithm, instance), flags.ExperimentalPQC, signing.ExperimentalPQCFlag), stdout, stderr); code != 0 {
				return code
			}
			if _, err := fmt.Fprintf(stdout, "Signed SHA384SUMS -> %s%s\n", sha384BundlePath, instanceSuffix(instance)); err != nil {
				return 1
			}
		}
		attestationPath := filepath.Join(outputDir, provenance.BundleFilename)
		attestArgs := pqcArgs(signing.BuildAttestArgs(checksumsPath, filepath.Join(outputDir, provenance.StatementFilename), attestationPath, flags.IdentityToken, instance), flags.ExperimentalPQC, signing.ExperimentalPQCFlag)
		if code := runCosign(ctx, cosignPath, flags.CacheDir, instance, attestArgs, stdout, stderr); code != 0 {
			return code
		}
		if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Attested build provenance -> %s%s", attestationPath, instanceSuffix(instance)))); err != nil {
			return 1
		}
	}
	return 0
}

var safeTargetName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func runSignVerify(command string, args []string, stdout, stderr io.Writer) int {
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	output := "output"
	cosign := ""
	identityToken := ""
	signingAlgorithm := ""
	signingAlgorithmSet := false
	allowUnpinnedCosign := false
	experimentalPQC := false
	experimentalPQCOnly := false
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
	payloadSigstoreInstance := ""
	payloadTrustedRoot := ""
	checksums := ""
	resultPath := ""
	bundlePath := ""
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&output, "output", output, "output directory")
	flags.StringVar(&cosign, "cosign", "", "use this cosign executable")
	flags.StringVar(&identityToken, "identity-token", "", "OIDC identity token for cosign blob signing")
	flags.StringVar(&bundlePath, "bundle", "", "cosign bundle output or input for one file or image")
	flags.BoolVar(&allowUnpinnedCosign, "allow-unpinned-cosign", false, "allow --cosign PATH to be any cosign, not only a 3.x release")
	if command == "sign" {
		flags.StringVar(&signingAlgorithm, "signing-algorithm", "", "cosign signing algorithm for the checksum signatures (defaults to cosign's)")
		flags.StringVar(&checksums, "checksums", "", "write and sign SHA-384 checksums in addition to SHA256SUMS")
		flags.BoolVar(&experimentalPQC, "experimental-pqc", false, "pass --experimental-pqc to cosign when signing; requires an unpinned cosign")
	}
	flags.StringVar(&certificateIdentity, "certificate-identity", "", "required signing certificate identity")
	flags.StringVar(&certificateIdentityRegexp, "certificate-identity-regexp", "", "regular expression for the required signing certificate identity")
	flags.StringVar(&oidcIssuer, "certificate-oidc-issuer", "", "required OIDC issuer for the signing certificate")
	flags.StringVar(&oidcIssuerRegexp, "certificate-oidc-issuer-regexp", "", "regular expression for the required OIDC issuer")
	if command == "verify" {
		flags.StringVar(&checksums, "checksums", "", "require SHA384SUMS and its cosign bundle")
		flags.BoolVar(&experimentalPQCOnly, "experimental-pqc-only", false, "pass --experimental-pqc-only to cosign for the signatures of the output; requires an unpinned cosign")
		flags.StringVar(&payloadPath, "payload", "", "payload binary to verify again after validating the build provenance")
		flags.StringVar(&payloadIdentity, "payload-certificate-identity", "", "required signer identity for the payload signature")
		flags.StringVar(&payloadIdentityRegexp, "payload-certificate-identity-regexp", "", "regular expression for the required payload signer identity")
		flags.StringVar(&payloadIssuer, "payload-certificate-oidc-issuer", "", "required OIDC issuer for the payload signature")
		flags.StringVar(&payloadIssuerRegexp, "payload-certificate-oidc-issuer-regexp", "", "regular expression for the required payload OIDC issuer")
		flags.StringVar(&payloadSigstoreInstance, "payload-sigstore-instance", "", "Sigstore instance for payload verification; defaults to the output instance")
		flags.StringVar(&payloadTrustedRoot, "payload-trusted-root", "", "trusted root file for a private payload Sigstore instance")
		flags.StringVar(&resultPath, "result", "", "write the build verdict to this file as JSON")
	}
	registerSigstoreFlags(flags, &sigstoreInstance, &trustedRoot, &signingConfig, command == "sign")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	positional = append(positional, flags.Args()...)
	if command == "sign" {
		flags.Visit(func(item *flag.Flag) {
			if item.Name == "signing-algorithm" {
				signingAlgorithmSet = true
			}
		})
		if signingAlgorithmSet {
			if err := signing.ValidateSigningAlgorithm(signingAlgorithm); err != nil {
				if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
					return 1
				}
				return 2
			}
		}
	}
	if checksums != "" && checksums != "sha384" {
		if _, err := fmt.Fprintf(stderr, "unsupported checksum list %q; supported value is sha384\n", checksums); err != nil {
			return 1
		}
		return 2
	}
	if allowUnpinnedCosign && cosign == "" {
		if _, err := fmt.Fprintln(stderr, "--allow-unpinned-cosign requires --cosign PATH"); err != nil {
			return 1
		}
		return 2
	}
	if experimentalPQC || experimentalPQCOnly {
		name := signing.ExperimentalPQCFlag
		if experimentalPQCOnly {
			name = signing.ExperimentalPQCOnlyFlag
		}
		if message := checkExperimentalPQC(name, true, allowUnpinnedCosign, signingAlgorithmSet); message != "" {
			if _, err := fmt.Fprintln(stderr, message); err != nil {
				return 1
			}
			return 2
		}
	}
	if command == "verify" && (payloadSigstoreInstance != "" || payloadTrustedRoot != "") && payloadPath == "" {
		if _, err := fmt.Fprintln(stderr, "--payload-sigstore-instance and --payload-trusted-root require --payload FILE"); err != nil {
			return 1
		}
		return 2
	}
	if len(positional) == 0 {
		if _, err := fmt.Fprintf(stderr, "%s requires at least one target, output directory, file or image reference\n", command); err != nil {
			return 1
		}
		return 2
	}
	inputs := make([]signing.Input, 0, len(positional))
	buildOutputCount := 0
	for _, argument := range positional {
		input, err := signing.ClassifyInput(argument)
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
		if input.Kind == signing.InputBuildOutput {
			buildOutputCount++
		}
		inputs = append(inputs, input)
	}
	if buildOutputCount > 0 && (buildOutputCount != 1 || len(inputs) != 1) {
		if _, err := fmt.Fprintln(stderr, "build outputs must be signed or verified one at a time"); err != nil {
			return 1
		}
		return 2
	}
	if buildOutputCount > 0 && bundlePath != "" {
		if _, err := fmt.Fprintln(stderr, "--bundle applies to a file or image signature, not a build output"); err != nil {
			return 1
		}
		return 2
	}
	if bundlePath != "" && len(inputs) != 1 {
		if _, err := fmt.Fprintln(stderr, "--bundle can be used with one file or image reference at a time"); err != nil {
			return 1
		}
		return 2
	}
	if buildOutputCount == 0 {
		if checksums != "" || payloadPath != "" || payloadIdentity != "" || payloadIdentityRegexp != "" || payloadIssuer != "" || payloadIssuerRegexp != "" || payloadSigstoreInstance != "" || payloadTrustedRoot != "" || resultPath != "" {
			if _, err := fmt.Fprintln(stderr, "build-output options such as --checksums, --payload and --result require one build output"); err != nil {
				return 1
			}
			return 2
		}
		for _, input := range inputs {
			if command == "sign" && input.Kind == signing.InputImage && input.Tagged {
				if _, err := fmt.Fprintln(stderr, "teesta sign requires an image digest; use NAME@sha256:DIGEST"); err != nil {
					return 1
				}
				return 2
			}
			if command == "sign" && signingAlgorithmSet && input.Kind == signing.InputImage {
				if _, err := fmt.Fprintln(stderr, "--signing-algorithm applies to file signatures, not container images"); err != nil {
					return 1
				}
				return 2
			}
			if command == "verify" && bundlePath != "" && input.Kind == signing.InputImage {
				if _, err := fmt.Fprintln(stderr, "cosign verify reads an image signature from the registry and does not accept --bundle"); err != nil {
					return 1
				}
				return 2
			}
		}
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
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 2
	}
	payloadInstance := instance
	if command == "verify" && payloadPath != "" && (payloadSigstoreInstance != "" || payloadTrustedRoot != "") {
		payloadInstance, err = signing.ResolveInstance(payloadSigstoreInstance, "", payloadTrustedRoot, "")
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
	}
	if command == "verify" {
		if _, err := signing.BuildVerifyArgs("SHA256SUMS", signing.BundleFilename, identity, instance); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "verify requires a certificate identity and OIDC issuer: %v\n", err); writeErr != nil {
				return 1
			}
			return 2
		}
		payloadIdentityPolicy := signing.CertificateIdentity{
			Identity: payloadIdentity, IdentityRegexp: payloadIdentityRegexp,
			OIDCIssuer: payloadIssuer, OIDCIssuerRegexp: payloadIssuerRegexp,
		}
		if payloadIdentity != "" || payloadIdentityRegexp != "" || payloadIssuer != "" || payloadIssuerRegexp != "" {
			if _, err := signing.BuildVerifyArgs("payload", provenance.PayloadBundle, payloadIdentityPolicy, payloadInstance); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "payload verification options are incomplete: %v\n", err); writeErr != nil {
					return 1
				}
				return 2
			}
		}
	}
	var dir, checksumsPath, outputBundlePath, statementPath, attestationPath string
	if buildOutputCount > 0 {
		dir, err = resolveArtifactOutputDir(output, positional[0])
		if err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 2
		}
		checksumsPath = filepath.Join(dir, "SHA256SUMS")
		outputBundlePath = filepath.Join(dir, signing.BundleFilename)
		statementPath = filepath.Join(dir, provenance.StatementFilename)
		attestationPath = filepath.Join(dir, provenance.BundleFilename)
	}
	cacheDir, err := workdir.Locate()
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := hosttools.CheckRequirements(ctx, cosignRequirement(cosign, allowUnpinnedCosign)); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	if buildOutputCount > 0 && command == "verify" {
		if _, err := os.Stat(outputBundlePath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "read cosign bundle: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if _, err := os.Stat(checksumsPath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "read SHA256SUMS: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if _, err := os.Stat(statementPath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "read provenance statement: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if _, err := os.Stat(attestationPath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "read provenance cosign bundle: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
	}
	cosignPath, actualCosignVersion, err := selectCosign(ctx, cosign, allowUnpinnedCosign)
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	if allowUnpinnedCosign {
		if _, err := fmt.Fprintf(stderr, "Warning: using unpinned cosign version %s from %s\n", actualCosignVersion, cosignPath); err != nil {
			return 1
		}
	}
	if experimentalPQC {
		if err := warnExperimentalPQC(stderr, signing.ExperimentalPQCFlag); err != nil {
			return 1
		}
	}
	if experimentalPQCOnly {
		if err := warnExperimentalPQC(stderr, signing.ExperimentalPQCOnlyFlag); err != nil {
			return 1
		}
	}
	if buildOutputCount == 0 {
		return runArtifactSignVerify(ctx, command, inputs, bundlePath, identityToken, signingAlgorithm, identity, instance, cacheDir, cosignPath, experimentalPQC, experimentalPQCOnly, stdout, stderr)
	}
	if command == "sign" {
		if err := signing.VerifyChecksums(dir); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "validate output checksums before signing: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if _, err := os.Stat(statementPath); err == nil {
			statement, readErr := provenance.ReadStatement(statementPath)
			if readErr != nil {
				if _, writeErr := fmt.Fprintf(stderr, "read existing provenance: %v\n", readErr); writeErr != nil {
					return 1
				}
				return 1
			}
			if _, validateErr := provenance.Validate(dir, statement, statement); validateErr != nil {
				if _, writeErr := fmt.Fprintf(stderr, "validate existing provenance before signing: %v\n", validateErr); writeErr != nil {
					return 1
				}
				return 1
			}
			settingNames, settingsDigest, summaryErr := provenance.SettingsSummaryFromStatement(statement)
			if summaryErr != nil {
				if _, writeErr := fmt.Fprintf(stderr, "read build settings summary: %v\n", summaryErr); writeErr != nil {
					return 1
				}
				return 1
			}
			payloadRecord, recordErr := provenance.PayloadRecord(statement)
			if recordErr != nil {
				if _, writeErr := fmt.Fprintf(stderr, "read payload verification record: %v\n", recordErr); writeErr != nil {
					return 1
				}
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
			if checksums == "sha384" {
				if err := prepareSHA384ChecksumList(dir); err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "create SHA384SUMS: %v\n", err); writeErr != nil {
						return 1
					}
					return 1
				}
			}
			if _, err := provenance.Create(dir, provenance.Options{
				TeestaVersion:  buildVersion,
				CosignVersion:  actualCosignVersion,
				SettingNames:   settingNames,
				SettingsDigest: settingsDigest,
				StartedOn:      buildStarted,
				Payload:        payloadRecord,
			}); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "refresh build provenance before signing: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
		} else if !os.IsNotExist(err) {
			if _, writeErr := fmt.Fprintf(stderr, "inspect existing provenance: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		} else {
			if checksums == "sha384" {
				if err := prepareSHA384ChecksumList(dir); err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "create SHA384SUMS: %v\n", err); writeErr != nil {
						return 1
					}
					return 1
				}
			}
			if _, err := provenance.Create(dir, provenance.Options{TeestaVersion: version, CosignVersion: actualCosignVersion}); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "create build provenance: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
		}
		if err := removeFileIfExists(outputBundlePath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "remove previous checksum signature: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if err := removeFileIfExists(attestationPath); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "remove previous provenance signature: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if code := runCosign(ctx, cosignPath, cacheDir, instance, pqcArgs(signing.BuildSignArgs(checksumsPath, outputBundlePath, identityToken, signingAlgorithm, instance), experimentalPQC, signing.ExperimentalPQCFlag), stdout, stderr); code != 0 {
			return code
		}
		if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Signed SHA256SUMS -> %s%s", filepath.Join(dir, signing.BundleFilename), instanceSuffix(instance)))); err != nil {
			return 1
		}
		if fileExists(filepath.Join(dir, signing.SHA384SumsFilename)) {
			sha384Path := filepath.Join(dir, signing.SHA384SumsFilename)
			sha384BundlePath := filepath.Join(dir, signing.SHA384BundleFilename)
			if err := removeFileIfExists(sha384BundlePath); err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "remove previous SHA384SUMS signature: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
			if code := runCosign(ctx, cosignPath, cacheDir, instance, pqcArgs(signing.BuildSignArgs(sha384Path, sha384BundlePath, identityToken, signingAlgorithm, instance), experimentalPQC, signing.ExperimentalPQCFlag), stdout, stderr); code != 0 {
				return code
			}
			if _, err := fmt.Fprintf(stdout, "Signed SHA384SUMS -> %s%s\n", sha384BundlePath, instanceSuffix(instance)); err != nil {
				return 1
			}
		} else if err := removeFileIfExists(filepath.Join(dir, signing.SHA384BundleFilename)); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "remove orphaned SHA384SUMS signature: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		attestArgs := pqcArgs(signing.BuildAttestArgs(checksumsPath, statementPath, attestationPath, identityToken, instance), experimentalPQC, signing.ExperimentalPQCFlag)
		if code := runCosign(ctx, cosignPath, cacheDir, instance, attestArgs, stdout, stderr); code != 0 {
			return code
		}
		if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Attested build provenance -> %s%s", attestationPath, instanceSuffix(instance)))); err != nil {
			return 1
		}
		return 0
	}
	if _, err := os.Stat(outputBundlePath); err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read cosign bundle: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	verifyArgs, err := signing.BuildVerifyArgs(checksumsPath, outputBundlePath, identity, instance)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "configure cosign verification: %v\n", err); writeErr != nil {
			return 1
		}
		return 2
	}
	if experimentalPQCOnly {
		verifyArgs = signing.ForExperimentalPQCOnly(verifyArgs)
	}
	if code := runCosign(ctx, cosignPath, cacheDir, instance, verifyArgs, stdout, stderr); code != 0 {
		return code
	}
	if err := signing.VerifyChecksums(dir); err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "verify output checksums: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	sha384Path := filepath.Join(dir, signing.SHA384SumsFilename)
	sha384BundlePath := filepath.Join(dir, signing.SHA384BundleFilename)
	hasSHA384 := fileExists(sha384Path)
	if checksums == "sha384" && !hasSHA384 {
		if _, err := fmt.Fprintln(stderr, "SHA384SUMS is required but missing"); err != nil {
			return 1
		}
		return 1
	}
	if hasSHA384 {
		if err := signing.VerifySHA384Checksums(dir, checksums == "sha384"); err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "verify SHA384SUMS: %v\n", err); writeErr != nil {
				return 1
			}
			return 1
		}
		if !fileExists(sha384BundlePath) {
			if _, err := fmt.Fprintln(stderr, "SHA384SUMS.sigstore.json is required when SHA384SUMS is present"); err != nil {
				return 1
			}
			return 1
		}
		sha384VerifyArgs, err := signing.BuildVerifyArgs(sha384Path, sha384BundlePath, identity, instance)
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "configure SHA384SUMS verification: %v\n", err); writeErr != nil {
				return 1
			}
			return 2
		}
		if experimentalPQCOnly {
			sha384VerifyArgs = signing.ForExperimentalPQCOnly(sha384VerifyArgs)
		}
		if code := runCosign(ctx, cosignPath, cacheDir, instance, sha384VerifyArgs, stdout, stderr); code != 0 {
			return code
		}
	} else if fileExists(sha384BundlePath) {
		if _, err := fmt.Fprintln(stderr, "SHA384SUMS.sigstore.json exists without SHA384SUMS"); err != nil {
			return 1
		}
		return 1
	}
	attestArgs, err := signing.BuildVerifyAttestationArgs(checksumsPath, attestationPath, identity, instance)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "configure provenance verification: %v\n", err); writeErr != nil {
			return 1
		}
		return 2
	}
	if experimentalPQCOnly {
		attestArgs = signing.ForExperimentalPQCOnly(attestArgs)
	}
	if code := runCosign(ctx, cosignPath, cacheDir, instance, attestArgs, stdout, stderr); code != 0 {
		return code
	}
	statement, err := provenance.ReadStatement(statementPath)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read provenance statement: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	signedStatement, err := provenance.ReadBundleStatement(attestationPath)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read signed provenance: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	payloadRecord, err := provenance.Validate(dir, statement, signedStatement)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "verify build provenance chain: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	if payloadPath != "" && payloadRecord == nil {
		if _, err := fmt.Fprintln(stderr, "--payload was provided, but the signed provenance has no verified payload record"); err != nil {
			return 1
		}
		return 2
	}
	if payloadRecord != nil {
		if payloadPath == "" {
			if _, err := fmt.Fprintf(stdout, "Payload signature was verified during the build against %s; payload bytes were not re-verified (pass --payload FILE to verify them again)\n", payloadRecord.Instance); err != nil {
				return 1
			}
		} else {
			if payloadRecord.Instance != payloadInstance.Name {
				if _, writeErr := fmt.Fprintf(stderr, "payload was verified against %s, but --payload-sigstore-instance selected %s\n", payloadRecord.Instance, payloadInstance.Name); writeErr != nil {
					return 1
				}
				return 1
			}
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
			payloadDigest, err := payloadPathDigest(payloadPath)
			if err != nil {
				if _, writeErr := fmt.Fprintf(stderr, "read payload for verification: %v\n", err); writeErr != nil {
					return 1
				}
				return 1
			}
			if "sha256:"+payloadDigest != payloadRecord.PayloadDigest {
				if _, err := fmt.Fprintln(stderr, "payload digest does not match the build provenance"); err != nil {
					return 1
				}
				return 1
			}
			if len(payloadRecord.Components) > 0 {
				payloadInfo, err := os.Stat(payloadPath)
				if err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "inspect payload for component verification: %v\n", err); writeErr != nil {
						return 1
					}
					return 1
				}
				if !payloadInfo.IsDir() && len(payloadRecord.Components) != 1 {
					if _, err := fmt.Fprintln(stderr, "--payload must be a directory for a build with multiple verified payload components"); err != nil {
						return 1
					}
					return 1
				}
				for _, component := range payloadRecord.Components {
					componentPath := payloadPath
					if payloadInfo.IsDir() {
						componentPath = filepath.Join(payloadPath, filepath.FromSlash(component.Path))
					}
					componentDigest, err := sha256File(componentPath)
					if err != nil {
						if _, writeErr := fmt.Fprintf(stderr, "read payload component %q: %v\n", component.Path, err); writeErr != nil {
							return 1
						}
						return 1
					}
					if "sha256:"+componentDigest != component.Digest {
						if _, err := fmt.Fprintf(stderr, "payload component %q digest does not match the build provenance\n", component.Path); err != nil {
							return 1
						}
						return 1
					}
					componentPolicy := signing.CertificateIdentity{
						Identity: component.RequiredIdentity, IdentityRegexp: component.RequiredIdentityRegexp,
						OIDCIssuer: component.RequiredOIDCIssuer, OIDCIssuerRegexp: component.RequiredOIDCIssuerRegexp,
					}
					if componentPolicy.Identity == "" && componentPolicy.IdentityRegexp == "" {
						componentPolicy = payloadPolicy
					}
					if payloadIdentity != "" || payloadIdentityRegexp != "" || payloadIssuer != "" || payloadIssuerRegexp != "" {
						componentPolicy = suppliedPolicy
					}
					payloadBundlePath := filepath.Join(dir, filepath.FromSlash(component.Bundle))
					payloadArgs, err := signing.BuildVerifyArgs(componentPath, payloadBundlePath, componentPolicy, payloadInstance)
					if err != nil {
						if _, writeErr := fmt.Fprintf(stderr, "configure payload component verification for %q: %v\n", component.Path, err); writeErr != nil {
							return 1
						}
						return 1
					}
					if code := runCosign(ctx, cosignPath, cacheDir, payloadInstance, payloadArgs, stdout, stderr); code != 0 {
						return code
					}
				}
			} else {
				payloadBundlePath := filepath.Join(dir, payloadRecord.Bundle)
				payloadArgs, err := signing.BuildVerifyArgs(payloadPath, payloadBundlePath, payloadPolicy, payloadInstance)
				if err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "configure payload verification: %v\n", err); writeErr != nil {
						return 1
					}
					return 1
				}
				if code := runCosign(ctx, cosignPath, cacheDir, payloadInstance, payloadArgs, stdout, stderr); code != 0 {
					return code
				}
			}
			if _, err := fmt.Fprintln(stdout, "Verified payload signature and digest"); err != nil {
				return 1
			}
		}
	}
	buildFacts, err := collectBuildFacts(dir, cacheDir, instance, payloadInstance, payloadRecord, payloadPath != "", hasSHA384)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read verified build facts: %v\n", err); writeErr != nil {
			return 1
		}
		return 1
	}
	if err := writeBuildFacts(stdout, buildFacts); err != nil {
		return 1
	}
	if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Verified %s with cosign%s", dir, instanceSuffix(instance)))); err != nil {
		return 1
	}
	if resultPath != "" {
		verdict := signing.NewBuildVerdict(filepath.Base(dir), buildFacts)
		if err := verdict.Write(resultPath); err != nil {
			if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
				return 1
			}
			return 1
		}
		if _, err := fmt.Fprintf(stdout, "build: %s\n", verdict.Result); err != nil {
			return 1
		}
	}
	return 0
}

func collectBuildFacts(dir, cacheDir string, instance, payloadInstance signing.Instance, payloadRecord *provenance.PayloadVerification, includePayload, includeSHA384 bool) (signing.BuildFacts, error) {
	facts := signing.BuildFacts{ChecksumLists: []signing.ChecksumListFacts{}, Bundles: []signing.VerifiedBundleFacts{}}
	for _, item := range []struct {
		name, algorithm string
		include         bool
	}{
		{name: signing.SHA256SumsFilename, algorithm: "SHA-256", include: true},
		{name: signing.SHA384SumsFilename, algorithm: "SHA-384", include: includeSHA384},
	} {
		if !item.include {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, item.name))
		if err != nil {
			return signing.BuildFacts{}, fmt.Errorf("read %s: %w", item.name, err)
		}
		entries := 0
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if strings.TrimSpace(line) != "" {
				entries++
			}
		}
		facts.ChecksumLists = append(facts.ChecksumLists, signing.ChecksumListFacts{Name: item.name, Algorithm: item.algorithm, Entries: entries})
	}
	addBundle := func(name string, selected signing.Instance) {
		bundlePath := filepath.Join(dir, name)
		bundleFacts, err := signing.InspectBundle(bundlePath)
		if err != nil {
			bundleFacts = signing.BundleFacts{Bundle: name, ContentKind: "unknown", Format: signing.BundleFormatNotReadable, LogIDs: []string{}, Notices: []string{err.Error()}}
		}
		verified := signing.VerifiedBundleFacts{Status: signing.StatusPass, Bundle: bundleFacts}
		rootPath := selected.TrustedRoot
		if rootPath == "" {
			rootPath = signing.FindTrustedRootFor(selected.CacheDir(cacheDir), bundleFacts.LogIDs)
		}
		if rootPath == "" {
			verified.Bundle.Notices = append(verified.Bundle.Notices, "trusted-root public-key algorithms were not determined from a readable cached root")
		} else {
			rootFacts, rootErr := signing.InspectTrustedRoot(rootPath, bundleFacts.LogIDs)
			if rootErr != nil {
				verified.Bundle.Notices = append(verified.Bundle.Notices, "trusted-root public-key algorithms were not determined: "+rootErr.Error())
			} else {
				verified.TrustedRoot = &rootFacts
			}
		}
		facts.Bundles = append(facts.Bundles, verified)
	}
	addBundle(signing.BundleFilename, instance)
	addBundle(provenance.BundleFilename, instance)
	if includeSHA384 {
		addBundle(signing.SHA384BundleFilename, instance)
	}
	if includePayload && payloadRecord != nil {
		addBundle(payloadRecord.Bundle, payloadInstance)
	}
	return facts, nil
}

func writeBuildFacts(w io.Writer, facts signing.BuildFacts) error {
	for _, list := range facts.ChecksumLists {
		if _, err := fmt.Fprintf(w, "checksum-list %s: %s, %d files verified\n", list.Name, list.Algorithm, list.Entries); err != nil {
			return err
		}
	}
	for _, item := range facts.Bundles {
		bundle := item.Bundle
		if _, err := fmt.Fprintf(w, "build bundle %s: %s; media-type=%q content=%s digest=%s transparency-entries=%d timestamps=%d format=%s\n", bundle.Bundle, item.Status, bundle.MediaType, bundle.ContentKind, emptyFact(bundle.DigestAlgorithm), bundle.TransparencyEntries, bundle.TimestampCount, bundle.Format); err != nil {
			return err
		}
		if bundle.Certificate != nil {
			if _, err := fmt.Fprintf(w, "build certificate %s: identity=%q public key %s %s; certificate signature %s\n", bundle.Bundle, bundle.Certificate.Identity, emptyFact(bundle.Certificate.PublicKeyAlgorithm), emptyFact(bundle.Certificate.PublicKeyDetails), emptyFact(bundle.Certificate.SignatureAlgorithm)); err != nil {
				return err
			}
		}
		if item.TrustedRoot != nil {
			for _, key := range item.TrustedRoot.Keys {
				if _, err := fmt.Fprintf(w, "trusted-root %s %s: public key %s %s; signature %s; matches-log=%t\n", key.Purpose, emptyFact(key.ID), emptyFact(key.PublicKeyAlgorithm), emptyFact(key.PublicKeyDetails), emptyFact(key.SignatureAlgorithm), key.MatchesLog); err != nil {
					return err
				}
			}
		}
		for _, notice := range bundle.Notices {
			if _, err := fmt.Fprintf(w, "bundle notice %s: %s\n", bundle.Bundle, notice); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkExperimentalPQC returns why an experimental post-quantum option of
// cosign cannot be passed through, or an empty string when it can. The pinned
// cosign release does not have these options.
func checkExperimentalPQC(name string, signs, allowUnpinnedCosign, signingAlgorithmSet bool) string {
	if !signs {
		return name + " requires --sign"
	}
	if !allowUnpinnedCosign {
		return name + " requires --cosign PATH with --allow-unpinned-cosign: the pinned cosign release has no post-quantum support"
	}
	if signingAlgorithmSet {
		return name + " cannot be combined with --signing-algorithm"
	}
	return ""
}

// pqcArgs adds an experimental post-quantum option to cosign arguments when
// the caller asked for it.
func pqcArgs(args []string, enabled bool, flag string) []string {
	if !enabled {
		return args
	}
	return signing.WithCosignFlag(args, flag)
}

func warnExperimentalPQC(stderr io.Writer, flag string) error {
	_, err := fmt.Fprintf(stderr, "Warning: %s is passed to cosign. Its post-quantum support and bundle format are experimental and may change; TEESTA reads only the media type, signed statement and log origin of such a bundle\n", flag)
	return err
}

func emptyFact(value string) string {
	if value == "" {
		return "not-determined"
	}
	return value
}

func prepareSHA384ChecksumList(dir string) error {
	if err := signing.WriteSHA384Checksums(dir); err != nil {
		return err
	}
	return signing.AddFileToChecksums(dir, signing.SHA384SumsFilename)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func verifyPayload(ctx context.Context, flags commandFlags, target pipeline.Target, options pipeline.BuildOptions, instance signing.Instance, cosignPath string, stdout, stderr io.Writer) (*provenance.PayloadVerification, int) {
	kind := target.PayloadKind
	if options.PayloadKindSet || options.PayloadKind != "" {
		kind = options.PayloadKind
	}
	if kind == "dir" {
		payload := options.Payload
		if payload == "" {
			payload = target.PayloadSource
		}
		if payload == "" {
			if _, err := fmt.Fprintln(stderr, "--verify-payload requires --payload or a target with payload_source"); err != nil {
				return nil, 1
			}
			return nil, 2
		}
		return verifyPayloadDirectory(ctx, flags, payload, instance, cosignPath, stdout, stderr)
	}
	if kind != "binary" {
		if _, writeErr := fmt.Fprintf(stderr, "--verify-payload requires a binary payload, got %q\n", kind); writeErr != nil {
			return nil, 1
		}
		return nil, 2
	}
	payload := options.Payload
	if payload == "" {
		payload = target.PayloadSource
	}
	if payload == "" {
		if _, err := fmt.Fprintln(stderr, "--verify-payload requires --payload or a target with payload_source"); err != nil {
			return nil, 1
		}
		return nil, 2
	}
	info, err := os.Stat(payload)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "inspect binary payload %q: %v\n", payload, err); writeErr != nil {
			return nil, 1
		}
		return nil, 2
	}
	if !info.Mode().IsRegular() {
		if _, err := fmt.Fprintln(stderr, "--verify-payload does not support directory payloads"); err != nil {
			return nil, 1
		}
		return nil, 2
	}
	if info.Mode().Perm()&0111 == 0 {
		if _, writeErr := fmt.Fprintf(stderr, "binary payload %q is not executable\n", payload); writeErr != nil {
			return nil, 1
		}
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
		if _, writeErr := fmt.Fprintf(stderr, "--verify-payload requires a certificate identity and OIDC issuer: %v\n", err); writeErr != nil {
			return nil, 1
		}
		return nil, 2
	}
	if code := runCosign(ctx, cosignPath, flags.CacheDir, instance, verifyArgs, stdout, stderr); code != 0 {
		return nil, code
	}
	signerIdentity, signerIssuer, err := provenance.ReadBundleCertificateIdentity(bundle)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read verified payload signer: %v\n", err); writeErr != nil {
			return nil, 1
		}
		return nil, 1
	}
	payloadDigest, err := sha256File(payload)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "hash verified payload %q: %v\n", payload, err); writeErr != nil {
			return nil, 1
		}
		return nil, 1
	}
	bundleDigest, err := sha256File(bundle)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "hash verified payload bundle %q: %v\n", bundle, err); writeErr != nil {
			return nil, 1
		}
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
		Components: []provenance.PayloadComponentVerification{{
			Path: payloadComponentPath(options.PayloadRef, payload), Digest: "sha256:" + payloadDigest,
			BundleDigest: "sha256:" + bundleDigest, Bundle: provenance.PayloadBundle,
			Instance:         instance.Name,
			RequiredIdentity: flags.CertificateIdentity, RequiredIdentityRegexp: flags.CertificateIdentityRegexp,
			RequiredOIDCIssuer: flags.OIDCIssuer, RequiredOIDCIssuerRegexp: flags.OIDCIssuerRegexp,
			SignerIdentity: signerIdentity, SignerOIDCIssuer: signerIssuer, SourceBundle: bundle,
		}},
	}, 0
}

func snapshotPayload(source, cacheDir string) (string, func(), error) {
	sourceFile, err := os.Open(source)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = sourceFile.Close() }()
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
	directory, err := filepath.Abs(cacheDir)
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

func runArtifactSignVerify(ctx context.Context, command string, inputs []signing.Input, bundlePath, identityToken, signingAlgorithm string, identity signing.CertificateIdentity, instance signing.Instance, cacheDir, cosignPath string, experimentalPQC, experimentalPQCOnly bool, stdout, stderr io.Writer) int {
	for _, input := range inputs {
		selectedBundle := bundlePath
		var args []string
		if input.Kind == signing.InputFile {
			if selectedBundle == "" {
				selectedBundle = input.Value + signing.BlobBundleSuffix
			}
			if command == "sign" {
				args = signing.BuildSignArgs(input.Value, selectedBundle, identityToken, signingAlgorithm, instance)
				args = pqcArgs(args, experimentalPQC, signing.ExperimentalPQCFlag)
			} else {
				var err error
				args, err = signing.BuildVerifyArgs(input.Value, selectedBundle, identity, instance)
				if err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "configure file verification: %v\n", err); writeErr != nil {
						return 1
					}
					return 2
				}
				if experimentalPQCOnly {
					args = signing.ForExperimentalPQCOnly(args)
				}
			}
		} else {
			if command == "sign" {
				args = signing.BuildSignImageArgs(input.Value, selectedBundle, identityToken, instance)
				args = pqcArgs(args, experimentalPQC, signing.ExperimentalPQCFlag)
			} else {
				var err error
				args, err = signing.BuildVerifyImageArgs(input.Value, identity, instance)
				if err != nil {
					if _, writeErr := fmt.Fprintf(stderr, "configure image verification: %v\n", err); writeErr != nil {
						return 1
					}
					return 2
				}
				if experimentalPQCOnly {
					args = signing.ForExperimentalPQCOnly(args)
				}
			}
		}
		if code := runCosign(ctx, cosignPath, cacheDir, instance, args, stdout, stderr); code != 0 {
			return code
		}
		action := "Verified"
		if command == "sign" {
			action = "Signed"
		}
		subjectKind := "file"
		if input.Kind == signing.InputImage {
			subjectKind = "image"
		}
		message := fmt.Sprintf("%s %s %s", action, subjectKind, input.Value)
		if command == "sign" && selectedBundle != "" {
			message += " -> " + selectedBundle
		}
		if _, err := fmt.Fprintln(stdout, ui.New(stdout).Success(message+instanceSuffix(instance))); err != nil {
			return 1
		}
	}
	return 0
}

func runCosign(ctx context.Context, cosignPath, cacheDir string, instance signing.Instance, args []string, stdout, stderr io.Writer) int {
	// cosign makes the directory of its trust data, not the one above it.
	if err := workdir.Create(cacheDir); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	env := cosignEnvironment(cacheDir, instance)
	if !instance.IsProduction() {
		if _, err := fmt.Fprintf(stdout, "Using %s, not production\n", instance.Description()); err != nil {
			return 1
		}
	}
	if initArgs := instance.InitializeArgs(); initArgs != nil {
		if code := execute(ctx, cosignPath, initArgs, env, stdout, stderr); code != 0 {
			if _, err := fmt.Fprintf(stderr, "initialize trust data of %s: cosign exited with %d\n", instance.Description(), code); err != nil {
				return 1
			}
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
	for _, name := range []string{signing.BundleFilename, signing.SHA384SumsFilename, signing.SHA384BundleFilename, provenance.StatementFilename, provenance.BundleFilename, provenance.PayloadBundle} {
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

func copyFileAtomically(source, destination string, mode os.FileMode) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = sourceFile.Close() }()
	info, err := sourceFile.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", source)
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), "."+filepath.Base(destination)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if err := temporary.Chmod(mode); err != nil {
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
	defer func() { _ = file.Close() }()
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

// lookPath finds an installed tool. Tests replace it, so that they do not
// depend on the tools of the machine they run on.
var lookPath = exec.LookPath

// selectPacker returns the Packer that a command runs: the executable of
// --packer, or else the packer of the PATH. TEESTA downloads no Packer.
func selectPacker(ctx context.Context, flags commandFlags) (string, error) {
	found, err := hosttools.FindPacker(ctx, lookPath, flags.Packer)
	return found.Path, err
}

// imageCommandPreflight reports every prerequisite of a build that is missing,
// in one pass and before any work.
func imageCommandPreflight(ctx context.Context, flags commandFlags, verifiesBuilder bool) error {
	requirements := []hosttools.Requirement{
		hosttools.DockerRequirement(),
		{
			Name: "Packer",
			Check: func(ctx context.Context) error {
				_, err := selectPacker(ctx, flags)
				return err
			},
		},
	}
	// cosign signs the output, verifies a payload, and verifies the builder
	// image that a release of the CLI pulls.
	if flags.Sign || flags.VerifyPayload || verifiesBuilder {
		requirements = append(requirements, cosignRequirement(flags.Cosign, flags.AllowUnpinnedCosign))
	}
	return hosttools.CheckRequirements(ctx, requirements...)
}

func cosignRequirement(name string, allowUnpinned bool) hosttools.Requirement {
	return hosttools.Requirement{
		Name: "cosign",
		Check: func(ctx context.Context) error {
			_, _, err := selectCosign(ctx, name, allowUnpinned)
			return err
		},
	}
}

// selectCosign returns the cosign that a command runs and its version: the
// executable of --cosign, or else the cosign of the PATH. It has to be a
// release with the supported major version; --allow-unpinned-cosign accepts
// any cosign that --cosign names. TEESTA downloads no cosign.
func selectCosign(ctx context.Context, name string, allowUnpinned bool) (string, string, error) {
	if allowUnpinned && name == "" {
		return "", "", fmt.Errorf("--allow-unpinned-cosign requires --cosign PATH")
	}
	found, err := hosttools.FindCosign(ctx, lookPath, name, allowUnpinned)
	return found.Path, found.Version, err
}

func packerEnvironment(cacheDir string) []string {
	// Packer mounts a directory below its configuration directory into the
	// build container, and Docker takes a relative path as the name of a
	// volume.
	if absolute, err := filepath.Abs(cacheDir); err == nil {
		cacheDir = absolute
	}
	values := map[string]string{
		"PACKER_CONFIG_DIR":  filepath.Join(cacheDir, "packer.d"),
		"PACKER_PLUGIN_PATH": filepath.Join(cacheDir, "packer.d", "plugins"),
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

func cosignEnvironment(cacheDir string, instance signing.Instance) []string {
	values := map[string]string{"TUF_ROOT": instance.CacheDir(cacheDir)}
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
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	return 0
}

func printUsage(w io.Writer) error {
	if err := printBanner(w); err != nil {
		return err
	}
	_, err := io.WriteString(w, usageText(w))
	return err
}

func usageText(output io.Writer) string {
	return renderHelp(newRootCommand(output, output, &cliRuntime{}), output)
}
