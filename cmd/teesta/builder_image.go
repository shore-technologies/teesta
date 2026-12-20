package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/shore-technologies/teesta/internal/hosttools"
	"github.com/shore-technologies/teesta/internal/pipeline"
	"github.com/shore-technologies/teesta/internal/signing"
	"github.com/shore-technologies/teesta/internal/workdir"
)

// Where the builder images of the releases of TEESTA are published and who
// signs them. The end-to-end test builds a CLI with other values, with
// -ldflags "-X main.<name>=<value>", so that the same code runs against a
// local registry and the private Sigstore stack.
var (
	// builderRepository holds the images as <repository>/builder-<target>.
	builderRepository = "ghcr.io/shore-technologies/teesta"
	// builderSignerPrefix and the branch of a release give the identity of
	// the workflow that signs its builder images.
	builderSignerPrefix = "https://github.com/shore-technologies/teesta/.github/workflows/publish.yml@refs/heads/"
	// builderSigner, when set, is the whole identity.
	builderSigner = ""
	builderIssuer = "https://token.actions.githubusercontent.com"
	// builderInstance, when set, is the Sigstore instance in place of the
	// one of the release channel, and builderTrustedRoot the trusted root of
	// a private instance.
	builderInstance    = ""
	builderTrustedRoot = ""
)

// The sources of a builder image.
const (
	builderSourceFlag      = "flag"
	builderSourcePublished = "published"
	builderSourceLocal     = "local"
)

var (
	releaseVersionPattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.[0-9]+(-rc\.[0-9]+)?$`)
	canaryVersionPattern  = regexp.MustCompile(`^canary-[0-9a-f]{7,40}$`)
	registryDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// releaseChannel returns the branch that publishes a version of the CLI and
// the Sigstore instance that its signatures are on: main and staging for a
// canary, the branch of the release line and production for a release or a
// release candidate. A development build has neither.
func releaseChannel(version string) (branch, instance string, released bool) {
	if canaryVersionPattern.MatchString(version) {
		return "main", "staging", true
	}
	match := releaseVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return "", "", false
	}
	major, err := strconv.Atoi(match[1])
	if err != nil {
		return "", "", false
	}
	minor, err := strconv.Atoi(match[2])
	if err != nil {
		return "", "", false
	}
	// The release line of 0.X.Y is 0.X.0; from 1.0.0 on it is N.0.0.
	if major == 0 {
		return fmt.Sprintf("release/0.%d.0", minor), "production", true
	}
	return fmt.Sprintf("release/%d.0.0", major), "production", true
}

// publishedBuilder is the builder image that a release of TEESTA publishes
// for a target, and how its signature is verified.
type publishedBuilder struct {
	// Repository is the image without a tag, Reference the image of the
	// version.
	Repository string
	Reference  string
	Identity   signing.CertificateIdentity
	Instance   signing.Instance
}

// publishedBuilderFor returns the published builder image of a target for a
// version of the CLI; a development build has none.
func publishedBuilderFor(target, version string) (publishedBuilder, bool, error) {
	branch, instanceName, released := releaseChannel(version)
	if !released {
		return publishedBuilder{}, false, nil
	}
	signer := builderSigner
	if signer == "" {
		signer = builderSignerPrefix + branch
	}
	if builderInstance != "" {
		instanceName = builderInstance
	}
	if builderTrustedRoot != "" {
		instanceName = ""
	}
	instance, err := signing.ResolveInstance(instanceName, "", builderTrustedRoot, "")
	if err != nil {
		return publishedBuilder{}, false, fmt.Errorf("the Sigstore instance of the published builder images: %w", err)
	}
	repository := builderRepository + "/builder-" + target
	return publishedBuilder{
		Repository: repository,
		Reference:  repository + ":" + version,
		Identity:   signing.CertificateIdentity{Identity: signer, OIDCIssuer: builderIssuer},
		Instance:   instance,
	}, true, nil
}

// builderMarker remembers the digest of a published builder image whose
// signature was verified, so that later builds use the image without the
// registry and without cosign.
type builderMarker struct {
	Reference string `json:"reference"`
	Digest    string `json:"digest"`
}

func builderMarkerPath(cacheDir, target, version string) string {
	return filepath.Join(cacheDir, "builders", target+"-"+version+".json")
}

// readBuilderMarker returns the verified digest of a published builder image
// when the cache directory remembers one for exactly this image.
func readBuilderMarker(cacheDir, target, version, reference string) (string, bool) {
	contents, err := os.ReadFile(builderMarkerPath(cacheDir, target, version))
	if err != nil {
		return "", false
	}
	var marker builderMarker
	if err := json.Unmarshal(contents, &marker); err != nil || marker.Reference != reference || !registryDigestPattern.MatchString(marker.Digest) {
		return "", false
	}
	return marker.Digest, true
}

// writeBuilderMarker writes the marker under a temporary name of its own and
// renames it: builds that verify the same image together each write a whole
// file, and a reader sees one of them.
func writeBuilderMarker(cacheDir, target, version string, marker builderMarker) error {
	path := builderMarkerPath(cacheDir, target, version)
	if err := workdir.Create(cacheDir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	contents, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if _, err := temporary.Write(append(contents, '\n')); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

// builderRequest is what a build needs a builder image for.
type builderRequest struct {
	// Pipeline is the target whose pipeline builds the image.
	Pipeline string
	// PipelineRoot is the directory of the pipeline in use, VarsFile the
	// builder variables of the pipeline and TargetDir its directory.
	PipelineRoot string
	VarsFile     string
	TargetDir    string
	// BuilderImage is the image that the caller named with --builder-image.
	BuilderImage string
	Features     map[string]string
	// Scripts are the builder scripts of the add-on extensions, in the order
	// of the extensions.
	Scripts []string
	// Released says that the builder files of the pipeline in use are those
	// of the CLI, so that the image that its release published fits.
	Released bool
	// Version is the version of the CLI.
	Version string
	// CacheDir is the directory of the working files of the CLI.
	CacheDir            string
	Cosign              string
	AllowUnpinnedCosign bool
	PackerPath          string
	PackerEnv           []string
}

// published returns the published builder image that the request can use.
func (request builderRequest) published() (publishedBuilder, bool, error) {
	if request.BuilderImage != "" || len(request.Features) != 0 || !request.Released {
		return publishedBuilder{}, false, nil
	}
	return publishedBuilderFor(request.Pipeline, request.Version)
}

// needsCosign reports whether resolving the builder image verifies a
// signature: the request uses a published image whose digest the cache
// directory does not remember yet.
func (request builderRequest) needsCosign() (bool, error) {
	published, candidate, err := request.published()
	if err != nil || !candidate {
		return false, err
	}
	_, remembered := readBuilderMarker(request.CacheDir, request.Pipeline, request.Version, published.Reference)
	return !remembered, nil
}

// builderSelection is the builder image that a build runs in.
type builderSelection struct {
	// Image is what Packer runs the build in.
	Image string
	// Reference and Digest are what the record of the build states about
	// the image: the registry digest of a published image, the image ID of
	// any other.
	Reference string
	Digest    string
	// BaseRef and BaseDigest state the image that the builder scripts of
	// add-on extensions were run on top of; empty when there are none.
	BaseRef    string
	BaseDigest string
	// Source says where the image, or its base, came from.
	Source string
}

// resolveBuilder returns the builder image of a build and makes it when the
// Docker daemon does not have it. The image is, by the first rule that
// applies:
//
//  1. the one that --builder-image names, pulled when the daemon lacks it and
//     not verified;
//  2. the image that the release of this CLI published for the target, when
//     the builder files in use are those of the CLI and the build has no
//     feature: pulled, verified with cosign and used by its digest;
//  3. the image that builder.sh of the target gives with the features of the
//     build, under a tag that is derived from those inputs.
//
// A published image that cannot be pulled leads to rule 3 with a notice; one
// whose signature is not verified stops the build. The builder scripts of
// add-on extensions then run on top of the image and give a derived image,
// tagged by the ID of the base image and the scripts. An image whose tag
// exists is reused.
func resolveBuilder(ctx context.Context, request builderRequest, stdout, stderr io.Writer) (builderSelection, int) {
	fail := func(code int, format string, arguments ...any) (builderSelection, int) {
		if _, err := fmt.Fprintf(stderr, format+"\n", arguments...); err != nil {
			return builderSelection{}, 1
		}
		return builderSelection{}, code
	}
	varsFile, targetDir := request.VarsFile, request.TargetDir
	if !filepath.IsAbs(varsFile) {
		varsFile = filepath.Join(request.PipelineRoot, filepath.FromSlash(varsFile))
	}
	if !filepath.IsAbs(targetDir) {
		targetDir = filepath.Join(request.PipelineRoot, filepath.FromSlash(targetDir))
	}

	var selection builderSelection
	published, candidate, err := request.published()
	if err != nil {
		return fail(1, "%v", err)
	}
	if request.BuilderImage != "" {
		id, exists, err := hosttools.ImageID(ctx, request.BuilderImage)
		if err != nil {
			return fail(1, "%v", err)
		}
		if !exists {
			if _, err := fmt.Fprintf(stdout, "Pulling the builder image %s\n", request.BuilderImage); err != nil {
				return builderSelection{}, 1
			}
			if err := hosttools.PullImage(ctx, request.BuilderImage, stdout); err != nil {
				return fail(1, "the builder image %s is not in the Docker daemon and could not be pulled: %v", request.BuilderImage, err)
			}
			if id, exists, err = hosttools.ImageID(ctx, request.BuilderImage); err != nil || !exists {
				return fail(1, "the builder image %s is not in the Docker daemon after it was pulled", request.BuilderImage)
			}
		}
		selection = builderSelection{Image: request.BuilderImage, Reference: request.BuilderImage, Digest: id, Source: builderSourceFlag}
	} else if candidate {
		var code int
		if selection, code = usePublishedBuilder(ctx, request, published, stdout, stderr); code != 0 {
			return builderSelection{}, code
		}
	}
	if selection.Image == "" {
		inputs, err := pipeline.ReadBuilderInputs(varsFile, filepath.Join(targetDir, "builder.sh"))
		if err != nil {
			return fail(1, "%v", err)
		}
		key := pipeline.BuilderInputsKey(inputs, request.Features)
		image := pipeline.BuilderImageName(request.Pipeline, key)
		id, exists, err := hosttools.ImageID(ctx, image)
		if err != nil {
			return fail(1, "%v", err)
		}
		if !exists {
			if _, err := fmt.Fprintf(stdout, "Building the builder image %s\n", image); err != nil {
				return builderSelection{}, 1
			}
			arguments := pipeline.BuilderArgs(request.PipelineRoot, varsFile, targetDir, request.Features, key)
			if code := execute(ctx, request.PackerPath, arguments, request.PackerEnv, stdout, stderr); code != 0 {
				return builderSelection{}, code
			}
			if id, exists, err = hosttools.ImageID(ctx, image); err != nil || !exists {
				return fail(1, "the builder image %s is not in the Docker daemon after Packer built it", image)
			}
		}
		selection = builderSelection{Image: image, Reference: image, Digest: id, Source: builderSourceLocal}
	}
	if len(request.Scripts) == 0 {
		return selection, 0
	}

	baseID, exists, err := hosttools.ImageID(ctx, selection.Image)
	if err != nil {
		return fail(1, "%v", err)
	}
	if !exists {
		return fail(1, "the builder image %s is not in the Docker daemon, so the builder scripts of the extensions cannot run on top of it", selection.Image)
	}
	key, err := pipeline.DerivedBuilderKey(baseID, request.Scripts)
	if err != nil {
		return fail(1, "%v", err)
	}
	derived := pipeline.BuilderImageName(request.Pipeline, key)
	derivedID, exists, err := hosttools.ImageID(ctx, derived)
	if err != nil {
		return fail(1, "%v", err)
	}
	if !exists {
		if _, err := fmt.Fprintf(stdout, "Running the builder scripts of %d extension(s) on top of %s\n", len(request.Scripts), selection.Image); err != nil {
			return builderSelection{}, 1
		}
		arguments := pipeline.LayerArgs(request.PipelineRoot, varsFile, targetDir, selection.Image, request.Scripts, key)
		if code := execute(ctx, request.PackerPath, arguments, request.PackerEnv, stdout, stderr); code != 0 {
			return builderSelection{}, code
		}
		if derivedID, exists, err = hosttools.ImageID(ctx, derived); err != nil || !exists {
			return fail(1, "the builder image %s is not in the Docker daemon after Packer built it", derived)
		}
	}
	return builderSelection{
		Image:      derived,
		Reference:  derived,
		Digest:     derivedID,
		BaseRef:    selection.Reference,
		BaseDigest: selection.Digest,
		Source:     selection.Source,
	}, 0
}

// usePublishedBuilder returns the published builder image of the release of
// this CLI, by its digest. An image whose verified digest the cache directory
// remembers and that the Docker daemon still has is used as it is. Otherwise
// the image is pulled and its signature verified with cosign. The result is
// empty when the image cannot be pulled: the caller then builds the image
// itself. A signature that is not verified stops the build, and the pulled
// image is removed.
func usePublishedBuilder(ctx context.Context, request builderRequest, published publishedBuilder, stdout, stderr io.Writer) (builderSelection, int) {
	fail := func(format string, arguments ...any) (builderSelection, int) {
		_, _ = fmt.Fprintf(stderr, format+"\n", arguments...)
		return builderSelection{}, 1
	}
	if digest, remembered := readBuilderMarker(request.CacheDir, request.Pipeline, request.Version, published.Reference); remembered {
		pinned := published.Repository + "@" + digest
		if _, exists, err := hosttools.ImageID(ctx, pinned); err == nil && exists {
			return builderSelection{Image: pinned, Reference: published.Reference, Digest: digest, Source: builderSourcePublished}, 0
		}
	}
	// Nothing is pulled that cannot be verified afterwards.
	cosignPath, _, err := selectCosign(ctx, request.Cosign, request.AllowUnpinnedCosign)
	if err != nil {
		return fail("the published builder image %s is verified before it is used, which needs cosign: %v\n--builder-image IMAGE runs the build in an image of your choice, which is not verified", published.Reference, err)
	}
	if _, err := fmt.Fprintf(stdout, "Pulling the builder image %s\n", published.Reference); err != nil {
		return builderSelection{}, 1
	}
	if err := hosttools.PullImage(ctx, published.Reference, stdout); err != nil {
		if ctx.Err() != nil {
			return fail("%v", err)
		}
		if _, err := fmt.Fprintf(stderr, "The published builder image is not available (%v); building the builder image of %s on this machine\n", err, request.Pipeline); err != nil {
			return builderSelection{}, 1
		}
		return builderSelection{}, 0
	}
	remove := func(references ...string) {
		for _, reference := range references {
			if err := hosttools.RemoveImage(ctx, reference); err != nil {
				_, _ = fmt.Fprintf(stderr, "%v\n", err)
			}
		}
	}
	digest, err := hosttools.ImageDigest(ctx, published.Reference, published.Repository)
	if err != nil {
		remove(published.Reference)
		return fail("%v; the image was removed from the Docker daemon", err)
	}
	pinned := published.Repository + "@" + digest
	arguments, err := signing.BuildVerifyImageArgs(pinned, published.Identity, published.Instance)
	if err != nil {
		remove(published.Reference)
		return fail("%v", err)
	}
	if code := runCosign(ctx, cosignPath, request.CacheDir, published.Instance, arguments, stdout, stderr); code != 0 {
		remove(published.Reference)
		return fail("the signature of the builder image %s was not verified for the signer %s: the image was removed from the Docker daemon and nothing was built\n--builder-image IMAGE runs the build in an image of your choice, which is not verified", pinned, published.Identity.Identity)
	}
	if err := writeBuilderMarker(request.CacheDir, request.Pipeline, request.Version, builderMarker{Reference: published.Reference, Digest: digest}); err != nil {
		return fail("remember the verified builder image: %v", err)
	}
	if _, err := fmt.Fprintf(stdout, "Verified the builder image %s with cosign%s\n", pinned, instanceSuffix(published.Instance)); err != nil {
		return builderSelection{}, 1
	}
	return builderSelection{Image: pinned, Reference: published.Reference, Digest: digest, Source: builderSourcePublished}, 0
}

// prepareBuilder fetches the plugins of the pipeline templates and resolves
// the builder image.
func prepareBuilder(ctx context.Context, request builderRequest, stdout, stderr io.Writer) (builderSelection, int) {
	if code := initializePacker(ctx, request, stdout, stderr); code != 0 {
		return builderSelection{}, code
	}
	return resolveBuilder(ctx, request, stdout, stderr)
}

// packerLock is the lock of the cache directory under which Packer fetches
// its plugins.
const packerLock = "packer.lock"

// initializePacker lets Packer fetch the plugins of the pipeline templates.
// Packer writes a plugin in place and runs it to check it, so two commands
// that fetch the same plugin into the cache directory at the same time fail
// each other. One command at a time does it; the next one finds the plugin.
func initializePacker(ctx context.Context, request builderRequest, stdout, stderr io.Writer) int {
	release, err := workdir.Lock(ctx, request.CacheDir, packerLock, func() {
		_, _ = fmt.Fprintln(stderr, "Waiting for another teesta command that prepares Packer")
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "wait for the Packer plugins: %v\n", err)
		return 1
	}
	defer release()
	for _, arguments := range pipeline.InitArgs(request.PipelineRoot) {
		if code := execute(ctx, request.PackerPath, arguments, request.PackerEnv, stdout, stderr); code != 0 {
			return code
		}
	}
	return 0
}
