package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
)

func snapshotPayloadDirectory(source, cacheDir string) (string, func(), error) {
	info, err := os.Stat(source)
	if err != nil {
		return "", nil, err
	}
	if !info.IsDir() {
		return "", nil, fmt.Errorf("%q is not a directory", source)
	}
	source, err = filepath.Abs(source)
	if err != nil {
		return "", nil, err
	}
	cacheDir, err = filepath.Abs(cacheDir)
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return "", nil, err
	}
	destination, err := os.MkdirTemp(cacheDir, ".payload-directory-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(destination) }
	files, directories, err := listPayloadTree(source)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	for _, relative := range directories {
		if err := os.MkdirAll(filepath.Join(destination, filepath.FromSlash(relative)), 0700); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	for _, relative := range files {
		from := filepath.Join(source, filepath.FromSlash(relative))
		to := filepath.Join(destination, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			cleanup()
			return "", nil, err
		}
		input, err := os.Open(from)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		mode := os.FileMode(0600)
		if info, statErr := input.Stat(); statErr == nil {
			mode = info.Mode().Perm()
		}
		output, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			_ = input.Close()
			cleanup()
			return "", nil, err
		}
		_, copyErr := io.Copy(output, input)
		closeInputErr := input.Close()
		closeOutputErr := output.Close()
		if copyErr != nil || closeInputErr != nil || closeOutputErr != nil {
			cleanup()
			return "", nil, firstError(copyErr, closeInputErr, closeOutputErr)
		}
	}
	for index := len(directories) - 1; index >= 0; index-- {
		relative := directories[index]
		original, err := os.Stat(filepath.Join(source, filepath.FromSlash(relative)))
		if err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.Chmod(filepath.Join(destination, filepath.FromSlash(relative)), original.Mode().Perm()); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	return destination, cleanup, nil
}

func payloadTreeDigest(root string) (string, error) {
	files, _, err := listPayloadTree(root)
	if err != nil {
		return "", err
	}
	var listing strings.Builder
	for _, relative := range files {
		digest, err := sha256File(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			return "", fmt.Errorf("hash payload file %q: %w", relative, err)
		}
		name := "./" + relative
		var escaped strings.Builder
		changed := false
		for _, char := range name {
			switch char {
			case '\\':
				escaped.WriteString(`\\`)
				changed = true
			case '\n':
				escaped.WriteString(`\n`)
				changed = true
			default:
				escaped.WriteRune(char)
			}
		}
		if changed {
			listing.WriteByte('\\')
		}
		listing.WriteString(digest)
		listing.WriteString("  ")
		listing.WriteString(escaped.String())
		listing.WriteByte('\n')
	}
	final := sha256.Sum256([]byte(listing.String()))
	return hex.EncodeToString(final[:]), nil
}

func payloadPathDigest(value string) (string, error) {
	info, err := os.Stat(value)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return payloadTreeDigest(value)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%q is not a regular file or directory", value)
	}
	return sha256File(value)
}

func payloadComponentPath(reference, fallbackPath string) string {
	if reference == "" {
		reference = fallbackPath
	}
	return filepath.Base(reference)
}

func listPayloadTree(root string) ([]string, []string, error) {
	rootInfo, err := os.Stat(root)
	if err != nil {
		return nil, nil, err
	}
	if !rootInfo.IsDir() {
		return nil, nil, fmt.Errorf("%q is not a directory", root)
	}
	var files, directories []string
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("payload directory contains a symbolic link at %q", relative)
		}
		if entry.IsDir() {
			directories = append(directories, relative)
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("payload directory contains a non-regular file at %q", relative)
		}
		files = append(files, relative)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(files)
	sort.Strings(directories)
	return files, directories, nil
}

func firstError(errors ...error) error {
	for _, err := range errors {
		if err != nil {
			return err
		}
	}
	return nil
}

func verifyPayloadDirectory(ctx context.Context, flags commandFlags, payload string, instance signing.Instance, cosignPath string, stdout, stderr io.Writer) (*provenance.PayloadVerification, int) {
	info, err := os.Stat(payload)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "inspect directory payload %q: %v\n", payload, err); writeErr != nil {
			return nil, 1
		}
		return nil, 2
	}
	if !info.IsDir() {
		if _, err := fmt.Fprintf(stderr, "--verify-payload requires a directory payload, got %q\n", payload); err != nil {
			return nil, 1
		}
		return nil, 2
	}
	files, _, err := listPayloadTree(payload)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "read directory payload: %v\n", err); writeErr != nil {
			return nil, 1
		}
		return nil, 2
	}
	digest, err := payloadTreeDigest(payload)
	if err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "hash directory payload: %v\n", err); writeErr != nil {
			return nil, 1
		}
		return nil, 1
	}
	identity := signing.CertificateIdentity{
		Identity: flags.CertificateIdentity, IdentityRegexp: flags.CertificateIdentityRegexp,
		OIDCIssuer: flags.OIDCIssuer, OIDCIssuerRegexp: flags.OIDCIssuerRegexp,
	}
	components := make([]provenance.PayloadComponentVerification, 0)
	for _, relative := range files {
		if strings.HasSuffix(relative, signing.BlobBundleSuffix) {
			continue
		}
		file := filepath.Join(payload, filepath.FromSlash(relative))
		bundle := file + signing.BlobBundleSuffix
		bundleInfo, statErr := os.Stat(bundle)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			if _, writeErr := fmt.Fprintf(stderr, "inspect bundle for payload component %q: %v\n", relative, statErr); writeErr != nil {
				return nil, 1
			}
			return nil, 1
		}
		if !bundleInfo.Mode().IsRegular() {
			if _, writeErr := fmt.Fprintf(stderr, "bundle for payload component %q is not a regular file\n", relative); writeErr != nil {
				return nil, 1
			}
			return nil, 2
		}
		args, err := signing.BuildVerifyArgs(file, bundle, identity, instance)
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "configure payload component verification for %q: %v\n", relative, err); writeErr != nil {
				return nil, 1
			}
			return nil, 2
		}
		if code := runCosign(ctx, cosignPath, flags.CacheDir, instance, args, stdout, stderr); code != 0 {
			return nil, code
		}
		payloadDigest, err := sha256File(file)
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "hash payload component %q: %v\n", relative, err); writeErr != nil {
				return nil, 1
			}
			return nil, 1
		}
		bundleDigest, err := sha256File(bundle)
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "hash payload bundle for %q: %v\n", relative, err); writeErr != nil {
				return nil, 1
			}
			return nil, 1
		}
		signerIdentity, signerIssuer, err := provenance.ReadBundleCertificateIdentity(bundle)
		if err != nil {
			if _, writeErr := fmt.Fprintf(stderr, "read signer of payload component %q: %v\n", relative, err); writeErr != nil {
				return nil, 1
			}
			return nil, 1
		}
		bundleOutput := path.Join("payload-bundles", relative+signing.BlobBundleSuffix)
		components = append(components, provenance.PayloadComponentVerification{
			Path: relative, Digest: "sha256:" + payloadDigest,
			BundleDigest: "sha256:" + bundleDigest, Bundle: bundleOutput, Instance: instance.Name,
			RequiredIdentity: flags.CertificateIdentity, RequiredIdentityRegexp: flags.CertificateIdentityRegexp,
			RequiredOIDCIssuer: flags.OIDCIssuer, RequiredOIDCIssuerRegexp: flags.OIDCIssuerRegexp,
			SignerIdentity: signerIdentity, SignerOIDCIssuer: signerIssuer, SourceBundle: bundle,
		})
		if _, err := fmt.Fprintf(stdout, "Verified payload component %s\n", relative); err != nil {
			return nil, 1
		}
	}
	if len(components) == 0 {
		if _, err := fmt.Fprintln(stderr, "--verify-payload found no regular files with adjacent .sigstore.json bundles"); err != nil {
			return nil, 1
		}
		return nil, 2
	}
	verification := &provenance.PayloadVerification{
		Verified: true, PayloadDigest: "sha256:" + digest, Instance: instance.Name,
		RequiredIdentity: flags.CertificateIdentity, RequiredIdentityRegexp: flags.CertificateIdentityRegexp,
		RequiredOIDCIssuer: flags.OIDCIssuer, RequiredOIDCIssuerRegexp: flags.OIDCIssuerRegexp,
		Components: components,
	}
	if len(components) == 1 {
		verification.SignerIdentity = components[0].SignerIdentity
		verification.SignerOIDCIssuer = components[0].SignerOIDCIssuer
	}
	return verification, 0
}
