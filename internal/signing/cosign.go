package signing

import (
	"fmt"
	"regexp"
)

var signingAlgorithmPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func ValidateSigningAlgorithm(value string) error {
	if value == "" {
		return fmt.Errorf("signing algorithm must not be empty")
	}
	if !signingAlgorithmPattern.MatchString(value) {
		return fmt.Errorf("invalid signing algorithm %q; use a non-empty cosign algorithm name containing only letters, digits, hyphens or underscores", value)
	}
	return nil
}

// ExperimentalPQCFlag and ExperimentalPQCOnlyFlag are options of cosign builds
// that carry its experimental post-quantum support. TEESTA passes them through
// and implements no signature scheme of its own.
const (
	ExperimentalPQCFlag     = "--experimental-pqc"
	ExperimentalPQCOnlyFlag = "--experimental-pqc-only"
)

// WithCosignFlag returns the argument list of a cosign subcommand with one
// more option placed directly after the subcommand name.
func WithCosignFlag(args []string, flag string) []string {
	if len(args) == 0 {
		return args
	}
	extended := make([]string, 0, len(args)+1)
	extended = append(extended, args[0], flag)
	return append(extended, args[1:]...)
}

// SignedTimestampsFlag asks the pinned cosign to require an RFC 3161
// timestamp on an attestation bundle.
const SignedTimestampsFlag = "--use-signed-timestamps"

// ForExperimentalPQCOnly returns verification arguments that accept only the
// experimental post-quantum bundle format. Such a bundle carries a
// transparency-log proof and no RFC 3161 timestamp, and the cosign builds that
// read it have no option to require one.
func ForExperimentalPQCOnly(args []string) []string {
	filtered := make([]string, 0, len(args)+1)
	for _, arg := range args {
		if arg != SignedTimestampsFlag {
			filtered = append(filtered, arg)
		}
	}
	return WithCosignFlag(filtered, ExperimentalPQCOnlyFlag)
}

func BuildSignArgs(checksumsPath, bundlePath, identityToken, signingAlgorithm string, instance Instance) []string {
	args := []string{"sign-blob", "--yes", "--bundle", bundlePath}
	if signingAlgorithm != "" {
		args = append(args, "--signing-algorithm", signingAlgorithm)
	}
	if instance.SigningConfig != "" {
		args = append(args, "--signing-config", instance.SigningConfig)
	}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identityToken != "" {
		args = append(args, "--identity-token", identityToken)
	}
	return append(args, checksumsPath)
}

func BuildSignImageArgs(reference, bundlePath, identityToken string, instance Instance) []string {
	args := []string{"sign", "--yes"}
	if bundlePath != "" {
		args = append(args, "--bundle", bundlePath)
	}
	if instance.SigningConfig != "" {
		args = append(args, "--signing-config", instance.SigningConfig)
	}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identityToken != "" {
		args = append(args, "--identity-token", identityToken)
	}
	return append(args, reference)
}

func BuildAttestArgs(checksumsPath, statementPath, bundlePath, identityToken string, instance Instance) []string {
	args := []string{"attest-blob", "--yes", "--bundle", bundlePath, "--statement", statementPath, "--type", "slsaprovenance1"}
	if instance.SigningConfig != "" {
		args = append(args, "--signing-config", instance.SigningConfig)
	}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identityToken != "" {
		args = append(args, "--identity-token", identityToken)
	}
	return append(args, checksumsPath)
}

type CertificateIdentity struct {
	Identity         string
	IdentityRegexp   string
	OIDCIssuer       string
	OIDCIssuerRegexp string
}

func BuildVerifyArgs(checksumsPath, bundlePath string, identity CertificateIdentity, instance Instance) ([]string, error) {
	if (identity.Identity == "") == (identity.IdentityRegexp == "") || (identity.OIDCIssuer == "") == (identity.OIDCIssuerRegexp == "") {
		return nil, fmt.Errorf("provide exactly one certificate identity and exactly one OIDC issuer, using exact values or regular expressions")
	}
	args := []string{"verify-blob", "--bundle", bundlePath}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identity.Identity != "" {
		args = append(args, "--certificate-identity", identity.Identity)
	} else {
		args = append(args, "--certificate-identity-regexp", identity.IdentityRegexp)
	}
	if identity.OIDCIssuer != "" {
		args = append(args, "--certificate-oidc-issuer", identity.OIDCIssuer)
	} else {
		args = append(args, "--certificate-oidc-issuer-regexp", identity.OIDCIssuerRegexp)
	}
	return append(args, checksumsPath), nil
}

func BuildVerifyImageArgs(reference string, identity CertificateIdentity, instance Instance) ([]string, error) {
	if (identity.Identity == "") == (identity.IdentityRegexp == "") || (identity.OIDCIssuer == "") == (identity.OIDCIssuerRegexp == "") {
		return nil, fmt.Errorf("provide exactly one certificate identity and exactly one OIDC issuer, using exact values or regular expressions")
	}
	args := []string{"verify"}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identity.Identity != "" {
		args = append(args, "--certificate-identity", identity.Identity)
	} else {
		args = append(args, "--certificate-identity-regexp", identity.IdentityRegexp)
	}
	if identity.OIDCIssuer != "" {
		args = append(args, "--certificate-oidc-issuer", identity.OIDCIssuer)
	} else {
		args = append(args, "--certificate-oidc-issuer-regexp", identity.OIDCIssuerRegexp)
	}
	return append(args, reference), nil
}

func BuildVerifyAttestationArgs(checksumsPath, bundlePath string, identity CertificateIdentity, instance Instance) ([]string, error) {
	if (identity.Identity == "") == (identity.IdentityRegexp == "") || (identity.OIDCIssuer == "") == (identity.OIDCIssuerRegexp == "") {
		return nil, fmt.Errorf("provide exactly one certificate identity and exactly one OIDC issuer, using exact values or regular expressions")
	}
	args := []string{"verify-blob-attestation", "--bundle", bundlePath, "--type", "slsaprovenance1", SignedTimestampsFlag}
	if instance.TrustedRoot != "" {
		args = append(args, "--trusted-root", instance.TrustedRoot)
	}
	if identity.Identity != "" {
		args = append(args, "--certificate-identity", identity.Identity)
	} else {
		args = append(args, "--certificate-identity-regexp", identity.IdentityRegexp)
	}
	if identity.OIDCIssuer != "" {
		args = append(args, "--certificate-oidc-issuer", identity.OIDCIssuer)
	} else {
		args = append(args, "--certificate-oidc-issuer-regexp", identity.OIDCIssuerRegexp)
	}
	return append(args, checksumsPath), nil
}
