package signing

import (
	"fmt"
)

func BuildSignArgs(checksumsPath, bundlePath, identityToken string, instance Instance) []string {
	args := []string{"sign-blob", "--yes", "--bundle", bundlePath}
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

func BuildVerifyAttestationArgs(checksumsPath, bundlePath string, identity CertificateIdentity, instance Instance) ([]string, error) {
	if (identity.Identity == "") == (identity.IdentityRegexp == "") || (identity.OIDCIssuer == "") == (identity.OIDCIssuerRegexp == "") {
		return nil, fmt.Errorf("provide exactly one certificate identity and exactly one OIDC issuer, using exact values or regular expressions")
	}
	args := []string{"verify-blob-attestation", "--bundle", bundlePath, "--type", "slsaprovenance1", "--use-signed-timestamps"}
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
