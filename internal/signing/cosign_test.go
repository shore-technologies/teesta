package signing

import (
	"reflect"
	"testing"
)

func TestBuildSignArgs(t *testing.T) {
	got := BuildSignArgs("out/SHA256SUMS", "out/"+BundleFilename, "job-token", Instance{})
	want := []string{"sign-blob", "--yes", "--bundle", "out/" + BundleFilename, "--identity-token", "job-token", "out/SHA256SUMS"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sign args = %#v, want %#v", got, want)
	}
}

func TestBuildVerifyArgs(t *testing.T) {
	got, err := BuildVerifyArgs("out/SHA256SUMS", "out/"+BundleFilename, CertificateIdentity{
		IdentityRegexp: `https://github\.com/.+`,
		OIDCIssuer:     "https://token.actions.githubusercontent.com",
	}, Instance{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"verify-blob", "--bundle", "out/" + BundleFilename,
		"--certificate-identity-regexp", `https://github\.com/.+`,
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
		"out/SHA256SUMS",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("verify args = %#v, want %#v", got, want)
	}
}

func TestBuildAttestArgs(t *testing.T) {
	instance := Instance{Name: InstancePrivate, TrustedRoot: "trust/root.json", SigningConfig: "trust/signing.json"}
	got := BuildAttestArgs("out/SHA256SUMS", "out/provenance.json", "out/provenance.sigstore.json", "token", instance)
	want := []string{
		"attest-blob", "--yes", "--bundle", "out/provenance.sigstore.json", "--statement", "out/provenance.json", "--type", "slsaprovenance1",
		"--signing-config", "trust/signing.json", "--trusted-root", "trust/root.json", "--identity-token", "token", "out/SHA256SUMS",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attest args = %#v, want %#v", got, want)
	}
}

func TestBuildVerifyAttestationArgs(t *testing.T) {
	got, err := BuildVerifyAttestationArgs("out/SHA256SUMS", "out/provenance.sigstore.json", CertificateIdentity{
		IdentityRegexp: `https://github\.com/.+`,
		OIDCIssuer:     "https://token.actions.githubusercontent.com",
	}, Instance{Name: InstancePrivate, TrustedRoot: "trust/root.json"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"verify-blob-attestation", "--bundle", "out/provenance.sigstore.json", "--type", "slsaprovenance1", "--use-signed-timestamps", "--trusted-root", "trust/root.json",
		"--certificate-identity-regexp", `https://github\.com/.+`, "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", "out/SHA256SUMS",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("verify attestation args = %#v, want %#v", got, want)
	}
}

func TestBuildVerifyArgsRequiresOneIdentityAndIssuer(t *testing.T) {
	for _, identity := range []CertificateIdentity{
		{},
		{Identity: "builder@example.test", IdentityRegexp: ".*", OIDCIssuer: "https://issuer.example.test"},
		{Identity: "builder@example.test", OIDCIssuer: "https://issuer.example.test", OIDCIssuerRegexp: ".*"},
	} {
		if _, err := BuildVerifyArgs("SHA256SUMS", BundleFilename, identity, Instance{}); err == nil {
			t.Errorf("invalid identity configuration was accepted: %#v", identity)
		}
	}
}

func TestProductionAndStagingAddNoCosignArguments(t *testing.T) {
	identity := CertificateIdentity{Identity: "builder@example.test", OIDCIssuer: "https://issuer.example.test"}
	wantSign := BuildSignArgs("SHA256SUMS", BundleFilename, "", Instance{})
	wantVerify, err := BuildVerifyArgs("SHA256SUMS", BundleFilename, identity, Instance{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{InstanceProduction, InstanceStaging} {
		instance := Instance{Name: name}
		if got := BuildSignArgs("SHA256SUMS", BundleFilename, "", instance); !reflect.DeepEqual(got, wantSign) {
			t.Errorf("%s sign args = %#v, want %#v", name, got, wantSign)
		}
		got, err := BuildVerifyArgs("SHA256SUMS", BundleFilename, identity, instance)
		if err != nil || !reflect.DeepEqual(got, wantVerify) {
			t.Errorf("%s verify args = %#v (%v), want %#v", name, got, err, wantVerify)
		}
	}
}

func TestPrivateInstancePassesItsFilesToCosign(t *testing.T) {
	instance := Instance{Name: InstancePrivate, TrustedRoot: "trust/trusted_root.json", SigningConfig: "trust/signing_config.json"}
	gotSign := BuildSignArgs("out/SHA256SUMS", "out/"+BundleFilename, "job-token", instance)
	wantSign := []string{
		"sign-blob", "--yes", "--bundle", "out/" + BundleFilename,
		"--signing-config", "trust/signing_config.json", "--trusted-root", "trust/trusted_root.json",
		"--identity-token", "job-token", "out/SHA256SUMS",
	}
	if !reflect.DeepEqual(gotSign, wantSign) {
		t.Fatalf("private sign args = %#v, want %#v", gotSign, wantSign)
	}
	gotVerify, err := BuildVerifyArgs("out/SHA256SUMS", "out/"+BundleFilename, CertificateIdentity{
		Identity:   "builder@example.test",
		OIDCIssuer: "https://issuer.example.test",
	}, instance)
	if err != nil {
		t.Fatal(err)
	}
	wantVerify := []string{
		"verify-blob", "--bundle", "out/" + BundleFilename, "--trusted-root", "trust/trusted_root.json",
		"--certificate-identity", "builder@example.test", "--certificate-oidc-issuer", "https://issuer.example.test",
		"out/SHA256SUMS",
	}
	if !reflect.DeepEqual(gotVerify, wantVerify) {
		t.Fatalf("private verify args = %#v, want %#v", gotVerify, wantVerify)
	}
}
