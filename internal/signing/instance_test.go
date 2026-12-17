package signing

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestResolveInstanceDefaultsToProduction(t *testing.T) {
	instance, err := ResolveInstance("", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if instance.Name != InstanceProduction || !instance.IsProduction() || instance.InitializeArgs() != nil {
		t.Fatalf("default instance = %#v", instance)
	}
	if !(Instance{}).IsProduction() || (Instance{}).CacheDir(".tools") != filepath.Join(".tools", "sigstore") {
		t.Fatal("the zero Instance is not the production instance with the existing trust cache")
	}
}

func TestResolveInstanceStagingByFlagOrEnvironment(t *testing.T) {
	for _, test := range []struct {
		name, flagValue, envValue, want string
	}{
		{"flag", InstanceStaging, "", InstanceStaging},
		{"environment", "", InstanceStaging, InstanceStaging},
		{"flag overrides environment", InstanceProduction, InstanceStaging, InstanceProduction},
		{"flag selects staging over environment", InstanceStaging, InstanceProduction, InstanceStaging},
	} {
		t.Run(test.name, func(t *testing.T) {
			instance, err := ResolveInstance(test.flagValue, test.envValue, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if instance.Name != test.want {
				t.Fatalf("instance = %q, want %q", instance.Name, test.want)
			}
		})
	}
	staging := Instance{Name: InstanceStaging}
	if staging.IsProduction() || !reflect.DeepEqual(staging.InitializeArgs(), []string{"initialize", "--staging"}) {
		t.Fatalf("staging instance is not initialized with cosign's staging TUF repository: %#v", staging.InitializeArgs())
	}
}

func TestResolveInstanceRejectsUnknownNames(t *testing.T) {
	for _, test := range []struct{ flagValue, envValue, want string }{
		{"stagin", "", "--sigstore-instance"},
		{"", "Staging", InstanceEnvVar},
		{"private", "", "--sigstore-instance"},
	} {
		_, err := ResolveInstance(test.flagValue, test.envValue, "", "")
		if err == nil || !strings.Contains(err.Error(), "unknown Sigstore instance") || !strings.Contains(err.Error(), test.want) {
			t.Errorf("ResolveInstance(%q, %q) = %v, want an unknown-instance error naming %s", test.flagValue, test.envValue, err, test.want)
		}
	}
}

func TestResolveInstancePrivateFiles(t *testing.T) {
	dir := t.TempDir()
	trustedRoot := filepath.Join(dir, "trusted_root.json")
	signingConfig := filepath.Join(dir, "signing_config.json")
	for _, file := range []string{trustedRoot, signingConfig} {
		if err := os.WriteFile(file, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	instance, err := ResolveInstance("", "", trustedRoot, signingConfig)
	if err != nil {
		t.Fatal(err)
	}
	if instance.Name != InstancePrivate || instance.TrustedRoot != trustedRoot || instance.SigningConfig != signingConfig || instance.IsProduction() {
		t.Fatalf("private instance = %#v", instance)
	}
	if err := instance.CheckSigning(); err != nil {
		t.Fatalf("private instance with both files cannot sign: %v", err)
	}

	verifyOnly, err := ResolveInstance("", "", trustedRoot, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOnly.CheckSigning(); err == nil || !strings.Contains(err.Error(), "--signing-config") {
		t.Fatalf("signing without a signing config was accepted: %v", err)
	}

	for _, test := range []struct {
		name, flagValue, envValue, trustedRoot, signingConfig, want string
	}{
		{"signing config alone", "", "", "", signingConfig, "requires --trusted-root"},
		{"staging flag", InstanceStaging, "", trustedRoot, "", "cannot be combined"},
		{"staging environment", "", InstanceStaging, trustedRoot, signingConfig, "cannot be combined"},
		{"production flag", InstanceProduction, "", trustedRoot, "", "cannot be combined"},
		{"missing trusted root", "", "", filepath.Join(dir, "absent.json"), "", "--trusted-root"},
		{"missing signing config", "", "", trustedRoot, filepath.Join(dir, "absent.json"), "--signing-config"},
		{"directory", "", "", dir, "", "not a readable file"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ResolveInstance(test.flagValue, test.envValue, test.trustedRoot, test.signingConfig)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, test.want)
			}
		})
	}
}

func TestEveryInstanceHasItsOwnTrustCache(t *testing.T) {
	seen := map[string]string{}
	for _, instance := range []Instance{
		{Name: InstanceProduction},
		{Name: InstanceStaging},
		{Name: InstancePrivate, TrustedRoot: "trusted_root.json"},
	} {
		dir := instance.CacheDir(".tools")
		if other, duplicate := seen[dir]; duplicate {
			t.Fatalf("%s and %s share the trust cache %s", instance.Name, other, dir)
		}
		seen[dir] = instance.Name
		if filepath.Dir(dir) != ".tools" {
			t.Errorf("%s trust cache %s is not inside the tools directory", instance.Name, dir)
		}
	}
	if got := (Instance{Name: InstanceProduction}).CacheDir(".tools"); got != filepath.Join(".tools", "sigstore") {
		t.Fatalf("production trust cache moved to %s", got)
	}
}
