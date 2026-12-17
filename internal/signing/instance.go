package signing

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	InstanceProduction = "production"
	InstanceStaging    = "staging"
	InstancePrivate    = "private"

	InstanceEnvVar = "TEESTA_SIGSTORE_INSTANCE"
)

// Instance is the Sigstore deployment cosign signs to and verifies against.
// The zero value is the public production instance.
type Instance struct {
	Name          string
	TrustedRoot   string
	SigningConfig string
}

// ResolveInstance combines --sigstore-instance, TEESTA_SIGSTORE_INSTANCE and
// the files of a private instance. An unknown name is an error rather than a
// silent fallback to production, where signing writes to the public log.
func ResolveInstance(flagValue, envValue, trustedRoot, signingConfig string) (Instance, error) {
	name, origin := flagValue, "--sigstore-instance"
	if name == "" {
		name, origin = envValue, InstanceEnvVar
	}
	if name != "" && name != InstanceProduction && name != InstanceStaging {
		return Instance{}, fmt.Errorf("unknown Sigstore instance %q in %s; use %s or %s", name, origin, InstanceProduction, InstanceStaging)
	}
	if trustedRoot == "" && signingConfig == "" {
		if name == "" {
			name = InstanceProduction
		}
		return Instance{Name: name}, nil
	}
	if name != "" {
		return Instance{}, fmt.Errorf("--trusted-root and --signing-config select a private Sigstore instance and cannot be combined with %s=%s", origin, name)
	}
	if trustedRoot == "" {
		return Instance{}, fmt.Errorf("--signing-config requires --trusted-root, the trusted root of the same private Sigstore instance")
	}
	for _, item := range [][2]string{{"--trusted-root", trustedRoot}, {"--signing-config", signingConfig}} {
		if item[1] == "" {
			continue
		}
		if info, err := os.Stat(item[1]); err != nil || !info.Mode().IsRegular() {
			return Instance{}, fmt.Errorf("%s %q is not a readable file", item[0], item[1])
		}
	}
	return Instance{Name: InstancePrivate, TrustedRoot: trustedRoot, SigningConfig: signingConfig}, nil
}

func (instance Instance) IsProduction() bool {
	return instance.Name == "" || instance.Name == InstanceProduction
}

// CheckSigning reports whether the instance has what cosign needs to sign.
func (instance Instance) CheckSigning() error {
	if instance.Name == InstancePrivate && instance.SigningConfig == "" {
		return fmt.Errorf("signing with a private Sigstore instance requires --signing-config together with --trusted-root")
	}
	return nil
}

// CacheDir is the TUF_ROOT of the instance. Every instance has its own
// directory so that trust material of one is never read for another.
func (instance Instance) CacheDir(toolsDir string) string {
	switch instance.Name {
	case InstanceStaging:
		return filepath.Join(toolsDir, "sigstore-staging")
	case InstancePrivate:
		return filepath.Join(toolsDir, "sigstore-private")
	default:
		return filepath.Join(toolsDir, "sigstore")
	}
}

// InitializeArgs is the cosign command that points the instance's TUF cache
// at its repository, or nil when cosign needs no such step.
func (instance Instance) InitializeArgs() []string {
	if instance.Name == InstanceStaging {
		return []string{"initialize", "--staging"}
	}
	return nil
}

func (instance Instance) Description() string {
	switch instance.Name {
	case InstanceStaging:
		return "the Sigstore staging instance"
	case InstancePrivate:
		return "the private Sigstore instance of " + instance.TrustedRoot
	default:
		return "the Sigstore production instance"
	}
}
