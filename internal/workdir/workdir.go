// Package workdir locates the directory of the working files of TEESTA: the
// pipeline unpacked from the binary, the plugins and the configuration of
// Packer, the trust data of cosign, the digests of verified builder images
// and the snapshot of a payload during a build. Every project of a machine
// shares the directory.
package workdir

import (
	"fmt"
	"os"
	"path/filepath"
)

// EnvVar names another directory than the cache directory of the user.
const EnvVar = "TEESTA_CACHE_DIR"

// Locate returns the directory of the working files as an absolute path and
// creates nothing. It is the value of TEESTA_CACHE_DIR, taken against the
// working directory when it is relative, or else the directory teesta in the
// cache directory of the user. An empty TEESTA_CACHE_DIR counts as unset.
func Locate() (string, error) {
	if value := os.Getenv(EnvVar); value != "" {
		absolute, err := filepath.Abs(value)
		if err != nil {
			return "", fmt.Errorf("resolve %s=%s: %w", EnvVar, value, err)
		}
		return absolute, nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("the directory for the working files of teesta is not known (%v); set %s to a directory", err, EnvVar)
	}
	return filepath.Join(base, "teesta"), nil
}

// Create makes the directory when it does not exist. Only its owner can read
// it: it holds the snapshot of a payload during a build.
func Create(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create the directory for the working files of teesta: %w; %s names another directory", err, EnvVar)
	}
	return nil
}
