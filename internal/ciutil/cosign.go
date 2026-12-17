package ciutil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const DefaultCosignVersion = "3.1.6"

const maxCosignSize = 256 << 20

var cosignVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

var cosignGitVersionPattern = regexp.MustCompile(`(?m)^GitVersion:\s*v?([0-9]+\.[0-9]+\.[0-9]+)\s*$`)

var pinnedCosignChecksums = map[string]string{
	"3.1.6:linux_amd64":  "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6",
	"3.1.6:linux_arm64":  "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334",
	"3.1.6:darwin_amd64": "a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549",
	"3.1.6:darwin_arm64": "0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba",
}

type CosignConfig struct {
	Version     string
	ToolsDir    string
	ReleasesURL string
	SHA256      string
	HTTPClient  *http.Client
}

func (c CosignConfig) normalized() (CosignConfig, error) {
	if c.Version == "" {
		c.Version = DefaultCosignVersion
	}
	if !cosignVersionPattern.MatchString(c.Version) {
		return c, fmt.Errorf("invalid cosign version %q; expected MAJOR.MINOR.PATCH", c.Version)
	}
	if c.ToolsDir == "" {
		c.ToolsDir = ".tools"
	}
	if c.ReleasesURL == "" {
		c.ReleasesURL = "https://github.com/sigstore/cosign/releases/download"
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Minute}
	}
	return c, nil
}

func (c CosignConfig) BinaryPath() (string, error) {
	c, err := c.normalized()
	if err != nil {
		return "", err
	}
	return filepath.Join(c.ToolsDir, "cosign-"+c.Version, "cosign"), nil
}

func CheckCosign(config CosignConfig) error {
	config, err := config.normalized()
	if err != nil {
		return err
	}
	path := filepath.Join(config.ToolsDir, "cosign-"+config.Version, "cosign")
	if err := checkCosignExecutable(context.Background(), path, config.Version); err != nil {
		return fmt.Errorf("cosign %s is unavailable at %s; `teesta sign` and `teesta verify` install it when needed: %w", config.Version, path, err)
	}
	return nil
}

func CheckCosignExecutable(ctx context.Context, path, version string) error {
	if version == "" {
		version = DefaultCosignVersion
	}
	if !cosignVersionPattern.MatchString(version) {
		return fmt.Errorf("invalid cosign version %q; expected MAJOR.MINOR.PATCH", version)
	}
	return checkCosignExecutable(ctx, path, version)
}

func EnsureCosign(ctx context.Context, config CosignConfig) (string, error) {
	config, err := config.normalized()
	if err != nil {
		return "", err
	}
	destination := filepath.Join(config.ToolsDir, "cosign-"+config.Version, "cosign")
	if err := checkCosignExecutable(ctx, destination, config.Version); err == nil {
		return destination, nil
	}

	platform, err := cosignPlatform(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	expectedChecksum := config.SHA256
	if expectedChecksum == "" {
		expectedChecksum = pinnedCosignChecksums[config.Version+":"+platform]
		if expectedChecksum == "" {
			return "", fmt.Errorf("no pinned SHA-256 for cosign %s on %s; set COSIGN_SHA256", config.Version, platform)
		}
	}
	if decoded, decodeErr := hex.DecodeString(expectedChecksum); decodeErr != nil || len(decoded) != sha256.Size {
		return "", errors.New("COSIGN_SHA256 must be a 64-character hexadecimal digest")
	}
	expectedChecksum = strings.ToLower(expectedChecksum)

	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return "", fmt.Errorf("create cosign installation directory: %w", err)
	}
	asset := "cosign-" + strings.ReplaceAll(platform, "_", "-")
	url := strings.TrimRight(config.ReleasesURL, "/") + "/v" + config.Version + "/" + asset
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("create cosign download request: %w", err)
	}
	response, err := config.HTTPClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("download cosign: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download cosign: %s", response.Status)
	}
	if response.ContentLength > maxCosignSize {
		return "", fmt.Errorf("cosign download exceeds %d bytes", maxCosignSize)
	}
	contents, err := io.ReadAll(io.LimitReader(response.Body, maxCosignSize+1))
	if err != nil {
		return "", fmt.Errorf("read cosign download: %w", err)
	}
	if len(contents) == 0 || len(contents) > maxCosignSize {
		return "", fmt.Errorf("cosign download has invalid size %d", len(contents))
	}
	digest := sha256.Sum256(contents)
	if actual := hex.EncodeToString(digest[:]); actual != expectedChecksum {
		return "", fmt.Errorf("cosign checksum mismatch: got %s, want %s", actual, expectedChecksum)
	}

	temporary, err := os.CreateTemp(filepath.Dir(destination), ".cosign-*")
	if err != nil {
		return "", fmt.Errorf("create temporary cosign binary: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0755); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("set cosign permissions: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("write cosign binary: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("sync cosign binary: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", fmt.Errorf("close cosign binary: %w", err)
	}
	if err := checkCosignExecutable(ctx, temporaryPath, config.Version); err != nil {
		return "", fmt.Errorf("verify downloaded cosign binary: %w", err)
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return "", fmt.Errorf("install cosign binary: %w", err)
	}
	return destination, nil
}

func checkCosignExecutable(ctx context.Context, path, version string) error {
	output, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("run cosign version: %s", strings.TrimSpace(string(output)))
	}
	match := cosignGitVersionPattern.FindStringSubmatch(string(output))
	if match == nil {
		return fmt.Errorf("unexpected cosign version output: %s", strings.TrimSpace(string(output)))
	}
	if match[1] != version {
		return fmt.Errorf("cosign reports version %s, want %s", match[1], version)
	}
	return nil
}

func cosignPlatform(goos, goarch string) (string, error) {
	if goos != "linux" && goos != "darwin" {
		return "", fmt.Errorf("cosign downloads are supported on Linux and macOS, not %s", goos)
	}
	if goarch != "amd64" && goarch != "arm64" {
		return "", fmt.Errorf("cosign downloads are not supported on %s/%s", goos, goarch)
	}
	return goos + "_" + goarch, nil
}
