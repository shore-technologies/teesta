package ciutil

import (
	"archive/zip"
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

const DefaultPackerVersion = "1.16.3"

const maxArchiveSize = 256 << 20

var packerVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

var pinnedPackerChecksums = map[string]string{
	"1.16.3:linux_amd64":  "9d625866a239583652e6ea210234abfd6416a27459cd482e5a03a845b9726d6c",
	"1.16.3:linux_arm64":  "47f27ba2f2b313fc259e549d6bf9512b8f2a10fda9fdf4abd6aff8f267e7a032",
	"1.16.3:darwin_amd64": "b524e8aba9083ecc1945a9c1de28846e141caad36dca8ee6700b24d3bac580b3",
	"1.16.3:darwin_arm64": "ff6184d8c9c633c177d6b6e96965cf735fdfb797d9401d14ab0d7644850a2e08",
}

type PackerConfig struct {
	Version     string
	ToolsDir    string
	ReleasesURL string
	SHA256      string
	HTTPClient  *http.Client
}

func (c PackerConfig) normalized() (PackerConfig, error) {
	if c.Version == "" {
		c.Version = DefaultPackerVersion
	}
	if !packerVersionPattern.MatchString(c.Version) {
		return c, fmt.Errorf("invalid Packer version %q; expected MAJOR.MINOR.PATCH", c.Version)
	}
	if c.ToolsDir == "" {
		c.ToolsDir = ".tools"
	}
	if c.ReleasesURL == "" {
		c.ReleasesURL = "https://releases.hashicorp.com/packer/" + c.Version
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Minute}
	}
	return c, nil
}

func (c PackerConfig) BinaryPath() (string, error) {
	c, err := c.normalized()
	if err != nil {
		return "", err
	}
	return filepath.Join(c.ToolsDir, "packer-"+c.Version, "packer"), nil
}

func CheckPacker(config PackerConfig) error {
	config, err := config.normalized()
	if err != nil {
		return err
	}
	path := filepath.Join(config.ToolsDir, "packer-"+config.Version, "packer")
	if err := verifyPacker(path, config.Version); err != nil {
		return fmt.Errorf("Packer %s is unavailable at %s; `teesta build` and `teesta builder` install it when needed: %w", config.Version, path, err)
	}
	return nil
}

func EnsurePacker(ctx context.Context, config PackerConfig) (string, error) {
	config, err := config.normalized()
	if err != nil {
		return "", err
	}
	destination := filepath.Join(config.ToolsDir, "packer-"+config.Version, "packer")
	if err := verifyPacker(destination, config.Version); err == nil {
		return destination, nil
	}

	platform, err := packerPlatform(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	expectedChecksum := config.SHA256
	if expectedChecksum == "" {
		expectedChecksum = pinnedPackerChecksums[config.Version+":"+platform]
		if expectedChecksum == "" {
			return "", fmt.Errorf("no pinned SHA-256 for Packer %s on %s; set PACKER_SHA256", config.Version, platform)
		}
	}
	if decoded, decodeErr := hex.DecodeString(expectedChecksum); decodeErr != nil || len(decoded) != sha256.Size {
		return "", errors.New("PACKER_SHA256 must be a 64-character hexadecimal digest")
	}
	expectedChecksum = strings.ToLower(expectedChecksum)

	if err := os.MkdirAll(config.ToolsDir, 0755); err != nil {
		return "", fmt.Errorf("create tools directory: %w", err)
	}
	archiveName := fmt.Sprintf("packer_%s_%s.zip", config.Version, platform)
	archiveURL := strings.TrimRight(config.ReleasesURL, "/") + "/" + archiveName
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL, nil)
	if err != nil {
		return "", fmt.Errorf("create Packer download request: %w", err)
	}
	response, err := config.HTTPClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("download Packer %s: %w", config.Version, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download Packer %s: server returned %s", config.Version, response.Status)
	}

	archiveFile, err := os.CreateTemp(config.ToolsDir, ".packer-download-*.zip")
	if err != nil {
		return "", fmt.Errorf("create temporary Packer archive: %w", err)
	}
	archivePath := archiveFile.Name()
	defer os.Remove(archivePath)
	archiveSize, err := io.Copy(archiveFile, io.LimitReader(response.Body, maxArchiveSize+1))
	if err != nil {
		archiveFile.Close()
		return "", fmt.Errorf("save Packer archive: %w", err)
	}
	if archiveSize > maxArchiveSize {
		archiveFile.Close()
		return "", fmt.Errorf("Packer archive exceeds the %d-byte size limit", maxArchiveSize)
	}
	if err := archiveFile.Sync(); err != nil {
		archiveFile.Close()
		return "", fmt.Errorf("sync Packer archive: %w", err)
	}
	if _, err := archiveFile.Seek(0, io.SeekStart); err != nil {
		archiveFile.Close()
		return "", fmt.Errorf("read Packer archive: %w", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, archiveFile); err != nil {
		archiveFile.Close()
		return "", fmt.Errorf("hash Packer archive: %w", err)
	}
	if err := archiveFile.Close(); err != nil {
		return "", fmt.Errorf("close Packer archive: %w", err)
	}
	actualChecksum := hex.EncodeToString(hash.Sum(nil))
	if actualChecksum != expectedChecksum {
		return "", fmt.Errorf("Packer archive checksum mismatch: expected %s, got %s", expectedChecksum, actualChecksum)
	}

	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", fmt.Errorf("open Packer archive: %w", err)
	}
	defer reader.Close()
	var packerFile *zip.File
	for _, file := range reader.File {
		if file.Name == "packer" {
			packerFile = file
			break
		}
	}
	if packerFile == nil || packerFile.Mode()&os.ModeSymlink != 0 || packerFile.FileInfo().IsDir() {
		return "", errors.New("Packer archive does not contain a regular `packer` file")
	}
	if packerFile.UncompressedSize64 > maxArchiveSize {
		return "", errors.New("Packer binary exceeds the extraction size limit")
	}
	input, err := packerFile.Open()
	if err != nil {
		return "", fmt.Errorf("open Packer binary in archive: %w", err)
	}
	defer input.Close()

	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return "", fmt.Errorf("create Packer install directory: %w", err)
	}
	installedFile, err := os.CreateTemp(filepath.Dir(destination), ".packer-install-*")
	if err != nil {
		return "", fmt.Errorf("create temporary Packer binary: %w", err)
	}
	installedPath := installedFile.Name()
	defer os.Remove(installedPath)
	if _, err := io.Copy(installedFile, io.LimitReader(input, maxArchiveSize+1)); err != nil {
		installedFile.Close()
		return "", fmt.Errorf("extract Packer binary: %w", err)
	}
	if err := installedFile.Chmod(0755); err != nil {
		installedFile.Close()
		return "", fmt.Errorf("make Packer executable: %w", err)
	}
	if err := installedFile.Close(); err != nil {
		return "", fmt.Errorf("close extracted Packer binary: %w", err)
	}
	if err := verifyPacker(installedPath, config.Version); err != nil {
		return "", fmt.Errorf("downloaded Packer binary is invalid: %w", err)
	}
	if err := os.Rename(installedPath, destination); err != nil {
		return "", fmt.Errorf("install Packer at %s: %w", destination, err)
	}
	return destination, nil
}

func verifyPacker(path, version string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return errors.New("file is not an executable regular file")
	}
	output, err := exec.Command(path, "version").Output()
	if err != nil {
		return fmt.Errorf("run Packer version command: %w", err)
	}
	firstLine := strings.SplitN(string(output), "\n", 2)[0]
	if firstLine != "Packer v"+version {
		return fmt.Errorf("expected Packer v%s, got %q", version, firstLine)
	}
	return nil
}

func packerPlatform(goos, goarch string) (string, error) {
	var operatingSystem string
	switch goos {
	case "linux":
		operatingSystem = "linux"
	case "darwin":
		operatingSystem = "darwin"
	default:
		return "", fmt.Errorf("unsupported Packer host operating system: %s", goos)
	}

	var architecture string
	switch goarch {
	case "amd64":
		architecture = "amd64"
	case "arm64":
		architecture = "arm64"
	default:
		return "", fmt.Errorf("unsupported Packer host architecture: %s", goarch)
	}
	return operatingSystem + "_" + architecture, nil
}
