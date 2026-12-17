package sevsnp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-sev-guest/verify/trust"
)

const collateralMaxAge = 24 * time.Hour

type CachedGetter struct {
	ToolsDir      string
	CollateralDir string
	Offline       bool
	Client        *http.Client
}

func CacheFilename(rawURL string) string {
	digest := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(digest[:]) + ".bin"
}

func (getter CachedGetter) Get(rawURL string) ([]byte, error) {
	return getter.GetContext(context.Background(), rawURL)
}

func (getter CachedGetter) GetContext(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "kdsintf.amd.com" {
		return nil, fmt.Errorf("refusing non-AMD collateral URL %q", rawURL)
	}
	directory := getter.CollateralDir
	if directory == "" {
		toolsDir := getter.ToolsDir
		if toolsDir == "" {
			toolsDir = ".tools"
		}
		directory = filepath.Join(toolsDir, "attestation", "amd")
	}
	cachePath := filepath.Join(directory, CacheFilename(rawURL))
	data, statErr := os.ReadFile(cachePath)
	if statErr == nil {
		info, err := os.Stat(cachePath)
		if err != nil {
			return nil, fmt.Errorf("inspect AMD collateral cache: %w", err)
		}
		if getter.Offline || time.Since(info.ModTime()) < collateralMaxAge {
			return data, nil
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read AMD collateral cache: %w", statErr)
	}
	if getter.Offline {
		return nil, fmt.Errorf("AMD collateral %s is not present in the offline cache", CacheFilename(rawURL))
	}
	client := getter.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create AMD collateral request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch AMD collateral: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch AMD collateral: HTTP %s", response.Status)
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read AMD collateral response: %w", err)
	}
	if len(data) > 8<<20 {
		return nil, errors.New("AMD collateral response exceeds 8 MiB")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create AMD collateral cache: %w", err)
	}
	if err := writeCacheFile(cachePath, data); err != nil {
		return nil, err
	}
	return data, nil
}

func writeCacheFile(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".collateral-*")
	if err != nil {
		return fmt.Errorf("create temporary AMD collateral cache: %w", err)
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set AMD collateral cache permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write AMD collateral cache: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync AMD collateral cache: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close AMD collateral cache: %w", err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("replace AMD collateral cache: %w", err)
	}
	return nil
}

var _ trust.HTTPSGetter = CachedGetter{}
var _ trust.ContextHTTPSGetter = CachedGetter{}

func (getter CachedGetter) String() string {
	directory := getter.CollateralDir
	if directory == "" {
		toolsDir := getter.ToolsDir
		if toolsDir == "" {
			toolsDir = ".tools"
		}
		directory = filepath.Join(toolsDir, "attestation", "amd")
	}
	if getter.Offline {
		return "offline AMD collateral at " + directory
	}
	return "cached AMD collateral at " + directory + " (" + strings.TrimSpace(collateralMaxAge.String()) + " lifetime)"
}
