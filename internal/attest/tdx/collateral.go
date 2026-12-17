package tdx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/verify/trust"
)

const collateralMaxAge = 24 * time.Hour

// The hosts of Intel's provisioning certification service: the API that
// serves TCB info, the QE identity and the PCK CRL, and the host of the root
// CA CRL.
const (
	pcsHost         = "api.trustedservices.intel.com"
	certificateHost = "certificates.trustedservices.intel.com"
)

// CachedGetter fetches collateral from Intel's provisioning certification
// service and keeps it under <ToolsDir>/attestation/intel, or reads it from
// CollateralDir alone when Offline is set. What it returns is not trusted:
// the verifier checks Intel's signature on every item.
type CachedGetter struct {
	ToolsDir      string
	CollateralDir string
	Offline       bool
	Client        *http.Client
	// Context ends a download early.
	Context context.Context
	// failure is the last error of Get and the URL that it concerns.
	failure    error
	failureURL string
}

// cachedResponse is a cache file: the body of a response and the headers
// that carry the certificates of its issuer.
type cachedResponse struct {
	URL    string              `json:"url"`
	Header map[string][]string `json:"header,omitempty"`
	Body   []byte              `json:"body"`
}

func CacheFilename(rawURL string) string {
	digest := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(digest[:]) + ".json"
}

func (getter *CachedGetter) directory() string {
	if getter.CollateralDir != "" {
		return getter.CollateralDir
	}
	toolsDir := getter.ToolsDir
	if toolsDir == "" {
		toolsDir = ".tools"
	}
	return filepath.Join(toolsDir, "attestation", "intel")
}

// Get returns the headers and the body of the response for the URL.
func (getter *CachedGetter) Get(rawURL string) (map[string][]string, []byte, error) {
	header, body, err := getter.get(rawURL)
	if err != nil {
		getter.failure, getter.failureURL = err, rawURL
	}
	return header, body, err
}

func (getter *CachedGetter) get(rawURL string) (map[string][]string, []byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || (parsed.Host != pcsHost && parsed.Host != certificateHost) {
		return nil, nil, fmt.Errorf("refusing non-Intel collateral URL %q", rawURL)
	}
	ctx := getter.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	directory := getter.directory()
	cachePath := filepath.Join(directory, CacheFilename(rawURL))
	data, readErr := os.ReadFile(cachePath)
	if readErr == nil {
		info, err := os.Stat(cachePath)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect Intel collateral cache: %w", err)
		}
		if getter.Offline || time.Since(info.ModTime()) < collateralMaxAge {
			var cached cachedResponse
			if err := json.Unmarshal(data, &cached); err != nil {
				return nil, nil, fmt.Errorf("Intel collateral cache file %s is damaged: %v", cachePath, err)
			}
			if cached.URL != rawURL {
				return nil, nil, fmt.Errorf("Intel collateral cache file %s holds the response for another URL", cachePath)
			}
			return cached.Header, cached.Body, nil
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read Intel collateral cache: %w", readErr)
	}
	if getter.Offline {
		return nil, nil, fmt.Errorf("Intel collateral %s (%s) is not present in the offline cache %s", rawURL, CacheFilename(rawURL), directory)
	}
	client := getter.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create Intel collateral request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Intel collateral: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetch Intel collateral %s: HTTP %s", rawURL, response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read Intel collateral response: %w", err)
	}
	if len(body) > 8<<20 {
		return nil, nil, errors.New("Intel collateral response exceeds 8 MiB")
	}
	header := issuerHeaders(response.Header)
	if err := StoreCollateral(directory, rawURL, header, body); err != nil {
		return nil, nil, err
	}
	return header, body, nil
}

// issuerHeaders keeps the headers that carry an issuer certificate chain.
func issuerHeaders(header http.Header) map[string][]string {
	kept := map[string][]string{}
	for name, values := range header {
		if strings.HasSuffix(http.CanonicalHeaderKey(name), "Issuer-Chain") {
			kept[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}
	return kept
}

// StoreCollateral writes one response of Intel's provisioning certification
// service into a collateral directory, as the cache keeps it. It fills a
// directory for offline verification.
func StoreCollateral(directory, rawURL string, header map[string][]string, body []byte) error {
	data, err := json.Marshal(cachedResponse{URL: rawURL, Header: issuerHeaders(header), Body: body})
	if err != nil {
		return fmt.Errorf("encode Intel collateral cache: %w", err)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create Intel collateral cache: %w", err)
	}
	return writeCacheFile(filepath.Join(directory, CacheFilename(rawURL)), data)
}

func writeCacheFile(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".collateral-*")
	if err != nil {
		return fmt.Errorf("create temporary Intel collateral cache: %w", err)
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set Intel collateral cache permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write Intel collateral cache: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync Intel collateral cache: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close Intel collateral cache: %w", err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("replace Intel collateral cache: %w", err)
	}
	return nil
}

var _ trust.HTTPSGetter = (*CachedGetter)(nil)

func (getter *CachedGetter) String() string {
	if getter.Offline {
		return "offline Intel collateral at " + getter.directory()
	}
	return "cached Intel collateral at " + getter.directory() + " (" + strings.TrimSpace(collateralMaxAge.String()) + " lifetime)"
}
