package azurevtpm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// The instance metadata service of Azure: a link-local address that the
// host answers, reached without a proxy and without TLS.
const (
	metadataHost = "169.254.169.254"
	// TDQuoteURL takes a TD report and returns the TD quote that the
	// quoting enclave of the host issued for it (az-tdx-vtpm, imds.rs).
	TDQuoteURL = "http://" + metadataHost + "/acc/tdquote"
	// VCEKURL returns the certificate of the VCEK of the host and its chain
	// (az-snp-vtpm, imds.rs; cvm-guest-attestation.md of Microsoft).
	VCEKURL = "http://" + metadataHost + "/metadata/THIM/amd/certification"

	metadataConnectTimeout = 2 * time.Second
	metadataTimeout        = 15 * time.Second
	maxMetadataResponse    = 64 << 10
)

// HTTPClient sends a request to the instance metadata service.
type HTTPClient interface {
	Do(request *http.Request) (*http.Response, error)
}

// metadataClient reaches the instance metadata service and nothing else: it
// connects to the link-local address only, uses no proxy and follows no
// redirect.
func metadataClient() *http.Client {
	dialer := &net.Dialer{Timeout: metadataConnectTimeout}
	return &http.Client{
		Timeout: metadataTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != metadataHost+":80" {
					return nil, fmt.Errorf("refusing to connect to %s: only the instance metadata service at %s is contacted", address, metadataHost)
				}
				return dialer.DialContext(ctx, "tcp4", address)
			},
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: metadataTimeout,
		},
	}
}

// metadata sends one request to the instance metadata service and returns
// the body of a response with status 200.
func metadata(ctx context.Context, client HTTPClient, method, url string, body []byte) ([]byte, error) {
	if client == nil {
		return nil, errors.New("no client for the instance metadata service is configured")
	}
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Metadata", "true")
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the service answered with status %d", response.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maxMetadataResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read the response: %w", err)
	}
	if len(content) > maxMetadataResponse {
		return nil, fmt.Errorf("the response exceeds %d bytes", maxMetadataResponse)
	}
	return content, nil
}

// tdQuote asks the instance metadata service for the TD quote of a TD
// report. Nothing but the report is sent.
func tdQuote(ctx context.Context, client HTTPClient, report []byte) ([]byte, error) {
	request, err := json.Marshal(map[string]string{"report": base64.RawURLEncoding.EncodeToString(report)})
	if err != nil {
		return nil, err
	}
	content, err := metadata(ctx, client, http.MethodPost, TDQuoteURL, request)
	if err != nil {
		return nil, err
	}
	var response struct {
		Quote string `json:"quote"`
	}
	if err := json.Unmarshal(content, &response); err != nil {
		return nil, fmt.Errorf("the response is not a JSON document: %v", err)
	}
	quote, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(response.Quote, "="))
	if err != nil || len(quote) == 0 {
		return nil, errors.New("the response holds no quote in base64url")
	}
	if len(quote) > maxEndorsementSize {
		return nil, fmt.Errorf("the quote of the response has %d bytes, more than %d", len(quote), maxEndorsementSize)
	}
	return quote, nil
}

// vcekCertificate asks the instance metadata service for the certificate
// of the VCEK of the host and returns it in DER.
func vcekCertificate(ctx context.Context, client HTTPClient) ([]byte, error) {
	content, err := metadata(ctx, client, http.MethodGet, VCEKURL, nil)
	if err != nil {
		return nil, err
	}
	var response struct {
		Certificate string `json:"vcekCert"`
	}
	if err := json.Unmarshal(content, &response); err != nil {
		return nil, fmt.Errorf("the response is not a JSON document: %v", err)
	}
	block, _ := pem.Decode([]byte(response.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the response holds no certificate of the VCEK in PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("the certificate of the VCEK of the response: %v", err)
	}
	if len(block.Bytes) > maxEndorsementSize {
		return nil, fmt.Errorf("the certificate of the response has %d bytes, more than %d", len(block.Bytes), maxEndorsementSize)
	}
	return block.Bytes, nil
}
