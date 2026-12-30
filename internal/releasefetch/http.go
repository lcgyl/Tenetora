package releasefetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/http/httpproxy"
)

const maxDownloadURLBytes = 4096
const maxDownloadRedirects = 5
const downloadTimeout = 90 * time.Second

// DownloadError describes an observed transfer failure without retaining URLs,
// proxy credentials, response bodies or transport errors that may contain them.
// HTTPStatus is populated only when an HTTP response was actually observed.
type DownloadError struct {
	Code       string
	HTTPStatus int
}

func (e *DownloadError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("release ZIP download failed: %s (HTTP %d)", e.Code, e.HTTPStatus)
	}
	return "release ZIP download failed: " + e.Code
}

func (e *DownloadError) Unwrap() error {
	switch e.Code {
	case "canceled":
		return context.Canceled
	case "timeout":
		return context.DeadlineExceeded
	}
	return nil
}

// DownloadZIP acquires bounded, unauthenticated bytes only. HTTPS transport is
// not release authority: the caller must pass these bytes and an independently
// supplied manifest pin through VerifyZIP/OpenZIPBytes before any installation.
// The function performs no target, file, state, configuration or environment writes.
func DownloadZIP(ctx context.Context, rawURL string) ([]byte, error) {
	if _, err := downloadURL(rawURL); err != nil {
		return nil, err
	}
	transport, err := downloadTransport()
	if err != nil {
		return nil, err
	}
	return downloadZIP(ctx, rawURL, transport, downloadTimeout)
}

func downloadURL(raw string) (*url.URL, error) {
	invalid := func() (*url.URL, error) { return nil, &DownloadError{Code: "invalid-url"} }
	if raw == "" || len(raw) > maxDownloadURLBytes || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return invalid()
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return invalid()
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return invalid()
		}
	}
	u.Scheme = "https"
	return u, nil
}

func downloadTransport() (*http.Transport, error) {
	// FromEnvironment takes a fresh snapshot rather than net/http's process-wide
	// cached environment. Match its lowercase-first precedence for ALL_PROXY.
	all := os.Getenv("all_proxy")
	if all == "" {
		all = os.Getenv("ALL_PROXY")
	}
	proxy, err := downloadProxy(*httpproxy.FromEnvironment(), all)
	if err != nil {
		return nil, err
	}
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}, nil
}

func downloadProxy(cfg httpproxy.Config, all string) (func(*http.Request) (*url.URL, error), error) {
	if cfg.HTTPProxy == "" {
		cfg.HTTPProxy = all
	}
	if cfg.HTTPSProxy == "" {
		cfg.HTTPSProxy = all
	}
	// Official ProxyFunc ignores malformed configured URLs. A valid sentinel
	// lets the official protocol/NO_PROXY/CGI decision run before validating
	// only the selected real value. The sentinel is never returned or dialled.
	probe := (&httpproxy.Config{
		HTTPProxy:  "http://tenetora-proxy-probe.invalid",
		HTTPSProxy: "http://tenetora-proxy-probe.invalid",
		NoProxy:    cfg.NoProxy,
		CGI:        cfg.CGI,
	}).ProxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		var active string
		switch req.URL.Scheme {
		case "https":
			active = cfg.HTTPSProxy
		case "http":
			active = cfg.HTTPProxy
		}
		if active == "" {
			return nil, nil
		}
		selected, err := probe(req.URL)
		if err != nil {
			return nil, &DownloadError{Code: "proxy-configuration"}
		}
		if selected == nil {
			return nil, nil
		}
		return activeDownloadProxy(active)
	}, nil
}

func activeDownloadProxy(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 || u.Hostname() == "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || u.Path != "" && u.Path != "/" {
		return nil, &DownloadError{Code: "proxy-configuration"}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return nil, &DownloadError{Code: "proxy-configuration"}
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, &DownloadError{Code: "proxy-configuration"}
		}
	}
	return u, nil
}

// The transport/timeout parameters are private test seams. Production always
// constructs the transport above with ordinary system roots and finite timeouts;
// tests may add their local httptest CA without introducing a product TLS bypass.
func downloadZIP(ctx context.Context, rawURL string, transport *http.Transport, timeout time.Duration) ([]byte, error) {
	return downloadBounded(ctx, rawURL, transport, timeout, MaxArchiveBytes)
}

// DownloadMetadata uses the identical proxy/TLS/redirect/status transport with
// a small explicit metadata budget. It never adopts bytes as release authority.
func DownloadMetadata(ctx context.Context, rawURL string, maximum int64) ([]byte, error) {
	if maximum < 1 || maximum > 1024*1024 {
		return nil, &DownloadError{Code: "metadata-limit"}
	}
	if _, err := downloadURL(rawURL); err != nil {
		return nil, err
	}
	transport, err := downloadTransport()
	if err != nil {
		return nil, err
	}
	return downloadBounded(ctx, rawURL, transport, downloadTimeout, maximum)
}

func downloadBounded(ctx context.Context, rawURL string, transport *http.Transport, timeout time.Duration, maximum int64) ([]byte, error) {
	u, err := downloadURL(rawURL)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxDownloadRedirects {
				return &DownloadError{Code: "redirect"}
			}
			if _, err := downloadURL(req.URL.String()); err != nil {
				return &DownloadError{Code: "redirect"}
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, &DownloadError{Code: "invalid-request"}
	}
	req.Header.Set("User-Agent", "Tenetora-Upgrader/1")
	req.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(req)
	if err != nil {
		return nil, downloadFailure(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &DownloadError{Code: "http-status", HTTPStatus: response.StatusCode}
	}
	if response.ContentLength > maximum {
		return nil, &DownloadError{Code: "too-large", HTTPStatus: response.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &DownloadError{Code: "incomplete", HTTPStatus: response.StatusCode}
		}
		return nil, downloadFailure(ctx, err)
	}
	if int64(len(raw)) > maximum {
		return nil, &DownloadError{Code: "too-large", HTTPStatus: response.StatusCode}
	}
	if response.ContentLength >= 0 && int64(len(raw)) != response.ContentLength {
		return nil, &DownloadError{Code: "incomplete", HTTPStatus: response.StatusCode}
	}
	if err := ctx.Err(); err != nil {
		return nil, downloadFailure(ctx, err)
	}
	return raw, nil
}

func downloadFailure(ctx context.Context, err error) *DownloadError {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return &DownloadError{Code: "canceled"}
	}
	var timeout net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return &DownloadError{Code: "timeout"}
	}
	var classified *DownloadError
	if errors.As(err, &classified) {
		return &DownloadError{Code: classified.Code, HTTPStatus: classified.HTTPStatus}
	}
	return &DownloadError{Code: "transport"}
}
