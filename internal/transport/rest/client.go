// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package rest implements a RouterOS v7 HTTPS REST API client satisfying
// transport.Transport, along with batched monitor fallback helpers.
package rest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/transport"
)

// MaxResponseBytes caps the size of any single REST response body read into
// memory (16 MiB).
const MaxResponseBytes = 16 << 20

const (
	defaultDialTimeout = 5 * time.Second
	maxErrorBodyBytes  = 256
)

// ErrNoSuchItem indicates RouterOS returned HTTP 400 with "no such item",
// typically during dynamic interface churn between listing and monitoring.
var ErrNoSuchItem = errors.New("rest: no such item")

// APIError represents an HTTP error response returned by the RouterOS REST API.
type APIError struct {
	StatusCode int
	ErrorCode  int
	Message    string
	Detail     string
	Body       string
	Err        error
}

// Error formats the API error concisely without leaking credentials.
func (e *APIError) Error() string {
	var parts []string
	parts = append(parts, fmt.Sprintf("rest: HTTP %d", e.StatusCode))
	if e.Message != "" {
		parts = append(parts, e.Message)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	} else if e.Message == "" && e.Body != "" {
		parts = append(parts, e.Body)
	}
	return strings.Join(parts, ": ")
}

// Unwrap returns the classified sentinel error, if any.
func (e *APIError) Unwrap() error {
	return e.Err
}

// ClientOptions configures a RouterOS v7 REST Client.
type ClientOptions struct {
	Address        string
	Username       config.Secret
	Password       config.Secret
	TLS            config.TLSConfig
	AllowHTTP      bool
	RequestTimeout time.Duration
}

// Client implements transport.Transport over the RouterOS v7 REST API using
// HTTP/1.1 keep-alive connections.
type Client struct {
	scheme         string
	host           string
	username       config.Secret
	password       config.Secret
	basicAuthToken config.Secret
	requestTimeout time.Duration
	httpClient     *http.Client
}

// NewClient validates options and constructs a dedicated REST client for a
// single router.
func NewClient(opts ClientOptions) (*Client, error) {
	scheme, host, err := parseBaseAddress(opts.Address, opts.AllowHTTP)
	if err != nil {
		return nil, err
	}

	tlsCfg, err := buildTLSConfig(opts.TLS)
	if err != nil {
		return nil, err
	}

	dialTimeout := defaultDialTimeout
	if opts.RequestTimeout > 0 && opts.RequestTimeout < dialTimeout {
		dialTimeout = opts.RequestTimeout
	}

	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}

	var basicAuthToken config.Secret
	if opts.Username.Raw() != "" || opts.Password.Raw() != "" {
		raw := opts.Username.Raw() + ":" + opts.Password.Raw()
		basicAuthToken = config.Secret(base64.StdEncoding.EncodeToString([]byte(raw)))
	}

	return &Client{
		scheme:         scheme,
		host:           host,
		username:       opts.Username,
		password:       opts.Password,
		basicAuthToken: basicAuthToken,
		requestTimeout: opts.RequestTimeout,
		httpClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Get sends an HTTP GET request to /rest<path> with optional query parameters.
func (c *Client) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	return c.do(ctx, http.MethodGet, path, query, nil)
}

// Post sends an HTTP POST request with a JSON body to /rest<path>.
func (c *Client) Post(ctx context.Context, path string, body any) ([]byte, error) {
	var payload []byte
	if body == nil {
		payload = []byte("{}")
	} else {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("rest: marshal POST %s body: %w", path, err)
		}
	}
	return c.do(ctx, http.MethodPost, path, nil, payload)
}

// Close closes idle keep-alive connections held by the underlying HTTP client.
func (c *Client) Close() error {
	c.httpClient.CloseIdleConnections()
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte) ([]byte, error) {
	if c.requestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.requestTimeout)
		defer cancel()
	}

	u := c.buildURL(path, query)

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("rest: build %s %s request: %s", method, path, c.scrub(err.Error()))
	}
	// Preserve unencoded '*' in RouterOS .id segments (e.g. /ip/address/*1).
	req.URL = u
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(c.username.Raw(), c.password.Raw())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rest: %s %s: %s", method, path, c.scrub(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("rest: reading %s %s response: %s", method, path, c.scrub(err.Error()))
	}
	if len(data) > MaxResponseBytes {
		return nil, fmt.Errorf("rest: %s %s: response body exceeds limit of %d bytes", method, path, MaxResponseBytes)
	}

	if resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		return nil, fmt.Errorf("rest: %s %s: unexpected redirect (HTTP %d)", method, path, resp.StatusCode)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return nil, c.classifyError(resp.StatusCode, data)
	}
	return data, nil
}

func (c *Client) buildURL(path string, query url.Values) *url.URL {
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	fullPath := "/rest" + path
	rawPath := escapePathPreservingStar(fullPath)

	u := &url.URL{
		Scheme:  c.scheme,
		Host:    c.host,
		Path:    fullPath,
		RawPath: rawPath,
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u
}

func escapePathPreservingStar(path string) string {
	parts := strings.Split(path, "/")
	for i, seg := range parts {
		escaped := url.PathEscape(seg)
		escaped = strings.ReplaceAll(escaped, "%2A", "*")
		escaped = strings.ReplaceAll(escaped, "%2a", "*")
		parts[i] = escaped
	}
	return strings.Join(parts, "/")
}

type routerOSErrorBody struct {
	Error   int    `json:"error"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
}

func (c *Client) classifyError(status int, data []byte) error {
	var parsed routerOSErrorBody
	_ = json.Unmarshal(data, &parsed)

	apiErr := &APIError{
		StatusCode: status,
		ErrorCode:  parsed.Error,
		Message:    c.scrub(parsed.Message),
		Detail:     c.scrub(parsed.Detail),
	}
	if parsed.Message == "" && parsed.Detail == "" && len(data) > 0 {
		snippet := data
		if len(snippet) > maxErrorBodyBytes {
			snippet = snippet[:maxErrorBodyBytes]
		}
		apiErr.Body = c.scrub(strings.TrimSpace(string(snippet)))
	}

	detailLower := strings.ToLower(parsed.Detail)
	msgLower := strings.ToLower(parsed.Message)

	switch status {
	case http.StatusUnauthorized:
		apiErr.Err = transport.ErrUnauthorized
	case http.StatusForbidden:
		apiErr.Err = transport.ErrForbidden
	case http.StatusNotFound:
		apiErr.Err = transport.ErrNotFound
	case http.StatusBadRequest:
		switch {
		case strings.Contains(detailLower, "no such command"):
			apiErr.Err = transport.ErrNotSupported
		case strings.Contains(detailLower, "session closed"):
			apiErr.Err = transport.ErrSessionClosed
		case strings.Contains(detailLower, "no such item"):
			apiErr.Err = ErrNoSuchItem
		}
	case http.StatusInternalServerError:
		if strings.Contains(detailLower, "not allowed") ||
			strings.Contains(detailLower, "not enough permissions") ||
			strings.Contains(msgLower, "not allowed") ||
			strings.Contains(msgLower, "not enough permissions") {
			apiErr.Err = transport.ErrForbidden
		}
	}

	return apiErr
}

func (c *Client) scrub(s string) string {
	if s == "" {
		return s
	}
	if tok := c.basicAuthToken.Raw(); tok != "" {
		s = strings.ReplaceAll(s, tok, "[REDACTED]")
	}
	if pw := c.password.Raw(); pw != "" {
		s = strings.ReplaceAll(s, pw, "[REDACTED]")
	}
	return s
}

func parseBaseAddress(address string, allowHTTP bool) (scheme, host string, err error) {
	if strings.TrimSpace(address) == "" {
		return "", "", errors.New("rest: address must not be empty")
	}

	if strings.Contains(address, "://") {
		u, err := url.Parse(address)
		if err != nil {
			return "", "", errors.New("rest: invalid address")
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			scheme = "https"
		case "http":
			if !allowHTTP {
				return "", "", errors.New("rest: plain http scheme is disabled; set allow_http: true to permit it")
			}
			scheme = "http"
		default:
			return "", "", fmt.Errorf("rest: unsupported URL scheme %q", u.Scheme)
		}
		if err := validateParsedBaseURL(u); err != nil {
			return "", "", err
		}
		return scheme, u.Host, nil
	}

	if allowHTTP {
		scheme = "http"
	} else {
		scheme = "https"
	}
	u, err := url.Parse(scheme + "://" + address)
	if err != nil {
		return "", "", errors.New("rest: invalid address")
	}
	if err := validateParsedBaseURL(u); err != nil {
		return "", "", err
	}
	return scheme, u.Host, nil
}

func validateParsedBaseURL(u *url.URL) error {
	if u.Host == "" {
		return errors.New("rest: address must include a host")
	}
	if u.User != nil {
		return errors.New("rest: address must not contain embedded credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("rest: address must not contain query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("rest: address must not contain a path")
	}
	return nil
}

func buildTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	if cfg.CAFile == "" {
		return tlsCfg, nil
	}
	pemBytes, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("rest: reading CA file %q: %w", cfg.CAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("rest: no valid PEM certificates found in CA file %q", cfg.CAFile)
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

// MonitorByIDs executes a single batched POST to path with {"numbers": "<ids>",
// "once": ""} (and optional ".proplist"). If the batch fails with HTTP 400
// "no such item" or transport.ErrNotFound, it falls back to individual POST
// calls per .id and skips entries that have vanished.
func MonitorByIDs(ctx context.Context, t transport.Transport, path string, ids []string, proplist string) ([]json.RawMessage, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	payload := monitorPayload(strings.Join(ids, ","), proplist)
	data, err := t.Post(ctx, path, payload)
	if err == nil {
		return decodeMonitorItems(data)
	}
	if !isNoSuchItemOrNotFound(err) {
		return nil, err
	}

	results := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		itemData, itemErr := t.Post(ctx, path, monitorPayload(id, proplist))
		if itemErr != nil {
			if isNoSuchItemOrNotFound(itemErr) {
				continue
			}
			return nil, itemErr
		}
		items, decErr := decodeMonitorItems(itemData)
		if decErr != nil {
			return nil, decErr
		}
		results = append(results, items...)
	}
	return results, nil
}

func monitorPayload(numbers, proplist string) map[string]string {
	payload := map[string]string{
		"numbers": numbers,
		"once":    "",
	}
	if proplist != "" {
		payload[".proplist"] = proplist
	}
	return payload
}

func decodeMonitorItems(data []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	switch trimmed[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("rest: decode monitor array: %w", err)
		}
		return items, nil
	case '{':
		var check json.RawMessage
		if err := json.Unmarshal(trimmed, &check); err != nil {
			return nil, fmt.Errorf("rest: decode monitor object: %w", err)
		}
		return []json.RawMessage{check}, nil
	default:
		return nil, fmt.Errorf("rest: unexpected monitor JSON reply starting with %q", trimmed[0])
	}
}

func isNoSuchItemOrNotFound(err error) bool {
	if errors.Is(err, transport.ErrNotFound) || errors.Is(err, ErrNoSuchItem) {
		return true
	}
	var apiErr *APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusBadRequest &&
		strings.Contains(strings.ToLower(apiErr.Detail), "no such item")
}
