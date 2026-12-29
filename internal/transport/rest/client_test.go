// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package rest_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

func writeServerCAFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	return caPath
}

func TestClientHTTPSAndCustomCA(t *testing.T) {
	t.Parallel()

	const (
		wantUser = "tikstat-ro"
		wantPass = "synthetic-test-secret-01"
	)

	var (
		mu             sync.Mutex
		gotAuthUser    string
		gotAuthPass    string
		gotAuthOK      bool
		gotGetURI      string
		gotPostURI     string
		gotContentType string
		gotPostBody    []byte
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		gotAuthUser, gotAuthPass, gotAuthOK = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")

		switch r.Method {
		case http.MethodGet:
			gotGetURI = r.RequestURI
			_, _ = w.Write([]byte(`{"id":"*1"}`))
		case http.MethodPost:
			gotPostURI = r.RequestURI
			gotContentType = r.Header.Get("Content-Type")
			gotPostBody, _ = io.ReadAll(r.Body)
			_, _ = w.Write([]byte(`[{"name":"ether1"}]`))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	caPath := writeServerCAFile(t, srv)

	client, err := rest.NewClient(rest.ClientOptions{
		Address:        srv.URL,
		Username:       config.Secret(wantUser),
		Password:       config.Secret(wantPass),
		TLS:            config.TLSConfig{CAFile: caPath},
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	query := url.Values{}
	query.Set(".proplist", ".id,address")
	body, err := client.Get(context.Background(), "/ip/address/*1", query)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if string(body) != `{"id":"*1"}` {
		t.Fatalf("Get body = %q, want %q", string(body), `{"id":"*1"}`)
	}

	postResp, err := client.Post(context.Background(), "/interface/ethernet/monitor", map[string]string{
		"numbers": "*1",
		"once":    "",
	})
	if err != nil {
		t.Fatalf("Post failed: %v", err)
	}
	if string(postResp) != `[{"name":"ether1"}]` {
		t.Fatalf("Post body = %q, want %q", string(postResp), `[{"name":"ether1"}]`)
	}

	mu.Lock()
	defer mu.Unlock()

	if !gotAuthOK || gotAuthUser != wantUser || gotAuthPass != wantPass {
		t.Fatalf("BasicAuth = (%q, %q, %v), want (%q, %q, true)", gotAuthUser, gotAuthPass, gotAuthOK, wantUser, wantPass)
	}
	if !strings.Contains(gotGetURI, "/rest/ip/address/*1") {
		t.Fatalf("Get RequestURI = %q, want literal unencoded /rest/ip/address/*1", gotGetURI)
	}
	if strings.Contains(strings.ToUpper(gotGetURI), "%2A") {
		t.Fatalf("Get RequestURI percent-encoded '*': %q", gotGetURI)
	}
	if gotPostURI != "/rest/interface/ethernet/monitor" {
		t.Fatalf("Post RequestURI = %q, want /rest/interface/ethernet/monitor", gotPostURI)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Post Content-Type = %q, want application/json", gotContentType)
	}
	if !strings.Contains(string(gotPostBody), `"once":""`) {
		t.Fatalf("Post body = %q, expected once:\"\"", string(gotPostBody))
	}
}

func TestClientAllowHTTPGuard(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"router-edge.example.com"}`))
	}))
	defer srv.Close()

	_, err := rest.NewClient(rest.ClientOptions{
		Address:   srv.URL,
		Username:  config.Secret("tikstat-ro"),
		Password:  config.Secret("synthetic-secret"),
		AllowHTTP: false,
	})
	if err == nil {
		t.Fatalf("expected error for http:// address when AllowHTTP is false")
	}

	client, err := rest.NewClient(rest.ClientOptions{
		Address:        srv.URL,
		Username:       config.Secret("tikstat-ro"),
		Password:       config.Secret("synthetic-secret"),
		AllowHTTP:      true,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("expected http:// to succeed with AllowHTTP: true, got: %v", err)
	}
	defer func() { _ = client.Close() }()

	data, err := client.Get(context.Background(), "/system/identity", nil)
	if err != nil {
		t.Fatalf("Get over allowed HTTP failed: %v", err)
	}
	if !strings.Contains(string(data), "router-edge.example.com") {
		t.Fatalf("unexpected response body: %q", string(data))
	}
}

func TestClientErrorClassification(t *testing.T) {
	t.Parallel()

	const rawPassword = "super-sensitive-test-pw-99"

	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
		wantErr     error
		wantSubstr  string
	}{
		{
			name:        "400 no such command or directory wifi",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			body:        `{"error":400,"message":"Bad Request","detail":"no such command or directory (wifi)"}`,
			wantErr:     transport.ErrNotSupported,
		},
		{
			name:        "400 no such command",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			body:        `{"error":400,"message":"Bad Request","detail":"no such command"}`,
			wantErr:     transport.ErrNotSupported,
		},
		{
			name:        "400 session closed",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			body:        `{"error":400,"message":"Bad Request","detail":"Session closed"}`,
			wantErr:     transport.ErrSessionClosed,
		},
		{
			name:        "400 no such item",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			body:        `{"error":400,"message":"Bad Request","detail":"no such item"}`,
			wantErr:     rest.ErrNoSuchItem,
		},
		{
			name:        "404 not found",
			status:      http.StatusNotFound,
			contentType: "application/json",
			body:        `{"error":404,"message":"Not Found","detail":"no such item"}`,
			wantErr:     transport.ErrNotFound,
		},
		{
			name:        "401 unauthorized",
			status:      http.StatusUnauthorized,
			contentType: "application/json",
			body:        `{"error":401,"message":"Unauthorized","detail":"` + rawPassword + `"}`,
			wantErr:     transport.ErrUnauthorized,
		},
		{
			name:        "403 html body",
			status:      http.StatusForbidden,
			contentType: "text/html",
			body:        `<html>Forbidden ` + rawPassword + `</html>`,
			wantErr:     transport.ErrForbidden,
		},
		{
			name:        "500 not allowed",
			status:      http.StatusInternalServerError,
			contentType: "application/json",
			body:        `{"error":500,"message":"Internal Server Error","detail":"std failure: not allowed (9)"}`,
			wantErr:     transport.ErrForbidden,
		},
		{
			name:        "500 not enough permissions",
			status:      http.StatusInternalServerError,
			contentType: "application/json",
			body:        `{"error":500,"message":"Internal Server Error","detail":"not enough permissions (9)"}`,
			wantErr:     transport.ErrForbidden,
		},
		{
			name:        "oversized response exceeds 16 MiB",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        string(bytes.Repeat([]byte("a"), rest.MaxResponseBytes+1)),
			wantSubstr:  "exceeds",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			caPath := writeServerCAFile(t, srv)
			client, err := rest.NewClient(rest.ClientOptions{
				Address:        srv.URL,
				Username:       config.Secret("tikstat-ro"),
				Password:       config.Secret(rawPassword),
				TLS:            config.TLSConfig{CAFile: caPath},
				RequestTimeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			_, err = client.Get(context.Background(), "/test/endpoint", nil)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantSubstr != "" && !strings.Contains(strings.ToLower(err.Error()), tc.wantSubstr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			if strings.Contains(err.Error(), rawPassword) {
				t.Fatalf("error leaked raw password: %q", err.Error())
			}
		})
	}
}

type mockMonitorTransport struct {
	postFn func(ctx context.Context, path string, body any) ([]byte, error)
}

func (m *mockMonitorTransport) Get(context.Context, string, url.Values) ([]byte, error) {
	return nil, errors.New("unexpected Get call")
}

func (m *mockMonitorTransport) Post(ctx context.Context, path string, body any) ([]byte, error) {
	return m.postFn(ctx, path, body)
}

func (m *mockMonitorTransport) Close() error { return nil }

func TestMonitorByIDsBatchAndFallback(t *testing.T) {
	t.Parallel()

	t.Run("empty ids makes zero calls", func(t *testing.T) {
		t.Parallel()

		calls := 0
		mock := &mockMonitorTransport{
			postFn: func(context.Context, string, any) ([]byte, error) {
				calls++
				return []byte("[]"), nil
			},
		}

		res, err := rest.MonitorByIDs(context.Background(), mock, "/interface/ethernet/monitor", nil, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 0 {
			t.Fatalf("got %d results, want 0", len(res))
		}
		if calls != 0 {
			t.Fatalf("got %d calls, want 0", calls)
		}
	})

	t.Run("healthy batch makes single POST with once empty", func(t *testing.T) {
		t.Parallel()

		var (
			calls   int
			gotBody map[string]string
		)
		mock := &mockMonitorTransport{
			postFn: func(_ context.Context, path string, body any) ([]byte, error) {
				calls++
				if path != "/interface/ethernet/monitor" {
					t.Errorf("path = %q", path)
				}
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatalf("marshal body: %v", err)
				}
				if err := json.Unmarshal(raw, &gotBody); err != nil {
					t.Fatalf("unmarshal body: %v", err)
				}
				return []byte(`[{"name":"ether1"},{"name":"ether2"}]`), nil
			},
		}

		res, err := rest.MonitorByIDs(context.Background(), mock, "/interface/ethernet/monitor", []string{"*1", "*2"}, "name,status")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
		if gotBody["numbers"] != "*1,*2" {
			t.Fatalf("numbers = %q, want *1,*2", gotBody["numbers"])
		}
		if val, ok := gotBody["once"]; !ok || val != "" {
			t.Fatalf("once = (%q, %v), want (\"\", true)", val, ok)
		}
		if gotBody[".proplist"] != "name,status" {
			t.Fatalf(".proplist = %q, want name,status", gotBody[".proplist"])
		}
		if len(res) != 2 {
			t.Fatalf("got %d results, want 2", len(res))
		}
	})

	t.Run("batch 400 no such item falls back per id and skips vanished", func(t *testing.T) {
		t.Parallel()

		var numbersSeen []string
		mock := &mockMonitorTransport{
			postFn: func(_ context.Context, _ string, body any) ([]byte, error) {
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatalf("marshal body: %v", err)
				}
				var m map[string]string
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatalf("unmarshal body: %v", err)
				}
				num := m["numbers"]
				numbersSeen = append(numbersSeen, num)

				switch num {
				case "*1,*2,*3":
					return nil, &rest.APIError{
						StatusCode: http.StatusBadRequest,
						Detail:     "no such item",
						Err:        rest.ErrNoSuchItem,
					}
				case "*1":
					return []byte(`[{"name":"ether1"}]`), nil
				case "*2":
					return nil, transport.ErrNotFound
				case "*3":
					return []byte(`{"name":"ether3"}`), nil
				default:
					return nil, errors.New("unexpected numbers: " + num)
				}
			},
		}

		res, err := rest.MonitorByIDs(context.Background(), mock, "/interface/wifi/monitor", []string{"*1", "*2", "*3"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(numbersSeen) != 4 {
			t.Fatalf("numbersSeen = %v, want 4 calls", numbersSeen)
		}
		if len(res) != 2 {
			t.Fatalf("got %d results, want 2", len(res))
		}
		if !strings.Contains(string(res[0]), "ether1") || !strings.Contains(string(res[1]), "ether3") {
			t.Fatalf("unexpected results: %s, %s", res[0], res[1])
		}
	})
}

func TestClientRejectsRedirects(t *testing.T) {
	t.Parallel()

	var targetHits int
	var mu sync.Mutex

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/webfig/" {
			mu.Lock()
			targetHits++
			mu.Unlock()
			_, _ = w.Write([]byte("<html>login</html>"))
			return
		}
		http.Redirect(w, r, "/webfig/", http.StatusFound)
	}))
	defer srv.Close()

	caPath := writeServerCAFile(t, srv)
	client, err := rest.NewClient(rest.ClientOptions{
		Address:        srv.URL,
		Username:       config.Secret("tikstat-ro"),
		Password:       config.Secret("synthetic-secret"),
		TLS:            config.TLSConfig{CAFile: caPath},
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Get(context.Background(), "/system/resource", nil); err == nil {
		t.Fatal("expected error on 302 redirect for GET, got nil")
	} else if !strings.Contains(err.Error(), "302") {
		t.Errorf("GET redirect error = %q, want status 302", err.Error())
	}

	if _, err := client.Post(context.Background(), "/interface/ethernet/monitor", map[string]string{"once": ""}); err == nil {
		t.Fatal("expected error on 302 redirect for POST, got nil")
	} else if !strings.Contains(err.Error(), "302") {
		t.Errorf("POST redirect error = %q, want status 302", err.Error())
	}

	mu.Lock()
	hits := targetHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("redirect target hit %d times, want 0", hits)
	}
}

func TestClientScrubsBasicAuthToken(t *testing.T) {
	t.Parallel()

	const (
		user     = "tikstat-ro"
		password = "synthetic-password-42"
	)
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))

	cases := []struct {
		name        string
		contentType string
		body        string
	}{
		{
			name:        "json detail echoes base64 token",
			contentType: "application/json",
			body:        `{"error":401,"message":"Unauthorized","detail":"bad Authorization: Basic ` + token + `"}`,
		},
		{
			name:        "html body echoes base64 token",
			contentType: "text/html",
			body:        `<html>rejected ` + token + `</html>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			caPath := writeServerCAFile(t, srv)
			client, err := rest.NewClient(rest.ClientOptions{
				Address:        srv.URL,
				Username:       config.Secret(user),
				Password:       config.Secret(password),
				TLS:            config.TLSConfig{CAFile: caPath},
				RequestTimeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			_, err = client.Get(context.Background(), "/system/identity", nil)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !errors.Is(err, transport.ErrUnauthorized) {
				t.Fatalf("error = %v, want ErrUnauthorized", err)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("error leaked base64 Basic Auth token: %q", err.Error())
			}
			if !strings.Contains(err.Error(), "[REDACTED]") {
				t.Fatalf("expected [REDACTED] placeholder in error: %q", err.Error())
			}
		})
	}
}

func TestNewClientDoesNotLeakMalformedAddressCredentials(t *testing.T) {
	t.Parallel()

	const secret = "embedded-secret-value-99"
	addresses := []string{
		"https://metrics-ro:" + secret + "%ZZ@192.0.2.10",
		"metrics-ro:" + secret + "%ZZ@192.0.2.10",
	}

	for _, addr := range addresses {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()

			_, err := rest.NewClient(rest.ClientOptions{
				Address:  addr,
				Username: config.Secret("metrics-ro"),
				Password: config.Secret("other"),
			})
			if err == nil {
				t.Fatalf("expected error for malformed address, got nil")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("NewClient error leaked embedded credential: %q", err.Error())
			}
		})
	}
}
