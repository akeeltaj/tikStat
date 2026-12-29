// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector"
	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/scraper"
	"github.com/akeeltaj/tikstat/internal/server"
	"github.com/akeeltaj/tikstat/internal/transport"
)

type fakeTransport struct {
	calls        atomic.Int64
	inFlight     atomic.Int64
	maxInFlight  atomic.Int64
	getFn        func(ctx context.Context, path string, query url.Values) ([]byte, error)
	postFn       func(ctx context.Context, path string, body any) ([]byte, error)
	blockDelay   time.Duration
	returnErr    error
	closedCalled atomic.Bool
}

func (f *fakeTransport) enter() {
	f.calls.Add(1)
	cur := f.inFlight.Add(1)
	for {
		prev := f.maxInFlight.Load()
		if cur <= prev || f.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
}

func (f *fakeTransport) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	f.enter()
	defer f.inFlight.Add(-1)

	if f.getFn != nil {
		return f.getFn(ctx, path, query)
	}
	if f.blockDelay > 0 {
		select {
		case <-time.After(f.blockDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.returnErr != nil {
		return nil, f.returnErr
	}
	return []byte("[]"), nil
}

func (f *fakeTransport) Post(ctx context.Context, path string, body any) ([]byte, error) {
	f.enter()
	defer f.inFlight.Add(-1)

	if f.postFn != nil {
		return f.postFn(ctx, path, body)
	}
	if f.returnErr != nil {
		return nil, f.returnErr
	}
	return []byte("[]"), nil
}

func (f *fakeTransport) Close() error {
	f.closedCalled.Store(true)
	return nil
}

type stubCollector struct {
	name string
	fn   func(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error
}

func (c *stubCollector) Name() string { return c.name }

func (c *stubCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	return c.fn(ctx, t, snap)
}

func newTestConfig(exposeGo bool) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{
			ListenAddress:     ":9436",
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
			ExposeGoMetrics:   exposeGo,
		},
		Scrape: config.ScrapeConfig{
			MaxConcurrency: 4,
			Profiles: map[string]config.ProfileConfig{
				"live": {
					Timeout:    4 * time.Second,
					Collectors: []string{"interface_counters"},
				},
				"inventory": {
					Timeout:    15 * time.Second,
					Collectors: []string{"system"},
				},
				"full": {
					Timeout:    20 * time.Second,
					Collectors: []string{"system", "interface_counters"},
				},
			},
		},
		Routers: []config.RouterConfig{
			{
				Name:           "router-edge",
				Address:        "192.0.2.10",
				RequestTimeout: 5 * time.Second,
				Collectors: config.CollectorsConfig{
					System:            config.BaseCollectorConfig{Enabled: true},
					InterfaceCounters: config.BaseCollectorConfig{Enabled: true},
				},
			},
		},
	}
}

func newStubRegistry() *collector.Registry {
	reg := collector.NewRegistry()
	reg.Register(&stubCollector{
		name: "interface_counters",
		fn: func(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
			if _, err := t.Get(ctx, "/interface", nil); err != nil {
				return err
			}
			running := true
			snap.InterfaceCounters = []model.InterfaceCounter{
				{ID: "*1", Name: "ether1", Running: &running},
			}
			return nil
		},
	})
	reg.Register(&stubCollector{
		name: "system",
		fn: func(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
			if _, err := t.Get(ctx, "/system/resource", nil); err != nil {
				return err
			}
			uptime := 120 * time.Second
			snap.System = &model.SystemInfo{
				Identity: "router-edge",
				Version:  "7.16",
				Uptime:   &uptime,
			}
			return nil
		},
	})
	return reg
}

func newTestHandler(cfg *config.Config, tr transport.Transport, reg *collector.Registry, ready *atomic.Bool) http.Handler {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	handle := &scraper.RouterHandle{
		Config:     cfg.Routers[0],
		Transport:  tr,
		Collectors: reg,
	}
	sc := scraper.New(cfg, []*scraper.RouterHandle{handle}, logger)
	return server.New(cfg, sc, ready, logger)
}

func TestHealthzAndReadyzNeverScrape(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(false)
	tr := &fakeTransport{}
	var ready atomic.Bool
	ready.Store(true)
	h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/healthz = (%d, %q), want (200, %q)", rec.Code, rec.Body.String(), "ok\n")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ready\n" {
		t.Fatalf("/readyz (ready=true) = (%d, %q), want (200, %q)", rec.Code, rec.Body.String(), "ready\n")
	}

	ready.Store(false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz (ready=false) status = %d, want 503", rec.Code)
	}

	if got := tr.calls.Load(); got != 0 {
		t.Fatalf("transport calls = %d, want 0", got)
	}
}

func TestProbeSSRFAllowlist(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(true)
	tr := &fakeTransport{}
	var ready atomic.Bool
	ready.Store(true)
	h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

	tests := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{name: "missing target", path: "/probe", wantStatus: http.StatusBadRequest},
		{name: "unknown target IP", path: "/probe?target=192.0.2.99", wantStatus: http.StatusNotFound},
		{name: "unknown profile", path: "/probe?target=router-edge&profile=bogus", wantStatus: http.StatusBadRequest},
		{name: "valid live probe", path: "/probe?target=router-edge&profile=live", wantStatus: http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d (body=%q)", tc.path, rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusOK {
				body := rec.Body.String()
				if !strings.Contains(body, "tikstat_interface_running") {
					t.Errorf("live probe missing tikstat_interface_running:\n%s", body)
				}
				if strings.Contains(body, "tikstat_system_info") || strings.Contains(body, "tikstat_system_uptime_seconds") {
					t.Errorf("live probe unexpectedly contained inventory metrics:\n%s", body)
				}
				if strings.Contains(body, "go_goroutines") || strings.Contains(body, "process_cpu_seconds_total") {
					t.Errorf("probe unexpectedly contained go/process metrics:\n%s", body)
				}
			}
		})
	}
}

func TestProbeBusyReturns503(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(false)
	tr := &fakeTransport{returnErr: transport.ErrBusy}
	var ready atomic.Bool
	ready.Store(true)
	h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probe?target=router-edge&profile=live", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body=%q)", rec.Code, rec.Body.String())
	}
}

func TestMetricsLiveExcludesInventoryAndGoMetrics(t *testing.T) {
	t.Parallel()

	var ready atomic.Bool
	ready.Store(true)

	t.Run("expose_go_metrics enabled", func(t *testing.T) {
		cfg := newTestConfig(true)
		tr := &fakeTransport{}
		h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

		// /metrics/live never includes inventory or go_*/process_* metrics.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics/live", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/metrics/live status = %d, want 200", rec.Code)
		}
		liveBody := rec.Body.String()
		if !strings.Contains(liveBody, "tikstat_interface_running") {
			t.Errorf("/metrics/live missing live metric:\n%s", liveBody)
		}
		if strings.Contains(liveBody, "tikstat_system_info") {
			t.Errorf("/metrics/live unexpectedly included inventory metric")
		}
		if strings.Contains(liveBody, "go_goroutines") || strings.Contains(liveBody, "process_open_fds") {
			t.Errorf("/metrics/live unexpectedly included go/process metrics")
		}

		// Conflicting ?profile= on /metrics/live returns 400.
		for _, path := range []string{"/metrics/live?profile=full", "/metrics/live?profile=inventory", "/metrics/live?profile="} {
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s status = %d, want 400", path, rec.Code)
			}
		}

		// Matching ?profile=live is accepted.
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics/live?profile=live", nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /metrics/live?profile=live status = %d, want 200", rec.Code)
		}

		// /metrics?profile=inventory excludes go_*/process_* metrics even when expose_go_metrics: true.
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics?profile=inventory", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/metrics?profile=inventory status = %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "go_goroutines") {
			t.Errorf("/metrics?profile=inventory unexpectedly included go_* metrics")
		}

		// /metrics?profile=full includes go_* metrics when expose_go_metrics: true.
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics?profile=full", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/metrics?profile=full status = %d, want 200", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "go_goroutines") {
			t.Errorf("/metrics?profile=full missing go_goroutines when expose_go_metrics=true")
		}

		// Unknown profile on /metrics returns 400.
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics?profile=nope", nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("/metrics?profile=nope status = %d, want 400", rec.Code)
		}
	})

	t.Run("expose_go_metrics disabled", func(t *testing.T) {
		cfg := newTestConfig(false)
		tr := &fakeTransport{}
		h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics?profile=full", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/metrics?profile=full status = %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "go_goroutines") {
			t.Errorf("/metrics?profile=full unexpectedly included go_goroutines when expose_go_metrics=false")
		}
	})
}

func TestConcurrentLiveAndProbeSerialized(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(false)
	tr := &fakeTransport{blockDelay: 10 * time.Millisecond}
	var ready atomic.Bool
	ready.Store(true)
	h := newTestHandler(cfg, tr, newStubRegistry(), &ready)

	const workers = 6
	const iters = 4
	var wg sync.WaitGroup
	errCh := make(chan string, workers*iters)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			target := "/metrics/live"
			if id%2 == 1 {
				target = "/probe?target=router-edge&profile=inventory"
			}
			for range iters {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
				if rec.Code != http.StatusOK {
					errCh <- target + " returned non-200"
					return
				}
				if strings.Contains(rec.Body.String(), "tikstat_up{router=\"router-edge\"} 0") {
					errCh <- target + " emitted false tikstat_up 0"
					return
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for msg := range errCh {
		t.Error(msg)
	}
	if max := tr.maxInFlight.Load(); max != 1 {
		t.Fatalf("max in-flight transport requests = %d, want 1", max)
	}
}
