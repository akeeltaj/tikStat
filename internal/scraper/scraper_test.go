// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package scraper_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector"
	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/scraper"
	"github.com/akeeltaj/tikstat/internal/transport"
)

type stubTransport struct {
	getFn  func(ctx context.Context, path string, query url.Values) ([]byte, error)
	postFn func(ctx context.Context, path string, body any) ([]byte, error)
	closed atomic.Bool
}

func (s *stubTransport) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	if s.getFn != nil {
		return s.getFn(ctx, path, query)
	}
	return []byte("[]"), nil
}

func (s *stubTransport) Post(ctx context.Context, path string, body any) ([]byte, error) {
	if s.postFn != nil {
		return s.postFn(ctx, path, body)
	}
	return []byte("[]"), nil
}

func (s *stubTransport) Close() error {
	s.closed.Store(true)
	return nil
}

type funcCollector struct {
	name string
	fn   func(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error
}

func (f *funcCollector) Name() string { return f.name }

func (f *funcCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	return f.fn(ctx, t, snap)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func allEnabledCollectors() config.CollectorsConfig {
	return config.CollectorsConfig{
		System:             config.BaseCollectorConfig{Enabled: true},
		Health:             config.BaseCollectorConfig{Enabled: true},
		Disk:               config.BaseCollectorConfig{Enabled: true},
		InterfaceCounters:  config.BaseCollectorConfig{Enabled: true},
		InterfaceInventory: config.InterfaceInventoryConfig{Enabled: true},
		PoE:                config.BaseCollectorConfig{Enabled: true},
		DHCP:               config.BaseCollectorConfig{Enabled: true},
		WifiRadios:         config.BaseCollectorConfig{Enabled: true},
		WifiClients:        config.BaseCollectorConfig{Enabled: true},
		BridgeHost:         config.BridgeHostConfig{Enabled: true, IncludeLocal: true},
		ARP:                config.BaseCollectorConfig{Enabled: true},
	}
}

func testConfig(maxConc int, profiles map[string]config.ProfileConfig) *config.Config {
	return &config.Config{
		Scrape: config.ScrapeConfig{
			MaxConcurrency: maxConc,
			Profiles:       profiles,
		},
	}
}

func TestFleetConcurrencyBounded(t *testing.T) {
	const (
		numRouters = 6
		maxConc    = 2
	)
	var (
		inFlight    atomic.Int64
		maxObserved atomic.Int64
	)

	handles := make([]*scraper.RouterHandle, 0, numRouters)
	for i := 0; i < numRouters; i++ {
		reg := collector.NewRegistry()
		reg.Register(&funcCollector{
			name: "system",
			fn: func(ctx context.Context, tr transport.Transport, _ *model.RouterSnapshot) error {
				cur := inFlight.Add(1)
				defer inFlight.Add(-1)
				for {
					prev := maxObserved.Load()
					if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(40 * time.Millisecond)
				_, err := tr.Get(ctx, "/system/resource", nil)
				return err
			},
		})
		handles = append(handles, &scraper.RouterHandle{
			Config: config.RouterConfig{
				Name:           fmt.Sprintf("router-%d", i),
				Address:        fmt.Sprintf("192.0.2.%d", 10+i),
				RequestTimeout: 2 * time.Second,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  &stubTransport{},
			Collectors: reg,
		})
	}

	cfg := testConfig(maxConc, map[string]config.ProfileConfig{
		"inventory": {Timeout: 5 * time.Second, Collectors: []string{"system"}},
	})
	sc := scraper.New(cfg, handles, discardLogger())
	defer func() { _ = sc.Close() }()

	snaps, err := sc.ScrapeAll(context.Background(), "inventory")
	if err != nil {
		t.Fatalf("ScrapeAll failed: %v", err)
	}
	if len(snaps) != numRouters {
		t.Fatalf("got %d snapshots, want %d", len(snaps), numRouters)
	}
	if got := maxObserved.Load(); got > maxConc {
		t.Fatalf("observed %d concurrent scrapes, want <= %d", got, maxConc)
	}
	for i, s := range snaps {
		if !s.Up {
			t.Errorf("snapshot[%d] (%s) Up = false, want true", i, s.Router)
		}
		if want := fmt.Sprintf("router-%d", i); s.Router != want {
			t.Errorf("snapshot[%d].Router = %q, want %q", i, s.Router, want)
		}
	}
}

func TestFatalErrorAbortsRouterSetsUpZero(t *testing.T) {
	fatalCases := []struct {
		name string
		err  error
	}{
		{name: "unauthorized", err: transport.ErrUnauthorized},
		{name: "forbidden", err: transport.ErrForbidden},
		{name: "session_closed", err: transport.ErrSessionClosed},
		{name: "deadline_exceeded", err: context.DeadlineExceeded},
		{name: "net_error", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
	}

	for _, tc := range fatalCases {
		t.Run(tc.name, func(t *testing.T) {
			var siblingRan atomic.Bool

			badReg := collector.NewRegistry()
			badReg.Register(&funcCollector{
				name: "system",
				fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
					return fmt.Errorf("system: %w", tc.err)
				},
			})
			badReg.Register(&funcCollector{
				name: "health",
				fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
					siblingRan.Store(true)
					return nil
				},
			})

			goodReg := collector.NewRegistry()
			goodReg.Register(&funcCollector{
				name: "system",
				fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
					return nil
				},
			})
			goodReg.Register(&funcCollector{
				name: "health",
				fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
					return nil
				},
			})

			handles := []*scraper.RouterHandle{
				{
					Config: config.RouterConfig{
						Name:           "router-bad",
						Address:        "192.0.2.10",
						RequestTimeout: 2 * time.Second,
						Collectors:     allEnabledCollectors(),
					},
					Transport:  &stubTransport{},
					Collectors: badReg,
				},
				{
					Config: config.RouterConfig{
						Name:           "router-good",
						Address:        "192.0.2.11",
						RequestTimeout: 2 * time.Second,
						Collectors:     allEnabledCollectors(),
					},
					Transport:  &stubTransport{},
					Collectors: goodReg,
				},
			}

			cfg := testConfig(2, map[string]config.ProfileConfig{
				"full": {Timeout: 5 * time.Second, Collectors: []string{"system", "health"}},
			})
			sc := scraper.New(cfg, handles, discardLogger())
			defer func() { _ = sc.Close() }()

			snaps, err := sc.ScrapeAll(context.Background(), "full")
			if err != nil {
				t.Fatalf("ScrapeAll failed: %v", err)
			}
			bad, good := snaps[0], snaps[1]
			if bad.Up {
				t.Errorf("router-bad Up = true, want false")
			}
			if bad.SkippedBusy {
				t.Errorf("router-bad SkippedBusy = true, want false")
			}
			if !errors.Is(bad.FatalErr, tc.err) {
				t.Errorf("router-bad FatalErr = %v, want %v", bad.FatalErr, tc.err)
			}
			if siblingRan.Load() {
				t.Errorf("expected sibling collector on router-bad to be aborted after fatal error")
			}
			if !good.Up {
				t.Errorf("router-good Up = false, want true (isolated from router-bad)")
			}
		})
	}
}

func TestErrBusyOmitsUpSetsSkippedBusy(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	inner := &stubTransport{
		getFn: func(ctx context.Context, path string, _ url.Values) ([]byte, error) {
			if path == "/hold" {
				close(started)
				<-release
			}
			return []byte("[]"), nil
		},
	}
	gate := transport.NewPriorityGate(inner)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = gate.Get(context.Background(), "/hold", nil)
	}()
	<-started
	defer func() {
		close(release)
		wg.Wait()
	}()

	var secondRan atomic.Bool
	reg := collector.NewRegistry()
	reg.Register(&funcCollector{
		name: "system",
		fn: func(ctx context.Context, tr transport.Transport, _ *model.RouterSnapshot) error {
			_, err := tr.Get(ctx, "/system/resource", nil)
			return err
		},
	})
	reg.Register(&funcCollector{
		name: "health",
		fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
			secondRan.Store(true)
			return nil
		},
	})

	cfg := testConfig(1, map[string]config.ProfileConfig{
		"inventory": {Timeout: 60 * time.Millisecond, Collectors: []string{"system", "health"}},
	})
	sc := scraper.New(cfg, []*scraper.RouterHandle{
		{
			Config: config.RouterConfig{
				Name:           "router-busy",
				Address:        "192.0.2.20",
				RequestTimeout: 500 * time.Millisecond,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  inner,
			Gate:       gate,
			Collectors: reg,
		},
	}, discardLogger())
	defer func() { _ = sc.Close() }()

	snap, err := sc.ScrapeOne(context.Background(), "router-busy", "inventory")
	if err != nil {
		t.Fatalf("ScrapeOne failed: %v", err)
	}
	if !snap.SkippedBusy {
		t.Fatalf("SkippedBusy = false, want true")
	}
	if !errors.Is(snap.FatalErr, transport.ErrBusy) {
		t.Fatalf("FatalErr = %v, want transport.ErrBusy", snap.FatalErr)
	}
	if snap.Up {
		t.Fatalf("Up = true, want false on skipped busy")
	}
	if secondRan.Load() {
		t.Fatalf("expected remaining collectors to abort after ErrBusy")
	}
}

func TestErrNotSupportedIsSuccess(t *testing.T) {
	reg := collector.NewRegistry()
	reg.Register(&funcCollector{
		name: "poe",
		fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
			return fmt.Errorf("poe: %w", transport.ErrNotSupported)
		},
	})

	cfg := testConfig(1, map[string]config.ProfileConfig{
		"inventory": {Timeout: 2 * time.Second, Collectors: []string{"poe"}},
	})
	sc := scraper.New(cfg, []*scraper.RouterHandle{
		{
			Config: config.RouterConfig{
				Name:           "router-no-poe",
				Address:        "192.0.2.30",
				RequestTimeout: 2 * time.Second,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  &stubTransport{},
			Collectors: reg,
		},
	}, discardLogger())
	defer func() { _ = sc.Close() }()

	snap, err := sc.ScrapeOne(context.Background(), "router-no-poe", "inventory")
	if err != nil {
		t.Fatalf("ScrapeOne failed: %v", err)
	}
	if !snap.Up {
		t.Errorf("Up = false, want true")
	}
	if len(snap.Collectors) != 1 {
		t.Fatalf("len(Collectors) = %d, want 1", len(snap.Collectors))
	}
	cr := snap.Collectors[0]
	if cr.Supported {
		t.Errorf("Supported = true, want false")
	}
	if !cr.Success {
		t.Errorf("Success = false, want true")
	}
}

func TestNonFatalCollectorErrorIsolates(t *testing.T) {
	var secondRan atomic.Bool
	reg := collector.NewRegistry()
	reg.Register(&funcCollector{
		name: "health",
		fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
			return errors.New("unexpected JSON token")
		},
	})
	reg.Register(&funcCollector{
		name: "disk",
		fn: func(_ context.Context, _ transport.Transport, _ *model.RouterSnapshot) error {
			secondRan.Store(true)
			return nil
		},
	})

	cfg := testConfig(1, map[string]config.ProfileConfig{
		"inventory": {Timeout: 2 * time.Second, Collectors: []string{"health", "disk"}},
	})
	sc := scraper.New(cfg, []*scraper.RouterHandle{
		{
			Config: config.RouterConfig{
				Name:           "router-parse-err",
				Address:        "192.0.2.40",
				RequestTimeout: 2 * time.Second,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  &stubTransport{},
			Collectors: reg,
		},
	}, discardLogger())
	defer func() { _ = sc.Close() }()

	snap, err := sc.ScrapeOne(context.Background(), "router-parse-err", "inventory")
	if err != nil {
		t.Fatalf("ScrapeOne failed: %v", err)
	}
	if !secondRan.Load() {
		t.Fatalf("expected sibling collector disk to run after non-fatal health error")
	}
	if !snap.Up {
		t.Errorf("Up = false, want true")
	}
	if len(snap.Collectors) != 2 {
		t.Fatalf("len(Collectors) = %d, want 2", len(snap.Collectors))
	}
	if snap.Collectors[0].Success {
		t.Errorf("health Success = true, want false")
	}
	if !snap.Collectors[0].Supported {
		t.Errorf("health Supported = false, want true")
	}
	if !snap.Collectors[1].Success {
		t.Errorf("disk Success = false, want true")
	}
}

func TestLiveProfileSetsHighPriority(t *testing.T) {
	var sawHighPriority atomic.Bool
	inner := &stubTransport{
		getFn: func(ctx context.Context, _ string, _ url.Values) ([]byte, error) {
			sawHighPriority.Store(transport.IsHighPriority(ctx))
			return []byte("[]"), nil
		},
	}

	reg := collector.NewRegistry()
	reg.Register(&funcCollector{
		name: "interface_counters",
		fn: func(ctx context.Context, tr transport.Transport, _ *model.RouterSnapshot) error {
			_, err := tr.Get(ctx, "/interface", nil)
			return err
		},
	})

	cfg := testConfig(1, map[string]config.ProfileConfig{
		"live": {Timeout: 2 * time.Second, Collectors: []string{"interface_counters"}},
	})
	sc := scraper.New(cfg, []*scraper.RouterHandle{
		{
			Config: config.RouterConfig{
				Name:           "router-live",
				Address:        "192.0.2.50",
				RequestTimeout: 2 * time.Second,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  inner,
			Collectors: reg,
		},
	}, discardLogger())
	defer func() { _ = sc.Close() }()

	if _, err := sc.ScrapeOne(context.Background(), "router-live", "live"); err != nil {
		t.Fatalf("ScrapeOne failed: %v", err)
	}
	if !sawHighPriority.Load() {
		t.Fatalf("expected live profile context to carry transport.WithHighPriority")
	}
}

func TestScrapeOneSentinelErrors(t *testing.T) {
	cfg := testConfig(1, map[string]config.ProfileConfig{
		"live": {Timeout: 2 * time.Second, Collectors: []string{"interface_counters"}},
	})
	sc := scraper.New(cfg, []*scraper.RouterHandle{
		{
			Config: config.RouterConfig{
				Name:           "router-edge",
				Address:        "192.0.2.10",
				RequestTimeout: 2 * time.Second,
				Collectors:     allEnabledCollectors(),
			},
			Transport:  &stubTransport{},
			Collectors: collector.NewRegistry(),
		},
	}, discardLogger())
	defer func() { _ = sc.Close() }()

	if _, err := sc.ScrapeOne(context.Background(), "unknown", "live"); !errors.Is(err, scraper.ErrUnknownTarget) {
		t.Errorf("got err %v, want ErrUnknownTarget", err)
	}
	if _, err := sc.ScrapeOne(context.Background(), "router-edge", "nope"); !errors.Is(err, scraper.ErrUnknownProfile) {
		t.Errorf("got err %v, want ErrUnknownProfile", err)
	}
	if _, err := sc.ScrapeAll(context.Background(), "nope"); !errors.Is(err, scraper.ErrUnknownProfile) {
		t.Errorf("ScrapeAll got err %v, want ErrUnknownProfile", err)
	}
}
