// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package scraper executes bounded concurrent fleet scrapes across RouterOS
// targets while serializing per-router REST requests through PriorityGate.
package scraper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector"
	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
)

// Sentinel errors returned by Scraper lookup methods.
var (
	// ErrUnknownTarget indicates no router matches the requested target name.
	ErrUnknownTarget = errors.New("scraper: unknown target")

	// ErrUnknownProfile indicates no scrape profile matches the requested name.
	ErrUnknownProfile = errors.New("scraper: unknown profile")
)

// RouterHandle binds a validated router configuration to its transport,
// per-router PriorityGate, and collector registry.
type RouterHandle struct {
	Config     config.RouterConfig
	Transport  transport.Transport
	Gate       *transport.PriorityGate
	Collectors *collector.Registry
}

type routerEntry struct {
	config     config.RouterConfig
	gate       *transport.PriorityGate
	collectors *collector.Registry
}

// Scraper orchestrates bounded fleet-level scrapes across configured routers.
type Scraper struct {
	maxConcurrency int
	profiles       map[string]config.ProfileConfig
	routers        []routerEntry
	byName         map[string]routerEntry
	logger         *slog.Logger
}

// New constructs a Scraper using cfg, handles, and logger.
// If a handle does not already supply a Gate, its Transport is wrapped in a
// new PriorityGate.
func New(cfg *config.Config, handles []*RouterHandle, logger *slog.Logger) *Scraper {
	if logger == nil {
		logger = slog.Default()
	}

	maxConc := 1
	profiles := make(map[string]config.ProfileConfig)
	if cfg != nil {
		if cfg.Scrape.MaxConcurrency > 0 {
			maxConc = cfg.Scrape.MaxConcurrency
		}
		for name, p := range cfg.Scrape.Profiles {
			cols := make([]string, len(p.Collectors))
			copy(cols, p.Collectors)
			profiles[name] = config.ProfileConfig{
				Timeout:    p.Timeout,
				Collectors: cols,
			}
		}
	}

	entries := make([]routerEntry, 0, len(handles))
	byName := make(map[string]routerEntry, len(handles))
	for _, h := range handles {
		if h == nil {
			continue
		}
		gate := h.Gate
		if gate == nil && h.Transport != nil {
			gate = transport.NewPriorityGate(h.Transport)
		}
		rc := h.Config
		rc.Labels = cloneLabels(h.Config.Labels)
		entry := routerEntry{
			config:     rc,
			gate:       gate,
			collectors: h.Collectors,
		}
		entries = append(entries, entry)
		byName[rc.Name] = entry
	}

	return &Scraper{
		maxConcurrency: maxConc,
		profiles:       profiles,
		routers:        entries,
		byName:         byName,
		logger:         logger,
	}
}

// ScrapeAll scrapes all configured routers under profileName using a bounded
// worker pool sized by scrape.max_concurrency. Snapshots preserve configured
// router order.
func (s *Scraper) ScrapeAll(ctx context.Context, profileName string) ([]model.RouterSnapshot, error) {
	profile, ok := s.profiles[profileName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profileName)
	}

	snapshots := make([]model.RouterSnapshot, len(s.routers))
	if len(s.routers) == 0 {
		return snapshots, nil
	}

	workers := min(s.maxConcurrency, len(s.routers))
	if workers <= 0 {
		workers = 1
	}

	jobs := make(chan int, len(s.routers))
	for i := range s.routers {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				snapshots[idx] = s.scrapeRouter(ctx, s.routers[idx], profileName, profile)
			}
		}()
	}
	wg.Wait()

	return snapshots, nil
}

// ScrapeOne scrapes a single router matched strictly by exact name.
func (s *Scraper) ScrapeOne(ctx context.Context, target, profileName string) (model.RouterSnapshot, error) {
	profile, ok := s.profiles[profileName]
	if !ok {
		return model.RouterSnapshot{}, fmt.Errorf("%w: %q", ErrUnknownProfile, profileName)
	}
	entry, ok := s.byName[target]
	if !ok {
		return model.RouterSnapshot{}, fmt.Errorf("%w: %q", ErrUnknownTarget, target)
	}
	return s.scrapeRouter(ctx, entry, profileName, profile), nil
}

// Close closes every router's underlying transport via its PriorityGate.
func (s *Scraper) Close() error {
	var errs []error
	for _, r := range s.routers {
		if r.gate != nil {
			if err := r.gate.Close(); err != nil {
				errs = append(errs, fmt.Errorf("scraper: close %s: %w", r.config.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Scraper) scrapeRouter(
	ctx context.Context,
	entry routerEntry,
	profileName string,
	profile config.ProfileConfig,
) model.RouterSnapshot {
	start := time.Now()
	snap := model.RouterSnapshot{
		Router:  entry.config.Name,
		Labels:  cloneLabels(entry.config.Labels),
		Profile: profileName,
		Up:      false,
	}

	profileCtx := ctx
	var cancel context.CancelFunc
	if profile.Timeout > 0 {
		profileCtx, cancel = context.WithTimeout(ctx, profile.Timeout)
	} else {
		profileCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	if profileName == "live" {
		profileCtx = transport.WithHighPriority(profileCtx)
	}

	var scoped transport.Transport
	if entry.gate != nil {
		if entry.config.RequestTimeout > 0 {
			scoped = &requestTimeoutTransport{
				inner:          entry.gate,
				requestTimeout: entry.config.RequestTimeout,
			}
		} else {
			scoped = entry.gate
		}
	}

	var (
		anySuccess bool
		aborted    bool
	)

	for _, name := range profile.Collectors {
		if !isCollectorEnabled(entry.config.Collectors, name) {
			continue
		}
		if entry.collectors == nil {
			continue
		}
		col, ok := entry.collectors.Get(name)
		if !ok {
			continue
		}

		if err := profileCtx.Err(); err != nil {
			snap.FatalErr = err
			snap.Up = false
			aborted = true
			s.logger.Warn("router scrape aborted before collector",
				"router", entry.config.Name,
				"profile", profileName,
				"collector", name,
				"error", err,
			)
			break
		}

		colStart := time.Now()
		err := col.Collect(profileCtx, scoped, &snap)
		colDur := time.Since(colStart)

		switch {
		case err == nil:
			snap.Collectors = append(snap.Collectors, model.CollectorResult{
				Name:      name,
				Duration:  colDur,
				Success:   true,
				Supported: true,
			})
			anySuccess = true

		case errors.Is(err, transport.ErrNotSupported):
			snap.Collectors = append(snap.Collectors, model.CollectorResult{
				Name:      name,
				Duration:  colDur,
				Success:   true,
				Supported: false,
				Err:       err,
			})
			anySuccess = true

		case errors.Is(err, transport.ErrBusy):
			snap.SkippedBusy = true
			snap.FatalErr = transport.ErrBusy
			snap.Up = false
			aborted = true
			s.logger.Warn("router scrape skipped: gate busy",
				"router", entry.config.Name,
				"profile", profileName,
				"collector", name,
			)

		case isFatalError(err):
			snap.Collectors = append(snap.Collectors, model.CollectorResult{
				Name:      name,
				Duration:  colDur,
				Success:   false,
				Supported: true,
				Err:       err,
			})
			snap.FatalErr = err
			snap.Up = false
			aborted = true
			s.logger.Warn("router scrape aborted by fatal error",
				"router", entry.config.Name,
				"profile", profileName,
				"collector", name,
				"error", err,
			)

		default:
			snap.Collectors = append(snap.Collectors, model.CollectorResult{
				Name:      name,
				Duration:  colDur,
				Success:   false,
				Supported: true,
				Err:       err,
			})
			s.logger.Warn("collector failed",
				"router", entry.config.Name,
				"profile", profileName,
				"collector", name,
				"error", err,
			)
		}

		if aborted {
			break
		}
	}

	snap.ScrapeDuration = time.Since(start)
	if !aborted && !snap.SkippedBusy && anySuccess {
		snap.Up = true
	}
	return snap
}

type requestTimeoutTransport struct {
	inner          transport.Transport
	requestTimeout time.Duration
}

func (r *requestTimeoutTransport) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, r.requestTimeout)
	defer cancel()
	return r.inner.Get(reqCtx, path, query)
}

func (r *requestTimeoutTransport) Post(ctx context.Context, path string, body any) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, r.requestTimeout)
	defer cancel()
	return r.inner.Post(reqCtx, path, body)
}

func (r *requestTimeoutTransport) Close() error {
	return r.inner.Close()
}

func isFatalError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, transport.ErrUnauthorized) ||
		errors.Is(err, transport.ErrForbidden) ||
		errors.Is(err, transport.ErrSessionClosed) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func isCollectorEnabled(cfg config.CollectorsConfig, name string) bool {
	switch name {
	case "system":
		return cfg.System.Enabled
	case "health":
		return cfg.Health.Enabled
	case "disk":
		return cfg.Disk.Enabled
	case "interface_counters":
		return cfg.InterfaceCounters.Enabled
	case "interface_inventory":
		return cfg.InterfaceInventory.Enabled
	case "poe":
		return cfg.PoE.Enabled
	case "dhcp":
		return cfg.DHCP.Enabled
	case "wifi_radios":
		return cfg.WifiRadios.Enabled
	case "wifi_clients":
		return cfg.WifiClients.Enabled
	case "bridge_host":
		return cfg.BridgeHost.Enabled
	case "arp":
		return cfg.ARP.Enabled
	default:
		return true
	}
}

func cloneLabels(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	return maps.Clone(src)
}
