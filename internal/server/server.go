// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package server implements the HTTP exposition endpoints for tikstat.
package server

import (
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/akeeltaj/tikstat/internal/config"
	promexp "github.com/akeeltaj/tikstat/internal/exporter/prometheus"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/scraper"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const (
	defaultProfile = "full"
	liveProfile    = "live"
)

// New constructs the tikstat HTTP handler serving /metrics, /metrics/live,
// /probe, /healthz, and /readyz.
func New(cfg *config.Config, s *scraper.Scraper, ready *atomic.Bool, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	var exposeGo bool
	if cfg != nil {
		exposeGo = cfg.Server.ExposeGoMetrics
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /readyz", handleReadyz(ready))
	mux.HandleFunc("GET /metrics", handleMetrics(s, exposeGo, logger))
	mux.HandleFunc("GET /metrics/live", handleMetricsLive(s, logger))
	mux.HandleFunc("GET /probe", handleProbe(s, logger))
	return mux
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func handleReadyz(ready *atomic.Bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if ready != nil && ready.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	}
}

func handleMetrics(s *scraper.Scraper, exposeGo bool, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		profile := r.URL.Query().Get("profile")
		if profile == "" {
			profile = defaultProfile
		}

		snaps, err := s.ScrapeAll(r.Context(), profile)
		if err != nil {
			if errors.Is(err, scraper.ErrUnknownProfile) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			logger.Error("scrape failed", "endpoint", "/metrics", "profile", profile, "error", err)
			http.Error(w, "internal scrape error", http.StatusInternalServerError)
			return
		}

		includeGo := exposeGo && profile == defaultProfile
		promexp.Write(w, r, snaps, includeGo)
	}
}

func handleMetricsLive(s *scraper.Scraper, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("profile") {
			vals := q["profile"]
			if len(vals) != 1 || vals[0] != liveProfile {
				http.Error(w, "conflicting or invalid profile query parameter on /metrics/live", http.StatusBadRequest)
				return
			}
		}

		snaps, err := s.ScrapeAll(r.Context(), liveProfile)
		if err != nil {
			if errors.Is(err, scraper.ErrUnknownProfile) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			logger.Error("scrape failed", "endpoint", "/metrics/live", "profile", liveProfile, "error", err)
			http.Error(w, "internal scrape error", http.StatusInternalServerError)
			return
		}

		promexp.Write(w, r, snaps, false)
	}
}

func handleProbe(s *scraper.Scraper, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		target := q.Get("target")
		if target == "" {
			http.Error(w, "missing required query parameter \"target\"", http.StatusBadRequest)
			return
		}

		profile := q.Get("profile")
		if profile == "" {
			profile = defaultProfile
		}

		snap, err := s.ScrapeOne(r.Context(), target, profile)
		if err != nil {
			switch {
			case errors.Is(err, scraper.ErrUnknownProfile):
				http.Error(w, err.Error(), http.StatusBadRequest)
			case errors.Is(err, scraper.ErrUnknownTarget):
				http.Error(w, err.Error(), http.StatusNotFound)
			default:
				logger.Error("probe failed", "target", target, "profile", profile, "error", err)
				http.Error(w, "internal scrape error", http.StatusInternalServerError)
			}
			return
		}

		if snap.SkippedBusy || errors.Is(snap.FatalErr, transport.ErrBusy) {
			http.Error(w, "router gate busy; try again later", http.StatusServiceUnavailable)
			return
		}

		promexp.Write(w, r, []model.RouterSnapshot{snap}, false)
	}
}
