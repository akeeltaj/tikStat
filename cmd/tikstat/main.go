// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Command tikstat runs the MikroTik RouterOS v7 Prometheus Pull exporter.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector"
	"github.com/akeeltaj/tikstat/internal/collector/arp"
	"github.com/akeeltaj/tikstat/internal/collector/bridgehost"
	"github.com/akeeltaj/tikstat/internal/collector/dhcp"
	"github.com/akeeltaj/tikstat/internal/collector/disk"
	"github.com/akeeltaj/tikstat/internal/collector/health"
	"github.com/akeeltaj/tikstat/internal/collector/iface"
	"github.com/akeeltaj/tikstat/internal/collector/poe"
	"github.com/akeeltaj/tikstat/internal/collector/system"
	"github.com/akeeltaj/tikstat/internal/collector/wifi"
	"github.com/akeeltaj/tikstat/internal/config"
	"github.com/akeeltaj/tikstat/internal/scraper"
	"github.com/akeeltaj/tikstat/internal/server"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const shutdownTimeout = 10 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "tikstat: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "/etc/tikstat/config.yaml", "path to YAML configuration file")
	showVersion := flag.Bool("version", false, "print version information and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("tikstat version=%s commit=%s date=%s\n", version, commit, date)
		return nil
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	handles := make([]*scraper.RouterHandle, 0, len(cfg.Routers))
	for _, rc := range cfg.Routers {
		client, err := rest.NewClient(rest.ClientOptions{
			Address:        rc.Address,
			Username:       rc.Username,
			Password:       rc.Password,
			TLS:            rc.TLS,
			AllowHTTP:      rc.AllowHTTP,
			RequestTimeout: rc.RequestTimeout,
		})
		if err != nil {
			closeHandles(handles)
			return fmt.Errorf("init router %q: %w", rc.Name, err)
		}
		handles = append(handles, &scraper.RouterHandle{
			Config:     rc,
			Transport:  client,
			Collectors: buildCollectorRegistry(rc.Collectors),
		})
	}

	sc := scraper.New(cfg, handles, logger)
	var ready atomic.Bool
	ready.Store(true)

	srv := &http.Server{
		Addr:              cfg.Server.ListenAddress,
		Handler:           server.New(cfg, sc, &ready, logger),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting HTTP server",
			"listen_address", cfg.Server.ListenAddress,
			"routers", len(cfg.Routers),
			"version", version,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var serveErr error
	select {
	case err := <-errCh:
		serveErr = err
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	ready.Store(false)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("HTTP server graceful shutdown error", "error", err)
		if serveErr == nil {
			serveErr = err
		}
	}

	if err := sc.Close(); err != nil {
		logger.Warn("scraper transport close error", "error", err)
		if serveErr == nil {
			serveErr = err
		}
	}

	return serveErr
}

func buildCollectorRegistry(cfg config.CollectorsConfig) *collector.Registry {
	reg := collector.NewRegistry()
	reg.Register(system.New())
	reg.Register(health.New())
	reg.Register(disk.New())
	reg.Register(iface.NewCounters())
	reg.Register(iface.NewInventory(cfg.InterfaceInventory.EthernetExtendedStats))
	reg.Register(poe.New())
	reg.Register(dhcp.New())
	reg.Register(wifi.NewRadios())
	reg.Register(wifi.NewClients())
	reg.Register(bridgehost.New(cfg.BridgeHost.IncludeLocal))
	reg.Register(arp.New())
	return reg
}

func closeHandles(handles []*scraper.RouterHandle) {
	for _, h := range handles {
		if h.Transport != nil {
			_ = h.Transport.Close()
		}
	}
}
