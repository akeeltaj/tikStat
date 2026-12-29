// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package collector defines the Collector interface and Registry shared across
// all RouterOS telemetry collectors.
package collector

import (
	"context"
	"sync"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
)

// Collector fetches telemetry for one logical area from a RouterOS device and
// populates the corresponding fields on snap.
type Collector interface {
	Name() string
	Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error
}

// Registry stores named collectors for lookup by scrape profile.
type Registry struct {
	mu         sync.RWMutex
	collectors map[string]Collector
}

// NewRegistry returns an empty collector Registry.
func NewRegistry() *Registry {
	return &Registry{
		collectors: make(map[string]Collector),
	}
}

// Register adds c to the registry keyed by c.Name().
// It panics if c is nil or returns an empty name.
func (r *Registry) Register(c Collector) {
	if c == nil {
		panic("collector: cannot register nil collector")
	}
	name := c.Name()
	if name == "" {
		panic("collector: cannot register collector with empty name")
	}
	r.mu.Lock()
	r.collectors[name] = c
	r.mu.Unlock()
}

// Get returns the registered collector matching name, if present.
func (r *Registry) Get(name string) (Collector, bool) {
	r.mu.RLock()
	c, ok := r.collectors[name]
	r.mu.RUnlock()
	return c, ok
}
