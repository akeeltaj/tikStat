// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package transport defines the RouterOS transport abstraction, sentinel
// errors, and per-router request prioritization gate.
package transport

import (
	"context"
	"errors"
	"net/url"
)

// Transport abstracts read-only communication with a RouterOS device so
// alternative backends (such as the binary API) can be added without changing
// collectors.
type Transport interface {
	Get(ctx context.Context, path string, query url.Values) ([]byte, error)
	Post(ctx context.Context, path string, body any) ([]byte, error)
	Close() error
}

// Sentinel errors returned by Transport implementations.
var (
	// ErrNotSupported indicates the endpoint, menu, or command is absent on the
	// target RouterOS device (missing package or hardware capability).
	ErrNotSupported = errors.New("transport: endpoint not supported")

	// ErrNotFound indicates the requested item or .id does not exist.
	ErrNotFound = errors.New("transport: not found")

	// ErrUnauthorized indicates authentication failed (HTTP 401).
	ErrUnauthorized = errors.New("transport: unauthorized")

	// ErrForbidden indicates insufficient permissions or policy restriction
	// (HTTP 403 or HTTP 500 permission errors).
	ErrForbidden = errors.New("transport: forbidden")

	// ErrSessionClosed indicates RouterOS terminated the session (e.g. 60s
	// server-side command limit).
	ErrSessionClosed = errors.New("transport: session closed")

	// ErrBusy indicates the caller's context expired while waiting locally on
	// the per-router request serialization gate before any request was sent.
	ErrBusy = errors.New("transport: router gate busy")
)

type priorityKey struct{}

// WithHighPriority returns a derived context marked for high-priority access
// through PriorityGate (used by the live scrape profile).
func WithHighPriority(ctx context.Context) context.Context {
	return context.WithValue(ctx, priorityKey{}, true)
}

// IsHighPriority reports whether ctx carries the high-priority marker.
func IsHighPriority(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	high, _ := ctx.Value(priorityKey{}).(bool)
	return high
}
