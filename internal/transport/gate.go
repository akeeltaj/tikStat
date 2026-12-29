// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net/url"
	"sync"
)

// PriorityGate wraps a Transport and serializes individual Get/Post calls for
// a single router. Waiters marked with WithHighPriority are granted access ahead
// of normal waiters whenever the gate becomes free. Callers whose context ends
// while waiting locally receive ErrBusy without invoking the inner transport.
type PriorityGate struct {
	inner Transport

	mu            sync.Mutex
	busy          bool
	highWaiters   []chan struct{}
	normalWaiters []chan struct{}
}

// NewPriorityGate returns a PriorityGate serializing calls to inner.
func NewPriorityGate(inner Transport) *PriorityGate {
	return &PriorityGate{inner: inner}
}

// Get acquires the gate, invokes inner.Get, and releases the gate.
func (g *PriorityGate) Get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	if err := g.acquire(ctx); err != nil {
		return nil, err
	}
	defer g.release()
	return g.inner.Get(ctx, path, query)
}

// Post acquires the gate, invokes inner.Post, and releases the gate.
func (g *PriorityGate) Post(ctx context.Context, path string, body any) ([]byte, error) {
	if err := g.acquire(ctx); err != nil {
		return nil, err
	}
	defer g.release()
	return g.inner.Post(ctx, path, body)
}

// Close delegates to the wrapped Transport.
func (g *PriorityGate) Close() error {
	return g.inner.Close()
}

func (g *PriorityGate) acquire(ctx context.Context) error {
	high := IsHighPriority(ctx)

	g.mu.Lock()
	if ctx.Err() != nil {
		g.mu.Unlock()
		return ErrBusy
	}
	if !g.busy {
		g.busy = true
		g.mu.Unlock()
		return nil
	}

	ch := make(chan struct{}, 1)
	if high {
		g.highWaiters = append(g.highWaiters, ch)
	} else {
		g.normalWaiters = append(g.normalWaiters, ch)
	}
	g.mu.Unlock()

	select {
	case <-ch:
		if ctx.Err() != nil {
			g.release()
			return ErrBusy
		}
		return nil
	case <-ctx.Done():
		g.mu.Lock()
		removed := removeWaiter(&g.highWaiters, ch) || removeWaiter(&g.normalWaiters, ch)
		g.mu.Unlock()
		if !removed {
			// release() already dequeued ch and transferred ownership of the
			// busy slot; pass the slot on so it is never leaked.
			g.release()
		}
		return ErrBusy
	}
}

func (g *PriorityGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()

	if len(g.highWaiters) > 0 {
		ch := popWaiter(&g.highWaiters)
		ch <- struct{}{}
		return
	}
	if len(g.normalWaiters) > 0 {
		ch := popWaiter(&g.normalWaiters)
		ch <- struct{}{}
		return
	}
	g.busy = false
}

func popWaiter(queue *[]chan struct{}) chan struct{} {
	q := *queue
	ch := q[0]
	copy(q, q[1:])
	q[len(q)-1] = nil
	*queue = q[:len(q)-1]
	return ch
}

func removeWaiter(queue *[]chan struct{}, target chan struct{}) bool {
	q := *queue
	for i, ch := range q {
		if ch == target {
			copy(q[i:], q[i+1:])
			q[len(q)-1] = nil
			*queue = q[:len(q)-1]
			return true
		}
	}
	return false
}
