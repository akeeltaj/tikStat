// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package transport_test

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/transport"
)

type stubTransport struct {
	getFn   func(ctx context.Context, path string, query url.Values) ([]byte, error)
	postFn  func(ctx context.Context, path string, body any) ([]byte, error)
	closeFn func() error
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
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}

func TestPriorityContextHelpers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if transport.IsHighPriority(ctx) {
		t.Fatalf("expected default context to be normal priority")
	}

	high := transport.WithHighPriority(ctx)
	if !transport.IsHighPriority(high) {
		t.Fatalf("expected high-priority context to report true")
	}
}

func TestPriorityGateSerializesCalls(t *testing.T) {
	t.Parallel()

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
	)

	stub := &stubTransport{
		getFn: func(_ context.Context, _ string, _ url.Values) ([]byte, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)
			return []byte("[]"), nil
		},
		postFn: func(_ context.Context, _ string, _ any) ([]byte, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)
			return []byte("[]"), nil
		},
	}

	gate := transport.NewPriorityGate(stub)

	const callers = 8
	var wg sync.WaitGroup
	errs := make(chan error, callers)

	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx := context.Background()
			if idx%2 == 0 {
				_, err := gate.Get(ctx, "/interface", nil)
				errs <- err
				return
			}
			_, err := gate.Post(ctx, "/interface/ethernet/monitor", map[string]string{"once": ""})
			errs <- err
		}(i)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max in-flight concurrency = %d, want 1", got)
	}
}

func TestPriorityGatePreemptsNormalWithHighPriority(t *testing.T) {
	t.Parallel()

	aEntered := make(chan struct{})
	releaseA := make(chan struct{})

	var (
		mu    sync.Mutex
		order []string
	)

	stub := &stubTransport{
		getFn: func(_ context.Context, path string, _ url.Values) ([]byte, error) {
			mu.Lock()
			order = append(order, path)
			mu.Unlock()
			if path == "A" {
				close(aEntered)
				<-releaseA
			}
			return []byte("[]"), nil
		},
	}

	gate := transport.NewPriorityGate(stub)

	var wg sync.WaitGroup
	wg.Add(4)

	// Start A so it holds the gate.
	go func() {
		defer wg.Done()
		if _, err := gate.Get(context.Background(), "A", nil); err != nil {
			t.Errorf("caller A failed: %v", err)
		}
	}()
	<-aEntered

	// Enqueue normal waiters B1, B2 in sequence before high-priority H.
	go func() {
		defer wg.Done()
		if _, err := gate.Get(context.Background(), "B1", nil); err != nil {
			t.Errorf("caller B1 failed: %v", err)
		}
	}()
	time.Sleep(15 * time.Millisecond)

	go func() {
		defer wg.Done()
		if _, err := gate.Get(context.Background(), "B2", nil); err != nil {
			t.Errorf("caller B2 failed: %v", err)
		}
	}()
	time.Sleep(15 * time.Millisecond)

	go func() {
		defer wg.Done()
		ctx := transport.WithHighPriority(context.Background())
		if _, err := gate.Get(ctx, "H", nil); err != nil {
			t.Errorf("caller H failed: %v", err)
		}
	}()
	time.Sleep(15 * time.Millisecond)

	close(releaseA)
	wg.Wait()

	want := []string{"A", "H", "B1", "B2"}
	if !slices.Equal(order, want) {
		t.Fatalf("execution order = %v, want %v", order, want)
	}
}

func TestPriorityGateCanceledWaiterReturnsErrBusy(t *testing.T) {
	t.Parallel()

	aEntered := make(chan struct{})
	releaseA := make(chan struct{})

	var (
		mu      sync.Mutex
		invoked []string
	)

	stub := &stubTransport{
		getFn: func(_ context.Context, path string, _ url.Values) ([]byte, error) {
			mu.Lock()
			invoked = append(invoked, path)
			mu.Unlock()
			if path == "A" {
				close(aEntered)
				<-releaseA
			}
			return []byte("[]"), nil
		},
	}

	gate := transport.NewPriorityGate(stub)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := gate.Get(context.Background(), "A", nil); err != nil {
			t.Errorf("caller A failed: %v", err)
		}
	}()
	<-aEntered

	// Waiter B times out while blocked locally on the gate.
	ctxB, cancelB := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancelB()
	bErrCh := make(chan error, 1)
	go func() {
		_, err := gate.Get(ctxB, "B", nil)
		bErrCh <- err
	}()

	errB := <-bErrCh
	if !errors.Is(errB, transport.ErrBusy) {
		t.Fatalf("caller B error = %v, want ErrBusy", errB)
	}

	// Waiter C must still acquire and complete cleanly once A releases.
	cDone := make(chan error, 1)
	go func() {
		_, err := gate.Get(context.Background(), "C", nil)
		cDone <- err
	}()
	time.Sleep(15 * time.Millisecond)

	close(releaseA)

	select {
	case errC := <-cDone:
		if errC != nil {
			t.Fatalf("caller C failed: %v", errC)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("caller C timed out: gate slot leaked")
	}

	wg.Wait()

	want := []string{"A", "C"}
	if !slices.Equal(invoked, want) {
		t.Fatalf("invoked = %v, want %v (B must not reach inner transport)", invoked, want)
	}
}

func TestPriorityGateCanceledWaiterRaceNeverLeaksOrInvokesInner(t *testing.T) {
	t.Parallel()

	for i := range 200 {
		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		var bInvoked atomic.Bool

		stub := &stubTransport{
			getFn: func(_ context.Context, path string, _ url.Values) ([]byte, error) {
				switch path {
				case "A":
					close(aEntered)
					<-releaseA
				case "B":
					bInvoked.Store(true)
				}
				return []byte("[]"), nil
			},
		}

		gate := transport.NewPriorityGate(stub)

		aDone := make(chan error, 1)
		go func() {
			_, err := gate.Get(context.Background(), "A", nil)
			aDone <- err
		}()
		<-aEntered

		ctxB, cancelB := context.WithCancel(context.Background())
		bDone := make(chan error, 1)
		go func() {
			_, err := gate.Get(ctxB, "B", nil)
			bDone <- err
		}()

		// Give B a chance to enqueue, then cancel before releasing A so any
		// handoff that still wins select(<-ch) observes a canceled context.
		time.Sleep(50 * time.Microsecond)
		cancelB()
		close(releaseA)

		if errA := <-aDone; errA != nil {
			t.Fatalf("iter %d: caller A failed: %v", i, errA)
		}
		if errB := <-bDone; !errors.Is(errB, transport.ErrBusy) {
			t.Fatalf("iter %d: caller B error = %v, want ErrBusy", i, errB)
		}
		if bInvoked.Load() {
			t.Fatalf("iter %d: canceled caller B invoked inner transport", i)
		}

		// Subsequent caller C must acquire the gate cleanly (no leaked token).
		cDone := make(chan error, 1)
		go func() {
			_, err := gate.Get(context.Background(), "C", nil)
			cDone <- err
		}()
		select {
		case errC := <-cDone:
			if errC != nil {
				t.Fatalf("iter %d: caller C failed: %v", i, errC)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: caller C timed out: gate slot leaked", i)
		}
	}
}

func TestPriorityGateCloseDelegates(t *testing.T) {
	t.Parallel()

	closed := false
	sentinel := errors.New("close error")
	stub := &stubTransport{
		closeFn: func() error {
			closed = true
			return sentinel
		},
	}

	gate := transport.NewPriorityGate(stub)
	err := gate.Close()
	if !closed {
		t.Fatalf("expected inner Close to be called")
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("Close error = %v, want %v", err, sentinel)
	}
}
