// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package dhcp_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector/dhcp"
	"github.com/akeeltaj/tikstat/internal/model"
)

type fakeTransport struct {
	getFn    func(path string, query url.Values) ([]byte, error)
	getCalls []struct {
		path  string
		query url.Values
	}
}

func (f *fakeTransport) Get(_ context.Context, path string, query url.Values) ([]byte, error) {
	f.getCalls = append(f.getCalls, struct {
		path  string
		query url.Values
	}{path: path, query: query})
	if f.getFn == nil {
		return nil, errors.New("unexpected GET: " + path)
	}
	return f.getFn(path, query)
}

func (f *fakeTransport) Post(_ context.Context, path string, _ any) ([]byte, error) {
	return nil, errors.New("unexpected POST: " + path)
}

func (f *fakeTransport) Close() error { return nil }

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "dhcp", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func assertBool(t *testing.T, label string, got *bool, want bool) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func assertUint64(t *testing.T, label string, got *uint64, want uint64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %d", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %d, want %d", label, *got, want)
	}
}

func assertDuration(t *testing.T, label string, got *time.Duration, want time.Duration) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCollectDHCPLeasesAndPoolsFallback(t *testing.T) {
	c := dhcp.New()
	if c.Name() != "dhcp" {
		t.Fatalf("Name() = %q, want dhcp", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/ip/dhcp-server/lease":
				return readFixture(t, "leases.json"), nil
			case "/ip/pool":
				return readFixture(t, "pools.json"), nil
			case "/ip/pool/used":
				return readFixture(t, "pool_used.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if len(ft.getCalls) != 3 {
		t.Fatalf("len(getCalls) = %d, want 3", len(ft.getCalls))
	}
	wantLeaseProp := ".id,address,mac-address,active-address,active-mac-address,host-name,comment,server,active-server,status,dynamic,disabled,blocked,radius,expires-after,last-seen,age"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantLeaseProp {
		t.Errorf("lease .proplist = %q, want %q", got, wantLeaseProp)
	}
	wantPoolProp := ".id,name,ranges,total,used,available"
	if got := ft.getCalls[1].query.Get(".proplist"); got != wantPoolProp {
		t.Errorf("pool .proplist = %q, want %q", got, wantPoolProp)
	}
	wantPoolUsedProp := ".id,pool,address"
	if got := ft.getCalls[2].query.Get(".proplist"); got != wantPoolUsedProp {
		t.Errorf("pool/used .proplist = %q, want %q", got, wantPoolUsedProp)
	}

	if len(snap.DHCPLeases) != 4 {
		t.Fatalf("len(DHCPLeases) = %d, want 4", len(snap.DHCPLeases))
	}

	// *1: static lease with expires-after > 0 keeps Dynamic=false; bound prefers active-* and uppercases MAC.
	l0 := snap.DHCPLeases[0]
	if l0.ID != "*1" || l0.Address != "192.0.2.11" || l0.MACAddress != "02:00:00:00:01:AA" || l0.Server != "dhcp-lan-active" || l0.Status != "bound" {
		t.Errorf("l0 = %+v", l0)
	}
	assertBool(t, "l0.Dynamic", l0.Dynamic, false)
	assertBool(t, "l0.Disabled", l0.Disabled, false)
	assertDuration(t, "l0.ExpiresAfter", l0.ExpiresAfter, 10*time.Minute)
	assertDuration(t, "l0.LastSeen", l0.LastSeen, 30*time.Second)
	assertDuration(t, "l0.Age", l0.Age, 2*time.Hour+15*time.Minute)

	// *2 and *3: colliding disabled reservation + active lease keep distinct .id values.
	l1 := snap.DHCPLeases[1]
	l2 := snap.DHCPLeases[2]
	if l1.ID == l2.ID || l1.ID != "*2" || l2.ID != "*3" {
		t.Errorf("expected distinct colliding IDs *2 and *3, got %q and %q", l1.ID, l2.ID)
	}
	if l1.LastSeen != nil {
		t.Errorf("l1.LastSeen for 'never' = %v, want nil", *l1.LastSeen)
	}
	assertBool(t, "l1.Disabled", l1.Disabled, true)
	assertBool(t, "l2.Dynamic", l2.Dynamic, true)

	// *4: waiting lease ignores stale active-* fields and prefers base fields; 'never' -> nil.
	l3 := snap.DHCPLeases[3]
	if l3.Address != "192.0.2.30" || l3.MACAddress != "02:00:00:00:03:03" {
		t.Errorf("non-bound lease should use base address/MAC, got %+v", l3)
	}
	if l3.LastSeen != nil {
		t.Errorf("l3.LastSeen = %v, want nil", *l3.LastSeen)
	}
	assertBool(t, "l3.Blocked", l3.Blocked, true)
	assertBool(t, "l3.Radius", l3.Radius, true)

	// Pools: *1 uses direct counts, *2 and *3 fall back to ranges + /ip/pool/used (strictly per-pool).
	if len(snap.IPPools) != 3 {
		t.Fatalf("len(IPPools) = %d, want 3", len(snap.IPPools))
	}
	p0 := snap.IPPools[0]
	if p0.ID != "*1" || p0.Name != "pool-lan" {
		t.Errorf("p0 = %+v", p0)
	}
	assertUint64(t, "p0.Capacity", p0.Capacity, 100)
	assertUint64(t, "p0.Used", p0.Used, 25)
	assertUint64(t, "p0.Available", p0.Available, 75)

	p1 := snap.IPPools[1]
	// 198.51.100.10-198.51.100.19 (10) + 198.51.100.30 (1) = 11; 3 used -> 8 available.
	assertUint64(t, "p1.Capacity", p1.Capacity, 11)
	assertUint64(t, "p1.Used", p1.Used, 3)
	assertUint64(t, "p1.Available", p1.Available, 8)

	p2 := snap.IPPools[2]
	// 203.0.113.10-203.0.113.14 (5); 1 used -> 4 available.
	assertUint64(t, "p2.Capacity", p2.Capacity, 5)
	assertUint64(t, "p2.Used", p2.Used, 1)
	assertUint64(t, "p2.Available", p2.Available, 4)
}

func TestCollectDHCPPoolWithCountsSkipsPoolUsed(t *testing.T) {
	c := dhcp.New()
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/ip/dhcp-server/lease":
				return []byte("[]"), nil
			case "/ip/pool":
				return []byte(`[{".id":"*1","name":"pool-lan","ranges":"192.0.2.10-192.0.2.19","total":"10","used":"4","available":"6"}]`), nil
			case "/ip/pool/used":
				return nil, errors.New("/ip/pool/used must not be called when counts are present")
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(ft.getCalls) != 2 {
		t.Fatalf("len(getCalls) = %d, want 2 (no /ip/pool/used)", len(ft.getCalls))
	}
	if len(snap.IPPools) != 1 {
		t.Fatalf("len(IPPools) = %d, want 1", len(snap.IPPools))
	}
	assertUint64(t, "Capacity", snap.IPPools[0].Capacity, 10)
	assertUint64(t, "Used", snap.IPPools[0].Used, 4)
	assertUint64(t, "Available", snap.IPPools[0].Available, 6)
}

func TestCollectDHCPEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "empty object row", data: "[{}]"},
		{name: "null", data: "null"},
		{name: "blank", data: "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dhcp.New()
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.DHCPLeases) != 0 || len(snap.IPPools) != 0 {
				t.Fatalf("expected empty snapshot, got leases=%d pools=%d", len(snap.DHCPLeases), len(snap.IPPools))
			}
		})
	}
}
