// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package arp_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/arp"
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
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "arp", name))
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

func TestCollectARPIncompleteAndMultiVRF(t *testing.T) {
	c := arp.New()
	if c.Name() != "arp" {
		t.Fatalf("Name() = %q, want arp", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			if path != "/ip/arp" {
				return nil, errors.New("unexpected GET: " + path)
			}
			return readFixture(t, "arp.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	wantProp := ".id,address,mac-address,interface,status,vrf,dynamic,dhcp,complete,published,disabled,invalid"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantProp {
		t.Errorf(".proplist = %q, want %q", got, wantProp)
	}

	if len(snap.ARPEntries) != 3 {
		t.Fatalf("len(ARPEntries) = %d, want 3", len(snap.ARPEntries))
	}

	// Row 0 and Row 1 share IP across distinct VRFs ("main" vs "mgmt"); MAC normalized uppercase.
	e0 := snap.ARPEntries[0]
	if e0.ID != "*1" || e0.Address != "192.0.2.10" || e0.MACAddress != "02:00:00:50:00:AA" || e0.Interface != "ether2" || e0.Status != "reachable" || e0.VRF != "main" {
		t.Errorf("e0 = %+v", e0)
	}
	assertBool(t, "e0.Dynamic", e0.Dynamic, true)
	assertBool(t, "e0.DHCP", e0.DHCP, true)
	assertBool(t, "e0.Complete", e0.Complete, true)

	e1 := snap.ARPEntries[1]
	if e1.ID != "*2" || e1.Address != "192.0.2.10" || e1.MACAddress != "02:00:00:50:00:BB" || e1.Interface != "ether3" || e1.Status != "stale" || e1.VRF != "mgmt" {
		t.Errorf("e1 = %+v", e1)
	}

	// Row 2: incomplete entry with empty MAC retained.
	e2 := snap.ARPEntries[2]
	if e2.ID != "*3" || e2.Address != "198.51.100.99" || e2.MACAddress != "" || e2.Status != "incomplete" || e2.VRF != "main" {
		t.Errorf("e2 = %+v", e2)
	}
	assertBool(t, "e2.Complete", e2.Complete, false)
	assertBool(t, "e2.Published", e2.Published, false)
}

func TestCollectARPEmptyReplies(t *testing.T) {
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
			c := arp.New()
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.ARPEntries) != 0 {
				t.Fatalf("expected empty ARPEntries, got %d", len(snap.ARPEntries))
			}
		})
	}
}
