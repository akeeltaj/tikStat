// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package bridgehost_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/bridgehost"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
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
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "bridgehost", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestCollectBridgeHostIncludeLocalAndVLANs(t *testing.T) {
	c := bridgehost.New(true)
	if c.Name() != "bridge_host" {
		t.Fatalf("Name() = %q, want bridge_host", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			if path != "/interface/bridge/host" {
				return nil, errors.New("unexpected GET: " + path)
			}
			return readFixture(t, "hosts.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "switch-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	wantProp := ".id,mac-address,vid,on-interface,interface,bridge,dynamic,local,external,disabled,invalid,remote-ip,dhcpv4-ip,dhcpv4-status"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantProp {
		t.Errorf(".proplist = %q, want %q", got, wantProp)
	}

	if len(snap.BridgeHosts) != 3 {
		t.Fatalf("len(BridgeHosts) = %d, want 3", len(snap.BridgeHosts))
	}

	// Row 0: prefers on-interface ("ether2") over interface ("bridge-lan"); uppercase MAC.
	h0 := snap.BridgeHosts[0]
	if h0.ID != "*1" || h0.Interface != "ether2" || h0.Bridge != "bridge-lan" || h0.MACAddress != "02:00:00:40:00:AA" || h0.VID != "10" || h0.RemoteIP != "198.51.100.5" || h0.DHCPv4IP != "192.0.2.40" || h0.DHCPv4Status != "bound" {
		t.Errorf("h0 = %+v", h0)
	}

	// Row 1: distinct VLAN row for same MAC; falls back to interface ("ether3") when on-interface absent.
	h1 := snap.BridgeHosts[1]
	if h1.ID != "*2" || h1.Interface != "ether3" || h1.MACAddress != "02:00:00:40:00:AA" || h1.VID != "20" {
		t.Errorf("h1 = %+v", h1)
	}
	if h1.External == nil || !*h1.External {
		t.Errorf("h1.External = %v, want true", h1.External)
	}

	// Row 2: local row kept when includeLocal=true.
	if snap.BridgeHosts[2].Local == nil || !*snap.BridgeHosts[2].Local {
		t.Errorf("h2.Local = %v, want true", snap.BridgeHosts[2].Local)
	}
}

func TestCollectBridgeHostExcludeLocal(t *testing.T) {
	c := bridgehost.New(false)
	ft := &fakeTransport{
		getFn: func(_ string, _ url.Values) ([]byte, error) {
			return readFixture(t, "hosts.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "switch-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(snap.BridgeHosts) != 2 {
		t.Fatalf("len(BridgeHosts) = %d, want 2 (local excluded)", len(snap.BridgeHosts))
	}
	for _, h := range snap.BridgeHosts {
		if h.Local != nil && *h.Local {
			t.Errorf("unexpected local entry when includeLocal=false: %+v", h)
		}
	}
}

func TestCollectBridgeHostPropagatesNotSupported(t *testing.T) {
	c := bridgehost.New(true)
	ft := &fakeTransport{
		getFn: func(_ string, _ url.Values) ([]byte, error) {
			return nil, transport.ErrNotSupported
		},
	}
	if err := c.Collect(context.Background(), ft, &model.RouterSnapshot{}); !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestCollectBridgeHostEmptyReplies(t *testing.T) {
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
			c := bridgehost.New(true)
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "switch-core"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.BridgeHosts) != 0 {
				t.Fatalf("expected empty BridgeHosts, got %d", len(snap.BridgeHosts))
			}
		})
	}
}
