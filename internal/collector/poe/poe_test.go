// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package poe_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/poe"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

type postCall struct {
	path string
	body map[string]string
}

type fakeTransport struct {
	getFn    func(path string, query url.Values) ([]byte, error)
	postFn   func(path string, body map[string]string) ([]byte, error)
	getCalls []struct {
		path  string
		query url.Values
	}
	postCalls []postCall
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

func (f *fakeTransport) Post(_ context.Context, path string, body any) ([]byte, error) {
	m := map[string]string{}
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
	}
	f.postCalls = append(f.postCalls, postCall{path: path, body: m})
	if f.postFn == nil {
		return nil, errors.New("unexpected POST: " + path)
	}
	return f.postFn(path, m)
}

func (f *fakeTransport) Close() error { return nil }

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "poe", name))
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

func assertInt64(t *testing.T, label string, got *int64, want int64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %d", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %d, want %d", label, *got, want)
	}
}

func assertFloat64(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCollectPoEMeteredPassiveAndSettings(t *testing.T) {
	c := poe.New()
	if c.Name() != "poe" {
		t.Fatalf("Name() = %q, want poe", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface/ethernet/poe":
				return readFixture(t, "poe.json"), nil
			case "/interface/ethernet/poe/settings":
				return readFixture(t, "poe_settings.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(path string, _ map[string]string) ([]byte, error) {
			if path != "/interface/ethernet/poe/monitor" {
				return nil, errors.New("unexpected POST: " + path)
			}
			return readFixture(t, "poe_monitor.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "switch-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	wantPoEProp := ".id,name,port-type,poe-out,poe-voltage,poe-priority,power-cycle-ping-enabled"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantPoEProp {
		t.Errorf("/interface/ethernet/poe .proplist = %q, want %q", got, wantPoEProp)
	}

	if len(ft.postCalls) != 1 {
		t.Fatalf("len(postCalls) = %d, want 1", len(ft.postCalls))
	}
	wantMonProp := "name,port-type,poe-out,poe-voltage,poe-out-status,poe-out-voltage,poe-out-current,poe-out-power,poe-out-power-pair,power-cycle-host-alive"
	if ft.postCalls[0].body["numbers"] != "*5,*6,*7" || ft.postCalls[0].body["once"] != "" {
		t.Errorf("monitor body = %+v", ft.postCalls[0].body)
	}
	if got := ft.postCalls[0].body[".proplist"]; got != wantMonProp {
		t.Errorf("monitor .proplist = %q, want %q", got, wantMonProp)
	}

	if len(snap.PoEPorts) != 3 {
		t.Fatalf("len(PoEPorts) = %d, want 3", len(snap.PoEPorts))
	}

	// Metered active PoE port.
	p0 := snap.PoEPorts[0]
	if p0.ID != "*5" || p0.Name != "ether5-ap" || p0.PortType != "poe-out" || p0.Mode != "auto-on" || p0.VoltageSetting != "high" || p0.OutStatus != "powered-on" || p0.PowerPair != "b" {
		t.Errorf("p0 = %+v", p0)
	}
	assertInt64(t, "p0.Priority", p0.Priority, 10)
	assertBool(t, "p0.PowerCyclePingEnabled", p0.PowerCyclePingEnabled, true)
	assertBool(t, "p0.PowerCycleHostAlive", p0.PowerCycleHostAlive, true)
	assertFloat64(t, "p0.OutVoltageV", p0.OutVoltageV, 53.2)
	// 210 mA -> 0.21 A.
	assertFloat64(t, "p0.OutCurrentA", p0.OutCurrentA, 0.21)
	assertFloat64(t, "p0.OutPowerW", p0.OutPowerW, 11.2)

	// Unmetered passive PoE port: NEVER emit 0 for voltage/current/power.
	p1 := snap.PoEPorts[1]
	if p1.ID != "*6" || p1.Name != "ether6-cam" || p1.OutStatus != "waiting-for-load" {
		t.Errorf("p1 = %+v", p1)
	}
	if p1.OutVoltageV != nil || p1.OutCurrentA != nil || p1.OutPowerW != nil {
		t.Errorf("passive PoE port must leave voltage/current/power nil, got V=%v A=%v W=%v",
			p1.OutVoltageV, p1.OutCurrentA, p1.OutPowerW)
	}
	assertBool(t, "p1.PowerCycleHostAlive", p1.PowerCycleHostAlive, false)

	// PSU budgets sorted by normalized name.
	wantPSUs := map[string]float64{
		"jack":  45,
		"psu":   76,
		"psu1":  162.5,
		"psu2":  160,
		"total": 240,
	}
	if len(snap.PoEPSUs) != len(wantPSUs) {
		t.Fatalf("len(PoEPSUs) = %d, want %d: %+v", len(snap.PoEPSUs), len(wantPSUs), snap.PoEPSUs)
	}
	for _, psu := range snap.PoEPSUs {
		want, ok := wantPSUs[psu.PSU]
		if !ok {
			t.Errorf("unexpected PSU entry: %+v", psu)
			continue
		}
		assertFloat64(t, "psu."+psu.PSU, psu.MaxPowerW, want)
	}
}

func TestCollectPoEChurnFallback(t *testing.T) {
	c := poe.New()
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface/ethernet/poe":
				return readFixture(t, "poe.json"), nil
			case "/interface/ethernet/poe/settings":
				return nil, transport.ErrNotSupported
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(_ string, body map[string]string) ([]byte, error) {
			switch body["numbers"] {
			case "*5,*6,*7":
				return nil, rest.ErrNoSuchItem
			case "*5":
				return []byte(`[{"name":"ether5-ap","poe-out-status":"powered-on","poe-out-voltage":"53.2","poe-out-current":"210","poe-out-power":"11.2"}]`), nil
			case "*6":
				return []byte(`[{"name":"ether6-cam","poe-out-status":"waiting-for-load"}]`), nil
			case "*7":
				return nil, rest.ErrNoSuchItem
			default:
				return nil, errors.New("unexpected numbers: " + body["numbers"])
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "switch-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(ft.postCalls) != 4 {
		t.Fatalf("len(postCalls) = %d, want 4 (1 batch + 3 fallback)", len(ft.postCalls))
	}
	assertFloat64(t, "p0.OutPowerW", snap.PoEPorts[0].OutPowerW, 11.2)
	if snap.PoEPorts[1].OutVoltageV != nil || snap.PoEPorts[1].OutCurrentA != nil || snap.PoEPorts[1].OutPowerW != nil {
		t.Errorf("p1 should remain unmetered nil, got %+v", snap.PoEPorts[1])
	}
	if snap.PoEPorts[2].OutVoltageV != nil || snap.PoEPorts[2].OutCurrentA != nil || snap.PoEPorts[2].OutPowerW != nil {
		t.Errorf("vanished p2 should remain nil, got %+v", snap.PoEPorts[2])
	}
	if len(snap.PoEPSUs) != 0 {
		t.Errorf("expected 0 PoEPSUs when settings unsupported, got %+v", snap.PoEPSUs)
	}
}

func TestCollectPoEPropagatesNotSupported(t *testing.T) {
	c := poe.New()
	ft := &fakeTransport{
		getFn: func(_ string, _ url.Values) ([]byte, error) {
			return nil, transport.ErrNotSupported
		},
	}
	snap := &model.RouterSnapshot{Router: "router-edge"}
	err := c.Collect(context.Background(), ft, snap)
	if !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestCollectPoEEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "array with empty object", data: "[{}]"},
		{name: "blank body", data: "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := poe.New()
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.PoEPorts) != 0 || len(snap.PoEPSUs) != 0 {
				t.Fatalf("expected empty PoE snapshot, got ports=%d psus=%d", len(snap.PoEPorts), len(snap.PoEPSUs))
			}
		})
	}
}
