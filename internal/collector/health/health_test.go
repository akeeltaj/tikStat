// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package health_test

import (
	"context"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/health"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
)

type fakeTransport struct {
	data []byte
	err  error
}

func (f *fakeTransport) Get(_ context.Context, path string, _ url.Values) ([]byte, error) {
	if path != "/system/health" {
		return nil, errors.New("unexpected path: " + path)
	}
	return f.data, f.err
}

func (f *fakeTransport) Post(_ context.Context, path string, _ any) ([]byte, error) {
	return nil, errors.New("unexpected POST: " + path)
}

func (f *fakeTransport) Close() error { return nil }

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "health", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func sensorByName(sensors []model.HealthSensor, name string) (model.HealthSensor, bool) {
	for _, s := range sensors {
		if s.Name == name {
			return s, true
		}
	}
	return model.HealthSensor{}, false
}

func assertFloatClose(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCollectHealthNonX86Array(t *testing.T) {
	c := health.New()
	if c.Name() != "health" {
		t.Fatalf("Name() = %q, want %q", c.Name(), "health")
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), &fakeTransport{data: readFixture(t, "non_x86.json")}, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if len(snap.Health) != 7 {
		t.Fatalf("len(Health) = %d, want 7", len(snap.Health))
	}

	if s, ok := sensorByName(snap.Health, "voltage"); !ok {
		t.Error("missing voltage sensor")
	} else {
		assertFloatClose(t, "voltage.VoltageV", s.VoltageV, 24.2)
		if s.ID != "*1" || s.Type != "V" {
			t.Errorf("voltage metadata = %+v", s)
		}
	}
	if s, ok := sensorByName(snap.Health, "current"); !ok {
		t.Error("missing current sensor")
	} else {
		assertFloatClose(t, "current.CurrentA", s.CurrentA, 0.85)
	}
	if s, ok := sensorByName(snap.Health, "power-consumption"); !ok {
		t.Error("missing power-consumption sensor")
	} else {
		assertFloatClose(t, "power.PowerW", s.PowerW, 20.6)
	}
	if s, ok := sensorByName(snap.Health, "cpu-temperature"); !ok {
		t.Error("missing cpu-temperature sensor")
	} else {
		assertFloatClose(t, "cpu-temperature.TemperatureC", s.TemperatureC, 48)
	}
	if s, ok := sensorByName(snap.Health, "fan1-speed"); !ok {
		t.Error("missing fan1-speed sensor")
	} else {
		assertFloatClose(t, "fan1-speed.FanSpeedRPM", s.FanSpeedRPM, 1850)
	}
	if s, ok := sensorByName(snap.Health, "psu1-state"); !ok {
		t.Error("missing psu1-state sensor")
	} else if s.State != "ok" {
		t.Errorf("psu1-state = %q, want ok", s.State)
	}
	if s, ok := sensorByName(snap.Health, "psu2-state"); !ok {
		t.Error("missing psu2-state sensor")
	} else if s.State != "fail" {
		t.Errorf("psu2-state = %q, want fail", s.State)
	}
}

func TestCollectHealthX86Object(t *testing.T) {
	c := health.New()
	snap := &model.RouterSnapshot{Router: "chr-edge"}
	if err := c.Collect(context.Background(), &fakeTransport{data: readFixture(t, "x86.json")}, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if len(snap.Health) != 8 {
		t.Fatalf("len(Health) = %d, want 8: %+v", len(snap.Health), snap.Health)
	}

	voltCases := map[string]float64{
		"core": 1.2,
		"3.3v": 3.31,
		"5v":   5.04,
		"12v":  12.08,
	}
	for name, want := range voltCases {
		s, ok := sensorByName(snap.Health, name)
		if !ok {
			t.Errorf("missing sensor %s", name)
			continue
		}
		assertFloatClose(t, name+".VoltageV", s.VoltageV, want)
	}

	tempCases := map[string]float64{
		"cpu-temp":   44,
		"board-temp": 36,
	}
	for name, want := range tempCases {
		s, ok := sensorByName(snap.Health, name)
		if !ok {
			t.Errorf("missing sensor %s", name)
			continue
		}
		assertFloatClose(t, name+".TemperatureC", s.TemperatureC, want)
	}

	if s, ok := sensorByName(snap.Health, "fan1"); !ok {
		t.Error("missing fan1 sensor")
	} else {
		assertFloatClose(t, "fan1.FanSpeedRPM", s.FanSpeedRPM, 1200)
	}
	if s, ok := sensorByName(snap.Health, "state"); !ok {
		t.Error("missing state sensor")
	} else if s.State != "enabled" {
		t.Errorf("state = %q, want enabled", s.State)
	}
}

func TestCollectHealthEmptyAndMalformedReplies(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "array with empty object", data: "[{}]"},
		{name: "empty object", data: "{}"},
		{name: "blank body", data: "   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := health.New()
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), &fakeTransport{data: []byte(tc.data)}, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.Health) != 0 {
				t.Fatalf("expected 0 sensors, got %d: %+v", len(snap.Health), snap.Health)
			}
		})
	}
}

func TestCollectHealthPropagatesNotSupported(t *testing.T) {
	c := health.New()
	snap := &model.RouterSnapshot{Router: "router-edge"}
	err := c.Collect(context.Background(), &fakeTransport{err: transport.ErrNotSupported}, snap)
	if !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}
