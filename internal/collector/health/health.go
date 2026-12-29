// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package health collects RouterOS /system/health sensors across both array
// (non-x86) and singleton object (x86) response shapes.
package health

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const healthPath = "/system/health"

var voltSuffixRe = regexp.MustCompile(`^\d+(?:\.\d+)?v$`)

// Collector implements collector.Collector for /system/health.
type Collector struct{}

// New returns a new health Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("health").
func (c *Collector) Name() string {
	return "health"
}

// Collect queries /system/health, inspecting the first non-whitespace byte to
// normalize non-x86 arrays and x86 singleton objects into model.HealthSensor.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, healthPath, nil)
	if err != nil {
		return fmt.Errorf("health: %s: %w", healthPath, err)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	switch trimmed[0] {
	case '[':
		sensors, err := decodeArray(trimmed)
		if err != nil {
			return fmt.Errorf("health: decode array: %w", err)
		}
		snap.Health = sensors
		return nil
	case '{':
		sensors, err := decodeObject(trimmed)
		if err != nil {
			return fmt.Errorf("health: decode object: %w", err)
		}
		snap.Health = sensors
		return nil
	default:
		return fmt.Errorf("health: unexpected JSON reply starting with %q", trimmed[0])
	}
}

func decodeArray(data []byte) ([]model.HealthSensor, error) {
	var rawRows []map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawRows); err != nil {
		return nil, err
	}

	sensors := make([]model.HealthSensor, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		val := rawToString(raw["value"])
		typ := strings.ToUpper(rawToString(raw["type"]))

		if name == "" && val == "" {
			continue
		}

		sensor := model.HealthSensor{
			ID:   id,
			Name: name,
			Type: typ,
		}
		assignTypedValue(&sensor, typ, val)
		sensors = append(sensors, sensor)
	}
	return sensors, nil
}

func decodeObject(data []byte) ([]model.HealthSensor, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	sensors := make([]model.HealthSensor, 0, len(keys))
	for _, key := range keys {
		if key == ".id" {
			continue
		}
		val := rawToString(raw[key])
		if val == "" {
			continue
		}

		sensor := model.HealthSensor{Name: key}
		typ := classifyX86Key(key)
		if typ != "" {
			sensor.Type = typ
			assignTypedValue(&sensor, typ, val)
			sensors = append(sensors, sensor)
			continue
		}
		if isStateKey(key) {
			sensor.State = val
			sensors = append(sensors, sensor)
			continue
		}
		if _, isNum := ros.ParseFloat64(val); !isNum {
			sensor.State = val
			sensors = append(sensors, sensor)
		}
	}
	return sensors, nil
}

func assignTypedValue(sensor *model.HealthSensor, typ, val string) {
	if val == "" {
		return
	}
	switch typ {
	case "C":
		if v, ok := ros.ParseFloat64(val); ok {
			sensor.TemperatureC = &v
			return
		}
	case "V":
		if v, ok := ros.ParseFloat64(val); ok {
			sensor.VoltageV = &v
			return
		}
	case "A":
		if v, ok := ros.ParseFloat64(val); ok {
			sensor.CurrentA = &v
			return
		}
	case "W":
		if v, ok := ros.ParseFloat64(val); ok {
			sensor.PowerW = &v
			return
		}
	case "RPM":
		if v, ok := ros.ParseFloat64(val); ok {
			sensor.FanSpeedRPM = &v
			return
		}
	}
	sensor.State = val
}

func classifyX86Key(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	switch {
	case k == "core" || strings.Contains(k, "volt") || voltSuffixRe.MatchString(k):
		return "V"
	case strings.Contains(k, "temp"):
		return "C"
	case strings.Contains(k, "fan"):
		return "RPM"
	case strings.Contains(k, "current"):
		return "A"
	case strings.Contains(k, "power"):
		return "W"
	default:
		return ""
	}
}

func isStateKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	return k == "state" || strings.Contains(k, "state") || strings.Contains(k, "status")
}

func rawToString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
	}
	return strings.TrimSpace(string(trimmed))
}
