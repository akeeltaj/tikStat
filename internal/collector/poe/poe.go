// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package poe collects RouterOS /interface/ethernet/poe configuration,
// monitor status (leaving unmetered passive PoE power fields nil), and
// optional /interface/ethernet/poe/settings PSU budgets.
package poe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

const (
	poePath            = "/interface/ethernet/poe"
	poeProplist        = ".id,name,port-type,poe-out,poe-voltage,poe-priority,power-cycle-ping-enabled"
	poeMonitorPath     = "/interface/ethernet/poe/monitor"
	poeMonitorProplist = "name,port-type,poe-out,poe-voltage,poe-out-status,poe-out-voltage,poe-out-current,poe-out-power,poe-out-power-pair,power-cycle-host-alive"
	poeSettingsPath    = "/interface/ethernet/poe/settings"
)

var numberedPSURe = regexp.MustCompile(`^psu\d+-poe-out-max-power$`)

// Collector implements collector.Collector for /interface/ethernet/poe.
type Collector struct{}

// New returns a new poe Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("poe").
func (c *Collector) Name() string {
	return "poe"
}

// Collect queries /interface/ethernet/poe, merges /interface/ethernet/poe/monitor
// via rest.MonitorByIDs, and optionally reads /interface/ethernet/poe/settings.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, poePath, url.Values{".proplist": {poeProplist}})
	if err != nil {
		return fmt.Errorf("poe: %s: %w", poePath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("poe: decode %s: %w", poePath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	ports := make([]model.PoEPort, 0, len(rawRows))
	ids := make([]string, 0, len(rawRows))
	byID := make(map[string]int, len(rawRows))
	byName := make(map[string]int, len(rawRows))

	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		port := model.PoEPort{
			ID:             id,
			Name:           name,
			PortType:       rawToString(raw["port-type"]),
			Mode:           rawToString(raw["poe-out"]),
			VoltageSetting: rawToString(raw["poe-voltage"]),
		}
		if v, ok := ros.ParseInt64(rawToString(raw["poe-priority"])); ok {
			port.Priority = &v
		}
		if v, ok := ros.ParseBool(rawToString(raw["power-cycle-ping-enabled"])); ok {
			port.PowerCyclePingEnabled = &v
		}

		idx := len(ports)
		ports = append(ports, port)
		if id != "" {
			ids = append(ids, id)
			byID[id] = idx
		}
		if name != "" {
			byName[name] = idx
		}
	}

	if len(ports) == 0 {
		return nil
	}

	if err := c.mergeMonitor(ctx, t, ids, ports, byID, byName); err != nil {
		return err
	}
	snap.PoEPorts = ports

	psus, err := c.collectSettings(ctx, t)
	if err != nil {
		return err
	}
	if len(psus) > 0 {
		snap.PoEPSUs = psus
	}
	return nil
}

func (c *Collector) mergeMonitor(ctx context.Context, t transport.Transport, ids []string, ports []model.PoEPort, byID, byName map[string]int) error {
	if len(ids) == 0 {
		return nil
	}

	items, err := rest.MonitorByIDs(ctx, t, poeMonitorPath, ids, poeMonitorProplist)
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("poe: %s: %w", poeMonitorPath, err)
	}

	for _, item := range items {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(item, &raw); err != nil {
			return fmt.Errorf("poe: decode %s item: %w", poeMonitorPath, err)
		}

		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		idx, ok := -1, false
		if id != "" {
			idx, ok = byID[id]
		}
		if !ok && name != "" {
			idx, ok = byName[name]
		}
		if !ok {
			continue
		}

		port := &ports[idx]
		if v := rawToString(raw["port-type"]); v != "" {
			port.PortType = v
		}
		if v := rawToString(raw["poe-out"]); v != "" {
			port.Mode = v
		}
		if v := rawToString(raw["poe-voltage"]); v != "" {
			port.VoltageSetting = v
		}
		if v := rawToString(raw["poe-out-status"]); v != "" {
			port.OutStatus = v
		}
		if v := rawToString(raw["poe-out-power-pair"]); v != "" {
			port.PowerPair = v
		}
		if v, ok := ros.ParseBool(rawToString(raw["power-cycle-host-alive"])); ok {
			port.PowerCycleHostAlive = &v
		}
		// Only populate voltage/current/power when hardware returns numeric values.
		if v, ok := ros.ParseFloat64(rawToString(raw["poe-out-voltage"])); ok {
			port.OutVoltageV = &v
		}
		if mA, ok := ros.ParseFloat64(rawToString(raw["poe-out-current"])); ok {
			a := mA / 1000.0
			port.OutCurrentA = &a
		}
		if w, ok := ros.ParseFloat64(rawToString(raw["poe-out-power"])); ok {
			port.OutPowerW = &w
		}
	}
	return nil
}

func (c *Collector) collectSettings(ctx context.Context, t transport.Transport) ([]model.PoEPSU, error) {
	data, err := t.Get(ctx, poeSettingsPath, nil)
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil, nil
		}
		return nil, fmt.Errorf("poe: %s: %w", poeSettingsPath, err)
	}

	raw, err := decodeSettingsObject(data)
	if err != nil {
		return nil, fmt.Errorf("poe: decode %s: %w", poeSettingsPath, err)
	}
	if len(raw) == 0 {
		return nil, nil
	}

	var psus []model.PoEPSU
	for key, valRaw := range raw {
		psuName, ok := normalizePSUKey(key)
		if !ok {
			continue
		}
		watts, ok := ros.ParseFloat64(rawToString(valRaw))
		if !ok {
			continue
		}
		psus = append(psus, model.PoEPSU{
			PSU:       psuName,
			MaxPowerW: &watts,
		})
	}
	sort.Slice(psus, func(i, j int) bool {
		return psus[i].PSU < psus[j].PSU
	})
	return psus, nil
}

func normalizePSUKey(key string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(key))
	switch {
	case k == "psu-poe-out-max-power":
		return "psu", true
	case k == "jack-poe-out-max-power":
		return "jack", true
	case k == "poe-out-limit-power":
		return "total", true
	case numberedPSURe.MatchString(k):
		return strings.TrimSuffix(k, "-poe-out-max-power"), true
	default:
		return "", false
	}
}

func decodeRows(data []byte) ([]map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func decodeSettingsObject(data []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	switch trimmed[0] {
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, nil
		}
		return rows[0], nil
	default:
		return nil, fmt.Errorf("unexpected JSON reply starting with %q", trimmed[0])
	}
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
