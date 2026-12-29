// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package bridgehost collects RouterOS /interface/bridge/host FDB entries.
package bridgehost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const (
	bridgeHostPath     = "/interface/bridge/host"
	bridgeHostProplist = ".id,mac-address,vid,on-interface,interface,bridge,dynamic,local,external,disabled,invalid,remote-ip,dhcpv4-ip,dhcpv4-status"
)

// Collector implements collector.Collector for /interface/bridge/host.
type Collector struct {
	includeLocal bool
}

// New returns a new bridge_host Collector. When includeLocal is false, rows
// marked local=true are omitted.
func New(includeLocal bool) *Collector {
	return &Collector{includeLocal: includeLocal}
}

// Name returns the collector identifier ("bridge_host").
func (c *Collector) Name() string {
	return "bridge_host"
}

// Collect queries /interface/bridge/host and populates snap.BridgeHosts.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, bridgeHostPath, url.Values{".proplist": {bridgeHostProplist}})
	if err != nil {
		return fmt.Errorf("bridge_host: %s: %w", bridgeHostPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("bridge_host: decode %s: %w", bridgeHostPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	hosts := make([]model.BridgeHost, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		mac := ros.NormalizeMAC(rawToString(raw["mac-address"]))
		bridge := rawToString(raw["bridge"])
		iface := rawToString(raw["on-interface"])
		if iface == "" {
			iface = rawToString(raw["interface"])
		}
		if id == "" && mac == "" && bridge == "" && iface == "" {
			continue
		}

		local := parseBoolPtr(raw["local"])
		if !c.includeLocal && local != nil && *local {
			continue
		}

		hosts = append(hosts, model.BridgeHost{
			ID:           id,
			Bridge:       bridge,
			Interface:    iface,
			MACAddress:   mac,
			VID:          rawToString(raw["vid"]),
			Dynamic:      parseBoolPtr(raw["dynamic"]),
			Local:        local,
			External:     parseBoolPtr(raw["external"]),
			Disabled:     parseBoolPtr(raw["disabled"]),
			Invalid:      parseBoolPtr(raw["invalid"]),
			RemoteIP:     rawToString(raw["remote-ip"]),
			DHCPv4IP:     rawToString(raw["dhcpv4-ip"]),
			DHCPv4Status: rawToString(raw["dhcpv4-status"]),
		})
	}

	if len(hosts) > 0 {
		snap.BridgeHosts = hosts
	}
	return nil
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

func parseBoolPtr(raw json.RawMessage) *bool {
	v, ok := ros.ParseBool(rawToString(raw))
	if !ok {
		return nil
	}
	return &v
}
