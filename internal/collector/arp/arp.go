// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package arp collects RouterOS /ip/arp entries, preserving incomplete rows
// and multi-VRF duplicates.
package arp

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
	arpPath     = "/ip/arp"
	arpProplist = ".id,address,mac-address,interface,status,vrf,dynamic,dhcp,complete,published,disabled,invalid"
)

// Collector implements collector.Collector for /ip/arp.
type Collector struct{}

// New returns a new arp Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("arp").
func (c *Collector) Name() string {
	return "arp"
}

// Collect queries /ip/arp and populates snap.ARPEntries.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, arpPath, url.Values{".proplist": {arpProplist}})
	if err != nil {
		return fmt.Errorf("arp: %s: %w", arpPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("arp: decode %s: %w", arpPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	entries := make([]model.ARPEntry, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		addr := rawToString(raw["address"])
		mac := ros.NormalizeMAC(rawToString(raw["mac-address"]))
		iface := rawToString(raw["interface"])
		if id == "" && addr == "" && mac == "" && iface == "" {
			continue
		}

		entries = append(entries, model.ARPEntry{
			ID:         id,
			Address:    addr,
			MACAddress: mac,
			Interface:  iface,
			Status:     rawToString(raw["status"]),
			VRF:        rawToString(raw["vrf"]),
			Dynamic:    parseBoolPtr(raw["dynamic"]),
			DHCP:       parseBoolPtr(raw["dhcp"]),
			Complete:   parseBoolPtr(raw["complete"]),
			Published:  parseBoolPtr(raw["published"]),
			Disabled:   parseBoolPtr(raw["disabled"]),
			Invalid:    parseBoolPtr(raw["invalid"]),
		})
	}

	if len(entries) > 0 {
		snap.ARPEntries = entries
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
