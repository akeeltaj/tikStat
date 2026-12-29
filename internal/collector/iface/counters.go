// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package iface collects RouterOS /interface live counters and inventory
// metadata including Ethernet monitor and optional SFP DOM / switch-chip stats.
package iface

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
	interfacesPath       = "/interface"
	liveCountersProplist = ".id,name,running,disabled,link-downs,rx-byte,tx-byte,rx-packet,tx-packet,rx-drop,tx-drop,tx-queue-drop,rx-error,tx-error,fp-rx-byte,fp-tx-byte,fp-rx-packet,fp-tx-packet,fp-rps-drop"
)

// CountersCollector implements collector.Collector for lean live-profile
// interface counters.
type CountersCollector struct{}

// NewCounters returns a new interface_counters collector.
func NewCounters() *CountersCollector {
	return &CountersCollector{}
}

// Name returns the collector identifier ("interface_counters").
func (c *CountersCollector) Name() string {
	return "interface_counters"
}

// Collect queries /interface with a minimal live .proplist and populates
// snap.InterfaceCounters.
func (c *CountersCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	query := url.Values{".proplist": {liveCountersProplist}}
	data, err := t.Get(ctx, interfacesPath, query)
	if err != nil {
		return fmt.Errorf("interface_counters: %s: %w", interfacesPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("interface_counters: decode %s: %w", interfacesPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	counters := make([]model.InterfaceCounter, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		counters = append(counters, model.InterfaceCounter{
			ID:           id,
			Name:         name,
			Running:      parseBoolPtr(raw["running"]),
			Disabled:     parseBoolPtr(raw["disabled"]),
			LinkDowns:    parseUint64Ptr(raw["link-downs"]),
			RxBytes:      parseUint64Ptr(raw["rx-byte"]),
			TxBytes:      parseUint64Ptr(raw["tx-byte"]),
			RxPackets:    parseUint64Ptr(raw["rx-packet"]),
			TxPackets:    parseUint64Ptr(raw["tx-packet"]),
			RxDrops:      parseUint64Ptr(raw["rx-drop"]),
			TxDrops:      parseUint64Ptr(raw["tx-drop"]),
			TxQueueDrops: parseUint64Ptr(raw["tx-queue-drop"]),
			RxErrors:     parseUint64Ptr(raw["rx-error"]),
			TxErrors:     parseUint64Ptr(raw["tx-error"]),
			FPRxBytes:    parseUint64Ptr(raw["fp-rx-byte"]),
			FPTxBytes:    parseUint64Ptr(raw["fp-tx-byte"]),
			FPRxPackets:  parseUint64Ptr(raw["fp-rx-packet"]),
			FPTxPackets:  parseUint64Ptr(raw["fp-tx-packet"]),
			FPRPSDrops:   parseUint64Ptr(raw["fp-rps-drop"]),
		})
	}

	snap.InterfaceCounters = counters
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
	if v, ok := ros.ParseBool(rawToString(raw)); ok {
		return &v
	}
	return nil
}

func parseUint64Ptr(raw json.RawMessage) *uint64 {
	if v, ok := ros.ParseUint64(rawToString(raw)); ok {
		return &v
	}
	return nil
}

func parseFloat64Ptr(raw json.RawMessage) *float64 {
	if v, ok := ros.ParseFloat64(rawToString(raw)); ok {
		return &v
	}
	return nil
}
