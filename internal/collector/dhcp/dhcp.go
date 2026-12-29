// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package dhcp collects RouterOS /ip/dhcp-server/lease and /ip/pool state,
// falling back to /ip/pool/used and IPv4 range counting when pool counts are
// omitted.
package dhcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const (
	leasePath        = "/ip/dhcp-server/lease"
	leaseProplist    = ".id,address,mac-address,active-address,active-mac-address,host-name,comment,server,active-server,status,dynamic,disabled,blocked,radius,expires-after,last-seen,age"
	poolPath         = "/ip/pool"
	poolProplist     = ".id,name,ranges,total,used,available"
	poolUsedPath     = "/ip/pool/used"
	poolUsedProplist = ".id,pool,address"
)

// Collector implements collector.Collector for DHCP leases and IP pools.
type Collector struct{}

// New returns a new dhcp Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("dhcp").
func (c *Collector) Name() string {
	return "dhcp"
}

// Collect queries /ip/dhcp-server/lease and /ip/pool (plus /ip/pool/used when
// any pool omits used counts) and populates snap.DHCPLeases and snap.IPPools.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	if err := c.collectLeases(ctx, t, snap); err != nil {
		return err
	}
	return c.collectPools(ctx, t, snap)
}

func (c *Collector) collectLeases(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, leasePath, url.Values{".proplist": {leaseProplist}})
	if err != nil {
		return fmt.Errorf("dhcp: %s: %w", leasePath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("dhcp: decode %s: %w", leasePath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	leases := make([]model.DHCPLease, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		baseAddr := rawToString(raw["address"])
		activeAddr := rawToString(raw["active-address"])
		baseMAC := rawToString(raw["mac-address"])
		activeMAC := rawToString(raw["active-mac-address"])
		if id == "" && baseAddr == "" && activeAddr == "" && baseMAC == "" && activeMAC == "" {
			continue
		}

		status := rawToString(raw["status"])
		bound := strings.EqualFold(status, "bound")

		addr := baseAddr
		if bound && activeAddr != "" {
			addr = activeAddr
		}
		mac := baseMAC
		if bound && activeMAC != "" {
			mac = activeMAC
		}
		server := rawToString(raw["server"])
		activeServer := rawToString(raw["active-server"])
		if (bound || server == "") && activeServer != "" {
			server = activeServer
		}

		leases = append(leases, model.DHCPLease{
			ID:           id,
			Address:      addr,
			MACAddress:   ros.NormalizeMAC(mac),
			HostName:     rawToString(raw["host-name"]),
			Comment:      rawToString(raw["comment"]),
			Server:       server,
			Status:       status,
			Dynamic:      parseBoolPtr(raw["dynamic"]),
			Disabled:     parseBoolPtr(raw["disabled"]),
			Blocked:      parseBoolPtr(raw["blocked"]),
			Radius:       parseBoolPtr(raw["radius"]),
			ExpiresAfter: parseDurationPtr(raw["expires-after"]),
			LastSeen:     parseDurationPtr(raw["last-seen"]),
			Age:          parseDurationPtr(raw["age"]),
		})
	}

	if len(leases) > 0 {
		snap.DHCPLeases = leases
	}
	return nil
}

func (c *Collector) collectPools(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, poolPath, url.Values{".proplist": {poolProplist}})
	if err != nil {
		return fmt.Errorf("dhcp: %s: %w", poolPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("dhcp: decode %s: %w", poolPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	pools := make([]model.IPPool, 0, len(rawRows))
	needPoolUsed := false
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		p := model.IPPool{
			ID:        id,
			Name:      name,
			Ranges:    rawToString(raw["ranges"]),
			Capacity:  parseUint64Ptr(raw["total"]),
			Used:      parseUint64Ptr(raw["used"]),
			Available: parseUint64Ptr(raw["available"]),
		}
		if p.Capacity == nil {
			if capVal, ok := ros.CountIPv4Ranges(p.Ranges); ok {
				p.Capacity = &capVal
			}
		}
		if p.Used == nil {
			needPoolUsed = true
		}
		pools = append(pools, p)
	}

	if len(pools) == 0 {
		return nil
	}

	if needPoolUsed {
		usedCounts, ok, err := c.fetchPoolUsedCounts(ctx, t)
		if err != nil {
			return err
		}
		if ok {
			for i := range pools {
				if pools[i].Used == nil {
					cnt := usedCounts[pools[i].Name]
					pools[i].Used = &cnt
				}
			}
		}
	}

	for i := range pools {
		if pools[i].Available == nil && pools[i].Capacity != nil && pools[i].Used != nil {
			var avail uint64
			if *pools[i].Capacity >= *pools[i].Used {
				avail = *pools[i].Capacity - *pools[i].Used
			}
			pools[i].Available = &avail
		}
	}

	snap.IPPools = pools
	return nil
}

func (c *Collector) fetchPoolUsedCounts(ctx context.Context, t transport.Transport) (map[string]uint64, bool, error) {
	data, err := t.Get(ctx, poolUsedPath, url.Values{".proplist": {poolUsedProplist}})
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("dhcp: %s: %w", poolUsedPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return nil, false, fmt.Errorf("dhcp: decode %s: %w", poolUsedPath, err)
	}

	counts := make(map[string]uint64, len(rawRows))
	for _, raw := range rawRows {
		poolName := rawToString(raw["pool"])
		if poolName == "" {
			continue
		}
		counts[poolName]++
	}
	return counts, true, nil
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

func parseUint64Ptr(raw json.RawMessage) *uint64 {
	v, ok := ros.ParseUint64(rawToString(raw))
	if !ok {
		return nil
	}
	return &v
}

func parseDurationPtr(raw json.RawMessage) *time.Duration {
	v, ok := ros.ParseDuration(rawToString(raw))
	if !ok {
		return nil
	}
	return &v
}
