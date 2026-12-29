// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package disk collects RouterOS /disk storage entries keyed by RouterOS .id.
package disk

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
	diskPath     = "/disk"
	diskProplist = ".id,slot,slot-default,mount-point,model,interface,type,fs,fs-label,size,free,total-inodes,free-inodes,mounted,disabled,parent,state,errors"
)

// Collector implements collector.Collector for /disk.
type Collector struct{}

// New returns a new disk Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("disk").
func (c *Collector) Name() string {
	return "disk"
}

// Collect queries /disk and populates snap.Disks, leaving absent or empty
// numeric fields nil and clamping UsedBytes to zero when free exceeds size.
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	query := url.Values{".proplist": {diskProplist}}
	data, err := t.Get(ctx, diskPath, query)
	if err != nil {
		return fmt.Errorf("disk: %s: %w", diskPath, err)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	var rawRows []map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawRows); err != nil {
		return fmt.Errorf("disk: decode %s: %w", diskPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	disks := make([]model.Disk, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		slot := rawToString(raw["slot"])
		mountPoint := rawToString(raw["mount-point"])
		if id == "" && slot == "" && mountPoint == "" {
			continue
		}

		d := model.Disk{
			ID:          id,
			Slot:        slot,
			SlotDefault: rawToString(raw["slot-default"]),
			MountPoint:  mountPoint,
			Model:       rawToString(raw["model"]),
			Interface:   rawToString(raw["interface"]),
			Type:        rawToString(raw["type"]),
			FS:          rawToString(raw["fs"]),
			FSLabel:     rawToString(raw["fs-label"]),
			Parent:      rawToString(raw["parent"]),
			State:       rawToString(raw["state"]),
			Errors:      rawToString(raw["errors"]),
		}

		if v, ok := ros.ParseBool(rawToString(raw["mounted"])); ok {
			d.Mounted = &v
		}
		if v, ok := ros.ParseBool(rawToString(raw["disabled"])); ok {
			d.Disabled = &v
		}
		if v, ok := ros.ParseUint64(rawToString(raw["size"])); ok {
			d.SizeBytes = &v
		}
		if v, ok := ros.ParseUint64(rawToString(raw["free"])); ok {
			d.FreeBytes = &v
		}
		if d.SizeBytes != nil && d.FreeBytes != nil {
			var used uint64
			if *d.SizeBytes > *d.FreeBytes {
				used = *d.SizeBytes - *d.FreeBytes
			}
			d.UsedBytes = &used
		}
		if v, ok := ros.ParseUint64(rawToString(raw["total-inodes"])); ok {
			d.InodesCapacity = &v
		}
		if v, ok := ros.ParseUint64(rawToString(raw["free-inodes"])); ok {
			d.InodesFree = &v
		}

		disks = append(disks, d)
	}

	snap.Disks = disks
	return nil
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
