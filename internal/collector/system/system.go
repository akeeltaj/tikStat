// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package system collects RouterOS system resource, CPU, identity,
// routerboard, and non-sensitive IP cloud telemetry.
package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const (
	resourcePath    = "/system/resource"
	cpuPath         = "/system/resource/cpu"
	identityPath    = "/system/identity"
	routerboardPath = "/system/routerboard"
	cloudPath       = "/ip/cloud"

	resourceProplist    = "uptime,version,build-time,free-memory,total-memory,cpu,cpu-count,cpu-frequency,cpu-load,free-hdd-space,total-hdd-space,write-sect-since-reboot,write-sect-total,bad-blocks,architecture-name,board-name,platform"
	cpuProplist         = ".id,cpu,load,irq,disk"
	identityProplist    = "name"
	routerboardProplist = "routerboard,board-name,model,revision,serial-number,firmware-type,minimum-firmware,current-firmware,upgrade-firmware"
	// Explicitly excludes Back To Home private key fields (vpn-private-key, vpn-peer-private-key, vpn-wireguard-client-config).
	cloudProplist = "ddns-enabled,public-address,public-address-ipv6,dns-name,status,warning"
)

// Collector implements collector.Collector for RouterOS system metadata and load.
type Collector struct{}

// New returns a new system Collector.
func New() *Collector {
	return &Collector{}
}

// Name returns the collector identifier ("system").
func (c *Collector) Name() string {
	return "system"
}

// Collect queries /system/resource, /system/resource/cpu, /system/identity, and
// optionally /system/routerboard and /ip/cloud (skipping ErrNotSupported).
func (c *Collector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	info := &model.SystemInfo{}

	if err := collectResource(ctx, t, info); err != nil {
		return err
	}
	if err := collectCPUCores(ctx, t, info); err != nil {
		return err
	}
	if err := collectIdentity(ctx, t, info); err != nil {
		return err
	}
	if err := collectRouterboard(ctx, t, info); err != nil {
		return err
	}
	if err := collectCloud(ctx, t, info); err != nil {
		return err
	}

	snap.System = info
	return nil
}

func collectResource(ctx context.Context, t transport.Transport, info *model.SystemInfo) error {
	data, err := t.Get(ctx, resourcePath, proplistQuery(resourceProplist))
	if err != nil {
		return fmt.Errorf("system: %s: %w", resourcePath, err)
	}
	m, err := decodeObject(data)
	if err != nil {
		return fmt.Errorf("system: decode %s: %w", resourcePath, err)
	}
	if len(m) == 0 {
		return nil
	}

	info.Version = m["version"]
	info.BuildTime = m["build-time"]
	info.Architecture = m["architecture-name"]
	info.BoardName = m["board-name"]
	info.Platform = m["platform"]
	info.CPU = m["cpu"]

	if d, ok := ros.ParseDuration(m["uptime"]); ok {
		info.Uptime = &d
	}
	if v, ok := ros.ParseFloat64(m["cpu-load"]); ok {
		ratio := v / 100.0
		info.CPULoadRatio = &ratio
	}
	if v, ok := ros.ParseUint64(m["cpu-count"]); ok {
		info.CPUCount = &v
	}
	if v, ok := ros.ParseFloat64(m["cpu-frequency"]); ok {
		hz := v * 1e6
		info.CPUFreqHz = &hz
	}
	if v, ok := ros.ParseUint64(m["free-memory"]); ok {
		info.MemoryFreeBytes = &v
	}
	if v, ok := ros.ParseUint64(m["total-memory"]); ok {
		info.MemoryTotalBytes = &v
	}
	if v, ok := ros.ParseUint64(m["free-hdd-space"]); ok {
		info.HDDFreeBytes = &v
	}
	if v, ok := ros.ParseUint64(m["total-hdd-space"]); ok {
		info.HDDTotalBytes = &v
	}
	if v, ok := ros.ParseFloat64(m["bad-blocks"]); ok {
		ratio := v / 100.0
		info.BadBlocksRatio = &ratio
	}
	if v, ok := ros.ParseUint64(m["write-sect-since-reboot"]); ok {
		info.SectorWritesSinceReboot = &v
	}
	if v, ok := ros.ParseUint64(m["write-sect-total"]); ok {
		info.SectorWritesTotal = &v
	}
	return nil
}

func collectCPUCores(ctx context.Context, t transport.Transport, info *model.SystemInfo) error {
	data, err := t.Get(ctx, cpuPath, proplistQuery(cpuProplist))
	if err != nil {
		return fmt.Errorf("system: %s: %w", cpuPath, err)
	}
	rows, err := decodeArray(data)
	if err != nil {
		return fmt.Errorf("system: decode %s: %w", cpuPath, err)
	}
	if len(rows) == 0 {
		return nil
	}

	cores := make([]model.CPUCore, 0, len(rows))
	for _, m := range rows {
		if m[".id"] == "" && m["cpu"] == "" {
			continue
		}
		core := model.CPUCore{
			ID:  m[".id"],
			CPU: m["cpu"],
		}
		if v, ok := ros.ParseFloat64(m["load"]); ok {
			ratio := v / 100.0
			core.LoadRatio = &ratio
		}
		if v, ok := ros.ParseFloat64(m["irq"]); ok {
			ratio := v / 100.0
			core.IRQRatio = &ratio
		}
		if v, ok := ros.ParseFloat64(m["disk"]); ok {
			ratio := v / 100.0
			core.DiskRatio = &ratio
		}
		cores = append(cores, core)
	}
	info.CPUCores = cores
	return nil
}

func collectIdentity(ctx context.Context, t transport.Transport, info *model.SystemInfo) error {
	data, err := t.Get(ctx, identityPath, proplistQuery(identityProplist))
	if err != nil {
		return fmt.Errorf("system: %s: %w", identityPath, err)
	}
	m, err := decodeObject(data)
	if err != nil {
		return fmt.Errorf("system: decode %s: %w", identityPath, err)
	}
	info.Identity = m["name"]
	return nil
}

func collectRouterboard(ctx context.Context, t transport.Transport, info *model.SystemInfo) error {
	data, err := t.Get(ctx, routerboardPath, proplistQuery(routerboardProplist))
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("system: %s: %w", routerboardPath, err)
	}
	m, err := decodeObject(data)
	if err != nil {
		return fmt.Errorf("system: decode %s: %w", routerboardPath, err)
	}
	if len(m) == 0 {
		return nil
	}
	if info.BoardName == "" {
		info.BoardName = m["board-name"]
	}
	info.Model = m["model"]
	info.Revision = m["revision"]
	info.SerialNumber = m["serial-number"]
	info.FirmwareType = m["firmware-type"]
	info.MinimumFirmware = m["minimum-firmware"]
	info.CurrentFirmware = m["current-firmware"]
	info.UpgradeFirmware = m["upgrade-firmware"]
	return nil
}

func collectCloud(ctx context.Context, t transport.Transport, info *model.SystemInfo) error {
	data, err := t.Get(ctx, cloudPath, proplistQuery(cloudProplist))
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("system: %s: %w", cloudPath, err)
	}
	m, err := decodeObject(data)
	if err != nil {
		return fmt.Errorf("system: decode %s: %w", cloudPath, err)
	}
	cloud := &model.CloudInfo{
		DDNSEnabled:       m["ddns-enabled"],
		PublicAddress:     m["public-address"],
		PublicAddressIPv6: m["public-address-ipv6"],
		DNSName:           m["dns-name"],
		Status:            m["status"],
		Warning:           m["warning"],
	}
	if cloud.DDNSEnabled == "" &&
		cloud.PublicAddress == "" &&
		cloud.PublicAddressIPv6 == "" &&
		cloud.DNSName == "" &&
		cloud.Status == "" &&
		cloud.Warning == "" {
		return nil
	}
	info.Cloud = cloud
	return nil
}

func proplistQuery(proplist string) url.Values {
	return url.Values{".proplist": {proplist}}
}

func decodeObject(data []byte) (map[string]string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		rows, err := decodeArray(trimmed)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, nil
		}
		return rows[0], nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = rawToString(v)
	}
	return out, nil
}

func decodeArray(data []byte) ([]map[string]string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rawRows []map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawRows); err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(rawRows))
	for _, raw := range rawRows {
		row := make(map[string]string, len(raw))
		for k, v := range raw {
			row[k] = rawToString(v)
		}
		out = append(out, row)
	}
	return out, nil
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
