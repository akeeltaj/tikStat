// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package wifi collects driver-agnostic RouterOS v7.13+ /interface/wifi radio
// inventory, monitor telemetry, CAPsMAN remote-cap entries, and AP-perspective
// registration-table clients.
package wifi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

const (
	wifiPath            = "/interface/wifi"
	wifiProplist        = ".id,name,master-interface,mac-address,configuration.ssid,configuration.mode,channel.band,channel.frequency,channel.width,running,disabled,dynamic,comment"
	wifiMonitorPath     = "/interface/wifi/monitor"
	wifiMonitorProplist = "state,channel,ap-address,registered-peers,authorized-peers,tx-power,hw-protection-mode,afc-status"
	remoteCAPPath       = "/interface/wifi/capsman/remote-cap"
	remoteCAPProplist   = ".id,identity,address,board-name,version,state,base-mac,radios,serial-number,uptime"
)

// RadiosCollector implements collector.Collector for /interface/wifi radios
// and /interface/wifi/capsman/remote-cap.
type RadiosCollector struct{}

// NewRadios returns a new wifi_radios collector.
func NewRadios() *RadiosCollector {
	return &RadiosCollector{}
}

// Name returns the collector identifier ("wifi_radios").
func (c *RadiosCollector) Name() string {
	return "wifi_radios"
}

// Collect queries /interface/wifi, monitors running AP/station interfaces with
// per-.id churn fallback, and optionally reads /interface/wifi/capsman/remote-cap.
func (c *RadiosCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, wifiPath, url.Values{".proplist": {wifiProplist}})
	if err != nil {
		return fmt.Errorf("wifi_radios: %s: %w", wifiPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("wifi_radios: decode %s: %w", wifiPath, err)
	}

	radios := make([]model.WifiRadio, 0, len(rawRows))
	monitorIDs := make([]string, 0, len(rawRows))
	byID := make(map[string]int, len(rawRows))
	byName := make(map[string]int, len(rawRows))

	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		r := model.WifiRadio{
			ID:              id,
			Name:            name,
			MasterInterface: rawToString(raw["master-interface"]),
			MACAddress:      ros.NormalizeMAC(rawToString(raw["mac-address"])),
			SSID:            rawToString(raw["configuration.ssid"]),
			Mode:            rawToString(raw["configuration.mode"]),
			Band:            rawToString(raw["channel.band"]),
			Comment:         rawToString(raw["comment"]),
			Running:         parseBoolPtr(raw["running"]),
			Disabled:        parseBoolPtr(raw["disabled"]),
			Dynamic:         parseBoolPtr(raw["dynamic"]),
		}
		if freqMHz, ok := ros.ParseFloat64(rawToString(raw["channel.frequency"])); ok && freqMHz > 0 {
			hz := freqMHz * 1e6
			r.FrequencyHz = &hz
		}
		if widthHz, ok := parseChannelWidthHz(rawToString(raw["channel.width"])); ok {
			r.ChannelWidthHz = &widthHz
		}

		idx := len(radios)
		radios = append(radios, r)
		if id != "" {
			byID[id] = idx
		}
		if name != "" {
			byName[name] = idx
		}

		if shouldMonitorRadio(r) {
			monitorIDs = append(monitorIDs, id)
		}
	}

	if len(radios) > 0 {
		if err := c.mergeMonitor(ctx, t, monitorIDs, radios, byID, byName); err != nil {
			return err
		}
		snap.WifiRadios = radios
	}

	caps, err := c.collectRemoteCAPs(ctx, t)
	if err != nil {
		return err
	}
	if len(caps) > 0 {
		snap.RemoteCAPs = caps
	}
	return nil
}

func shouldMonitorRadio(r model.WifiRadio) bool {
	if r.ID == "" {
		return false
	}
	if r.Running == nil || !*r.Running {
		return false
	}
	if r.Disabled != nil && *r.Disabled {
		return false
	}
	mode := strings.ToLower(r.Mode)
	return mode == "" || mode == "ap" || mode == "station" || strings.HasPrefix(mode, "station-")
}

func (c *RadiosCollector) mergeMonitor(ctx context.Context, t transport.Transport, ids []string, radios []model.WifiRadio, byID, byName map[string]int) error {
	if len(ids) == 0 {
		return nil
	}

	data, err := t.Post(ctx, wifiMonitorPath, monitorPayload(strings.Join(ids, ","), wifiMonitorProplist))
	if err == nil {
		items, decErr := decodeMonitorItems(data)
		if decErr != nil {
			return fmt.Errorf("wifi_radios: decode %s: %w", wifiMonitorPath, decErr)
		}
		for i, item := range items {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(item, &raw); err != nil {
				return fmt.Errorf("wifi_radios: decode %s item: %w", wifiMonitorPath, err)
			}

			idx := -1
			if id := rawToString(raw[".id"]); id != "" {
				if found, ok := byID[id]; ok {
					idx = found
				}
			}
			if idx < 0 {
				name := rawToString(raw["name"])
				if name == "" {
					name = rawToString(raw["interface"])
				}
				if name != "" {
					if found, ok := byName[name]; ok {
						idx = found
					}
				}
			}
			if idx < 0 && len(items) == len(ids) {
				if found, ok := byID[ids[i]]; ok {
					idx = found
				}
			}
			if idx < 0 {
				continue
			}
			applyMonitorFields(&radios[idx], raw)
		}
		return nil
	}

	if errors.Is(err, transport.ErrNotSupported) {
		return nil
	}
	if !isNoSuchItemOrNotFound(err) {
		return fmt.Errorf("wifi_radios: %s: %w", wifiMonitorPath, err)
	}

	// Fall back per .id so responses correlate directly to the queried radio
	// even when wifiMonitorProplist omits .id and name.
	for _, id := range ids {
		itemData, itemErr := t.Post(ctx, wifiMonitorPath, monitorPayload(id, wifiMonitorProplist))
		if itemErr != nil {
			if isNoSuchItemOrNotFound(itemErr) {
				continue
			}
			if errors.Is(itemErr, transport.ErrNotSupported) {
				return nil
			}
			return fmt.Errorf("wifi_radios: %s: %w", wifiMonitorPath, itemErr)
		}
		items, decErr := decodeMonitorItems(itemData)
		if decErr != nil {
			return fmt.Errorf("wifi_radios: decode %s: %w", wifiMonitorPath, decErr)
		}
		idx, ok := byID[id]
		if !ok || len(items) == 0 {
			continue
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(items[0], &raw); err != nil {
			return fmt.Errorf("wifi_radios: decode %s item: %w", wifiMonitorPath, err)
		}
		applyMonitorFields(&radios[idx], raw)
	}
	return nil
}

func applyMonitorFields(radio *model.WifiRadio, raw map[string]json.RawMessage) {
	if v := rawToString(raw["state"]); v != "" {
		radio.State = v
	}
	if v := rawToString(raw["ap-address"]); v != "" {
		radio.APAddress = ros.NormalizeMAC(v)
	}
	if v := rawToString(raw["hw-protection-mode"]); v != "" {
		radio.HWProtectionMode = v
	}
	if v := rawToString(raw["afc-status"]); v != "" {
		radio.AFCStatus = v
	}
	if freqHz, widthHz, standard, ok := ros.ParseWifiChannel(rawToString(raw["channel"])); ok {
		radio.FrequencyHz = &freqHz
		radio.ChannelWidthHz = &widthHz
		radio.Standard = standard
	}
	if v, ok := ros.ParseFloat64(rawToString(raw["tx-power"])); ok {
		radio.TxPowerDBM = &v
	}
	if v, ok := ros.ParseUint64(rawToString(raw["registered-peers"])); ok {
		radio.RegisteredPeers = &v
	}
	if v, ok := ros.ParseUint64(rawToString(raw["authorized-peers"])); ok {
		radio.AuthorizedPeers = &v
	}
}

func monitorPayload(numbers, proplist string) map[string]string {
	payload := map[string]string{
		"numbers": numbers,
		"once":    "",
	}
	if proplist != "" {
		payload[".proplist"] = proplist
	}
	return payload
}

func decodeMonitorItems(data []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	switch trimmed[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, err
		}
		return items, nil
	case '{':
		var item json.RawMessage
		if err := json.Unmarshal(trimmed, &item); err != nil {
			return nil, err
		}
		return []json.RawMessage{item}, nil
	default:
		return nil, fmt.Errorf("unexpected JSON reply starting with %q", trimmed[0])
	}
}

func isNoSuchItemOrNotFound(err error) bool {
	if errors.Is(err, transport.ErrNotFound) || errors.Is(err, rest.ErrNoSuchItem) {
		return true
	}
	var apiErr *rest.APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusBadRequest &&
		strings.Contains(strings.ToLower(apiErr.Detail), "no such item")
}

func (c *RadiosCollector) collectRemoteCAPs(ctx context.Context, t transport.Transport) ([]model.RemoteCAP, error) {
	data, err := t.Get(ctx, remoteCAPPath, url.Values{".proplist": {remoteCAPProplist}})
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil, nil
		}
		return nil, fmt.Errorf("wifi_radios: %s: %w", remoteCAPPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return nil, fmt.Errorf("wifi_radios: decode %s: %w", remoteCAPPath, err)
	}
	if len(rawRows) == 0 {
		return nil, nil
	}

	caps := make([]model.RemoteCAP, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		identity := rawToString(raw["identity"])
		baseMAC := ros.NormalizeMAC(rawToString(raw["base-mac"]))
		if id == "" && identity == "" && baseMAC == "" {
			continue
		}

		caps = append(caps, model.RemoteCAP{
			ID:           id,
			Identity:     identity,
			Address:      rawToString(raw["address"]),
			BoardName:    rawToString(raw["board-name"]),
			Version:      rawToString(raw["version"]),
			State:        rawToString(raw["state"]),
			BaseMAC:      baseMAC,
			SerialNumber: rawToString(raw["serial-number"]),
			Radios:       parseUint64Ptr(raw["radios"]),
			Uptime:       parseDurationPtr(raw["uptime"]),
		})
	}
	return caps, nil
}

func parseChannelWidthHz(s string) (float64, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	if trimmed == "" || strings.Contains(trimmed, "/") || !strings.HasSuffix(trimmed, "mhz") {
		return 0, false
	}
	mhz, ok := ros.ParseFloat64(strings.TrimSuffix(trimmed, "mhz"))
	if !ok || mhz <= 0 {
		return 0, false
	}
	return mhz * 1e6, true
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

func parseFloat64Ptr(raw json.RawMessage) *float64 {
	v, ok := ros.ParseFloat64(rawToString(raw))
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
