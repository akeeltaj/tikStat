// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package wifi

import (
	"context"
	"fmt"
	"net/url"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
)

const (
	regTablePath     = "/interface/wifi/registration-table"
	regTableProplist = ".id,interface,ssid,mac-address,dhcp-address,dhcp-hostname,uptime,last-activity,signal,auth-type,mfp,band,tx-rate,rx-rate,packets,bytes,tx-bits-per-second,rx-bits-per-second,vlan-id,authorized"
)

// ClientsCollector implements collector.Collector for
// /interface/wifi/registration-table using AP-perspective directionality.
type ClientsCollector struct{}

// NewClients returns a new wifi_clients collector.
func NewClients() *ClientsCollector {
	return &ClientsCollector{}
}

// Name returns the collector identifier ("wifi_clients").
func (c *ClientsCollector) Name() string {
	return "wifi_clients"
}

// Collect queries /interface/wifi/registration-table and populates
// snap.WifiClients.
func (c *ClientsCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	data, err := t.Get(ctx, regTablePath, url.Values{".proplist": {regTableProplist}})
	if err != nil {
		return fmt.Errorf("wifi_clients: %s: %w", regTablePath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("wifi_clients: decode %s: %w", regTablePath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	clients := make([]model.WifiClient, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		iface := rawToString(raw["interface"])
		mac := ros.NormalizeMAC(rawToString(raw["mac-address"]))
		if id == "" && iface == "" && mac == "" {
			continue
		}

		cl := model.WifiClient{
			ID:           id,
			Interface:    iface,
			SSID:         rawToString(raw["ssid"]),
			MACAddress:   mac,
			Address:      rawToString(raw["dhcp-address"]),
			HostName:     rawToString(raw["dhcp-hostname"]),
			Band:         rawToString(raw["band"]),
			AuthType:     rawToString(raw["auth-type"]),
			VLANID:       rawToString(raw["vlan-id"]),
			MFP:          parseBoolPtr(raw["mfp"]),
			Authorized:   parseBoolPtr(raw["authorized"]),
			SignalDBM:    parseFloat64Ptr(raw["signal"]),
			Uptime:       parseDurationPtr(raw["uptime"]),
			LastActivity: parseDurationPtr(raw["last-activity"]),
			APTxRateBPS:  parseFloat64Ptr(raw["tx-rate"]),
			APRxRateBPS:  parseFloat64Ptr(raw["rx-rate"]),
			APTxBPS:      parseFloat64Ptr(raw["tx-bits-per-second"]),
			APRxBPS:      parseFloat64Ptr(raw["rx-bits-per-second"]),
		}
		// RouterOS reports composite "tx,rx" from the AP perspective (AP->client, client->AP).
		if tx, rx, ok := ros.ParseCompositeUint64(rawToString(raw["bytes"])); ok {
			cl.APTxBytes = &tx
			cl.APRxBytes = &rx
		}
		if tx, rx, ok := ros.ParseCompositeUint64(rawToString(raw["packets"])); ok {
			cl.APTxPackets = &tx
			cl.APRxPackets = &rx
		}

		clients = append(clients, cl)
	}

	if len(clients) > 0 {
		snap.WifiClients = clients
	}
	return nil
}
