// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package iface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/ros"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

const (
	invInterfacesProplist    = ".id,name,default-name,type,mac-address,mtu,actual-mtu,l2mtu,max-l2mtu,slave,dynamic,inactive,power-limited,vrf,comment"
	ethernetPath             = "/interface/ethernet"
	ethernetBaseProplist     = ".id,name,default-name,switch,loop-protect-status"
	ethernetExtStatsProplist = "rx-fcs-error,rx-align-error,rx-fragment,rx-overflow,rx-pause,rx-broadcast,rx-multicast,rx-unicast,tx-pause,tx-broadcast,tx-multicast,tx-unicast,tx-collision,tx-late-collision,tx-underrun,rs-fec-corrected,rs-fec-uncorrected"
	ethernetMonitorPath      = "/interface/ethernet/monitor"
	ethernetMonitorProplist  = "name,status,auto-negotiation,rate,full-duplex,tx-flow-control,rx-flow-control,fec,combo-state,sfp-module-present,sfp-rx-loss,sfp-tx-fault,sfp-type,sfp-vendor-name,sfp-vendor-part-number,sfp-vendor-serial,sfp-wavelength,sfp-temperature,sfp-supply-voltage,sfp-tx-bias-current,sfp-tx-power,sfp-rx-power,eeprom-checksum"
)

// InventoryCollector implements collector.Collector for interface metadata,
// MTU, Ethernet monitor status, SFP DOM telemetry, and optional switch-chip
// extended statistics.
type InventoryCollector struct {
	extendedStats bool
}

// NewInventory returns a new interface_inventory collector. When extendedStats
// is true, it also requests extended switch-chip counters from /interface/ethernet.
func NewInventory(extendedStats bool) *InventoryCollector {
	return &InventoryCollector{extendedStats: extendedStats}
}

// Name returns the collector identifier ("interface_inventory").
func (c *InventoryCollector) Name() string {
	return "interface_inventory"
}

// Collect queries /interface, optionally /interface/ethernet and
// /interface/ethernet/monitor, and populates snap.Interfaces,
// snap.EthernetMonitors, and (when enabled) snap.EthernetExtStats.
func (c *InventoryCollector) Collect(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	if err := c.collectInterfaces(ctx, t, snap); err != nil {
		return err
	}
	return c.collectEthernet(ctx, t, snap)
}

func (c *InventoryCollector) collectInterfaces(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	query := url.Values{".proplist": {invInterfacesProplist}}
	data, err := t.Get(ctx, interfacesPath, query)
	if err != nil {
		return fmt.Errorf("interface_inventory: %s: %w", interfacesPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("interface_inventory: decode %s: %w", interfacesPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	ifaces := make([]model.InterfaceMeta, 0, len(rawRows))
	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" && name == "" {
			continue
		}

		ifaces = append(ifaces, model.InterfaceMeta{
			ID:           id,
			Name:         name,
			DefaultName:  rawToString(raw["default-name"]),
			Type:         rawToString(raw["type"]),
			MACAddress:   ros.NormalizeMAC(rawToString(raw["mac-address"])),
			VRF:          rawToString(raw["vrf"]),
			Comment:      rawToString(raw["comment"]),
			Slave:        parseBoolPtr(raw["slave"]),
			Dynamic:      parseBoolPtr(raw["dynamic"]),
			Inactive:     parseBoolPtr(raw["inactive"]),
			PowerLimited: parseBoolPtr(raw["power-limited"]),
			MTU:          parseUint64Ptr(raw["mtu"]),
			ActualMTU:    parseUint64Ptr(raw["actual-mtu"]),
			L2MTU:        parseUint64Ptr(raw["l2mtu"]),
			MaxL2MTU:     parseUint64Ptr(raw["max-l2mtu"]),
		})
	}

	snap.Interfaces = ifaces
	return nil
}

func (c *InventoryCollector) collectEthernet(ctx context.Context, t transport.Transport, snap *model.RouterSnapshot) error {
	proplist := ethernetBaseProplist
	if c.extendedStats {
		proplist += "," + ethernetExtStatsProplist
	}

	data, err := t.Get(ctx, ethernetPath, url.Values{".proplist": {proplist}})
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("interface_inventory: %s: %w", ethernetPath, err)
	}

	rawRows, err := decodeRows(data)
	if err != nil {
		return fmt.Errorf("interface_inventory: decode %s: %w", ethernetPath, err)
	}
	if len(rawRows) == 0 {
		return nil
	}

	ids := make([]string, 0, len(rawRows))
	nameToID := make(map[string]string, len(rawRows))
	var extStats []model.EthernetExtStats

	for _, raw := range rawRows {
		id := rawToString(raw[".id"])
		name := rawToString(raw["name"])
		if id == "" {
			continue
		}
		ids = append(ids, id)
		if name != "" {
			nameToID[name] = id
		}

		if c.extendedStats {
			if st, ok := parseEthernetExtStats(id, name, raw); ok {
				extStats = append(extStats, st)
			}
		}
	}

	if len(extStats) > 0 {
		snap.EthernetExtStats = extStats
	}
	if len(ids) == 0 {
		return nil
	}

	monItems, err := rest.MonitorByIDs(ctx, t, ethernetMonitorPath, ids, ethernetMonitorProplist)
	if err != nil {
		if errors.Is(err, transport.ErrNotSupported) {
			return nil
		}
		return fmt.Errorf("interface_inventory: %s: %w", ethernetMonitorPath, err)
	}
	if len(monItems) == 0 {
		return nil
	}

	monitors := make([]model.EthernetMonitor, 0, len(monItems))
	for _, item := range monItems {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(item, &raw); err != nil {
			return fmt.Errorf("interface_inventory: decode %s item: %w", ethernetMonitorPath, err)
		}

		name := rawToString(raw["name"])
		id := rawToString(raw[".id"])
		if id == "" {
			id = nameToID[name]
		}
		if id == "" && name == "" {
			continue
		}

		mon := model.EthernetMonitor{
			ID:              id,
			Name:            name,
			Status:          rawToString(raw["status"]),
			AutoNegotiation: rawToString(raw["auto-negotiation"]),
			FullDuplex:      parseBoolPtr(raw["full-duplex"]),
			TxFlowControl:   parseBoolPtr(raw["tx-flow-control"]),
			RxFlowControl:   parseBoolPtr(raw["rx-flow-control"]),
			FEC:             rawToString(raw["fec"]),
			ComboState:      rawToString(raw["combo-state"]),
		}
		if bps, ok := ros.ParseEthernetRateBPS(rawToString(raw["rate"])); ok {
			mon.SpeedBPS = &bps
		}
		if present, ok := ros.ParseBool(rawToString(raw["sfp-module-present"])); ok && present {
			sfp := &model.SFPDOM{
				ModulePresent:  &present,
				RxLoss:         parseBoolPtr(raw["sfp-rx-loss"]),
				TxFault:        parseBoolPtr(raw["sfp-tx-fault"]),
				Type:           rawToString(raw["sfp-type"]),
				VendorName:     rawToString(raw["sfp-vendor-name"]),
				PartNumber:     rawToString(raw["sfp-vendor-part-number"]),
				Serial:         rawToString(raw["sfp-vendor-serial"]),
				Wavelength:     rawToString(raw["sfp-wavelength"]),
				EEPROMChecksum: rawToString(raw["eeprom-checksum"]),
				TemperatureC:   parseFloat64Ptr(raw["sfp-temperature"]),
				SupplyVoltageV: parseFloat64Ptr(raw["sfp-supply-voltage"]),
				TxPowerDBM:     parseFloat64Ptr(raw["sfp-tx-power"]),
				RxPowerDBM:     parseFloat64Ptr(raw["sfp-rx-power"]),
			}
			if biasMA, ok := ros.ParseFloat64(rawToString(raw["sfp-tx-bias-current"])); ok {
				biasA := biasMA / 1000.0
				sfp.TxBiasCurrentA = &biasA
			}
			mon.SFP = sfp
		}

		monitors = append(monitors, mon)
	}

	snap.EthernetMonitors = monitors
	return nil
}

func parseEthernetExtStats(id, name string, raw map[string]json.RawMessage) (model.EthernetExtStats, bool) {
	st := model.EthernetExtStats{
		ID:               id,
		Name:             name,
		RxFCSErrors:      parseUint64Ptr(raw["rx-fcs-error"]),
		RxAlignErrors:    parseUint64Ptr(raw["rx-align-error"]),
		RxFragments:      parseUint64Ptr(raw["rx-fragment"]),
		RxOverflows:      parseUint64Ptr(raw["rx-overflow"]),
		RxPauses:         parseUint64Ptr(raw["rx-pause"]),
		RxBroadcast:      parseUint64Ptr(raw["rx-broadcast"]),
		RxMulticast:      parseUint64Ptr(raw["rx-multicast"]),
		RxUnicast:        parseUint64Ptr(raw["rx-unicast"]),
		TxPauses:         parseUint64Ptr(raw["tx-pause"]),
		TxBroadcast:      parseUint64Ptr(raw["tx-broadcast"]),
		TxMulticast:      parseUint64Ptr(raw["tx-multicast"]),
		TxUnicast:        parseUint64Ptr(raw["tx-unicast"]),
		TxCollisions:     parseUint64Ptr(raw["tx-collision"]),
		TxLateCollisions: parseUint64Ptr(raw["tx-late-collision"]),
		TxUnderruns:      parseUint64Ptr(raw["tx-underrun"]),
		RSFECCorrected:   parseUint64Ptr(raw["rs-fec-corrected"]),
		RSFECUncorrected: parseUint64Ptr(raw["rs-fec-uncorrected"]),
	}
	hasAny := st.RxFCSErrors != nil ||
		st.RxAlignErrors != nil ||
		st.RxFragments != nil ||
		st.RxOverflows != nil ||
		st.RxPauses != nil ||
		st.RxBroadcast != nil ||
		st.RxMulticast != nil ||
		st.RxUnicast != nil ||
		st.TxPauses != nil ||
		st.TxBroadcast != nil ||
		st.TxMulticast != nil ||
		st.TxUnicast != nil ||
		st.TxCollisions != nil ||
		st.TxLateCollisions != nil ||
		st.TxUnderruns != nil ||
		st.RSFECCorrected != nil ||
		st.RSFECUncorrected != nil
	return st, hasAny
}
