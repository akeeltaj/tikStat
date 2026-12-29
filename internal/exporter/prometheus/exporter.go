// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package prometheus renders pure-Go model.RouterSnapshot slices into a fresh,
// stateless Prometheus Registry using Prometheus v3 / promlint conventions.
package prometheus

import (
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/akeeltaj/tikstat/internal/model"
)

// NewRegistry renders snapshots into a fresh pedantic Prometheus Registry.
// When includeGoProcess is true, standard Go runtime and process collectors
// are registered alongside the tikstat metrics.
func NewRegistry(snapshots []model.RouterSnapshot, includeGoProcess bool) *prometheus.Registry {
	reg := prometheus.NewPedanticRegistry()
	if includeGoProcess {
		reg.MustRegister(
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
	}
	if len(snapshots) == 0 {
		return reg
	}

	customKeys := collectSortedCustomLabelKeys(snapshots)
	baseLabels := make([]string, 0, 1+len(customKeys))
	baseLabels = append(baseLabels, "router")
	baseLabels = append(baseLabels, customKeys...)

	sc := newSnapshotCollector(baseLabels)
	for i := range snapshots {
		baseVals := make([]string, 0, len(baseLabels))
		baseVals = append(baseVals, snapshots[i].Router)
		for _, k := range customKeys {
			baseVals = append(baseVals, snapshots[i].Labels[k])
		}
		sc.renderSnapshot(&snapshots[i], baseVals)
	}

	reg.MustRegister(sc)
	return reg
}

// Write renders snapshots into a fresh Registry and writes Prometheus text
// exposition format to w.
func Write(w http.ResponseWriter, r *http.Request, snapshots []model.RouterSnapshot, includeGoProcess bool) {
	reg := NewRegistry(snapshots, includeGoProcess)
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, r)
}

type metricKey struct {
	name string
}

type snapshotCollector struct {
	baseLabels []string
	descs      map[metricKey]*prometheus.Desc
	descOrder  []*prometheus.Desc
	seen       map[string]struct{}
	metrics    []prometheus.Metric
}

func newSnapshotCollector(baseLabels []string) *snapshotCollector {
	return &snapshotCollector{
		baseLabels: baseLabels,
		descs:      make(map[metricKey]*prometheus.Desc),
		seen:       make(map[string]struct{}),
	}
}

func (c *snapshotCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.descOrder {
		ch <- d
	}
}

func (c *snapshotCollector) Collect(ch chan<- prometheus.Metric) {
	for _, m := range c.metrics {
		ch <- m
	}
}

func (c *snapshotCollector) desc(name, help string, extraLabels ...string) *prometheus.Desc {
	mk := metricKey{name: name}
	if d, ok := c.descs[mk]; ok {
		return d
	}
	labels := make([]string, 0, len(c.baseLabels)+len(extraLabels))
	labels = append(labels, c.baseLabels...)
	labels = append(labels, extraLabels...)
	d := prometheus.NewDesc(name, help, labels, nil)
	c.descs[mk] = d
	c.descOrder = append(c.descOrder, d)
	return d
}

func (c *snapshotCollector) emit(
	name, help string,
	valType prometheus.ValueType,
	val float64,
	baseVals []string,
	extraLabels []string,
	extraVals []string,
) {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return
	}
	d := c.desc(name, help, extraLabels...)

	allVals := make([]string, 0, len(baseVals)+len(extraVals))
	allVals = append(allVals, baseVals...)
	allVals = append(allVals, extraVals...)

	key := seriesDedupKey(name, allVals)
	if _, dup := c.seen[key]; dup {
		return
	}
	c.seen[key] = struct{}{}
	c.metrics = append(c.metrics, prometheus.MustNewConstMetric(d, valType, val, allVals...))
}

func (c *snapshotCollector) emitGaugePtrU64(name, help string, ptr *uint64, baseVals, extraLabels, extraVals []string) {
	if ptr != nil {
		c.emit(name, help, prometheus.GaugeValue, float64(*ptr), baseVals, extraLabels, extraVals)
	}
}

func (c *snapshotCollector) emitCounterPtrU64(name, help string, ptr *uint64, baseVals, extraLabels, extraVals []string) {
	if ptr != nil {
		c.emit(name, help, prometheus.CounterValue, float64(*ptr), baseVals, extraLabels, extraVals)
	}
}

func (c *snapshotCollector) emitGaugePtrF64(name, help string, ptr *float64, baseVals, extraLabels, extraVals []string) {
	if ptr != nil {
		c.emit(name, help, prometheus.GaugeValue, *ptr, baseVals, extraLabels, extraVals)
	}
}

func (c *snapshotCollector) emitGaugePtrBool(name, help string, ptr *bool, baseVals, extraLabels, extraVals []string) {
	if ptr != nil {
		c.emit(name, help, prometheus.GaugeValue, boolFloat(*ptr), baseVals, extraLabels, extraVals)
	}
}

func (c *snapshotCollector) renderSnapshot(snap *model.RouterSnapshot, baseVals []string) {
	c.renderSelfMetrics(snap, baseVals)
	c.renderSystem(snap.System, baseVals)
	c.renderHealth(snap.Health, baseVals)
	c.renderDisks(snap.Disks, baseVals)
	c.renderInterfaceCounters(snap.InterfaceCounters, baseVals)
	c.renderInterfaces(snap.Interfaces, baseVals)
	c.renderEthernetMonitors(snap.EthernetMonitors, baseVals)
	c.renderEthernetExtStats(snap.EthernetExtStats, baseVals)
	c.renderPoE(snap.PoEPorts, snap.PoEPSUs, baseVals)
	c.renderDHCP(snap.DHCPLeases, snap.IPPools, baseVals)
	c.renderWifiRadios(snap.WifiRadios, snap.RemoteCAPs, baseVals)
	c.renderWifiClients(snap.WifiClients, baseVals)
	c.renderBridgeHosts(snap.BridgeHosts, baseVals)
	c.renderARPEntries(snap.ARPEntries, baseVals)
}

func (c *snapshotCollector) renderSelfMetrics(snap *model.RouterSnapshot, baseVals []string) {
	if !snap.SkippedBusy {
		c.emit("tikstat_up", "Whether the RouterOS target was reachable and authenticated without a fatal error (1=up, 0=down; omitted when skipped due to ErrBusy).", prometheus.GaugeValue, boolFloat(snap.Up), baseVals, nil, nil)
	}
	profileLabels := []string{"profile"}
	profileVals := []string{snap.Profile}
	c.emit("tikstat_scrape_skipped_busy", "Whether the scrape timed out waiting locally on the per-router request gate (1=skipped, 0=not skipped).", prometheus.GaugeValue, boolFloat(snap.SkippedBusy), baseVals, profileLabels, profileVals)
	c.emit("tikstat_scrape_duration_seconds", "Total wall duration for scraping this router under the active profile, including gate wait time.", prometheus.GaugeValue, snap.ScrapeDuration.Seconds(), baseVals, profileLabels, profileVals)

	colLabels := []string{"collector"}
	for _, cr := range snap.Collectors {
		colVals := []string{cr.Name}
		c.emit("tikstat_collector_duration_seconds", "Wall duration of an individual collector execution.", prometheus.GaugeValue, cr.Duration.Seconds(), baseVals, colLabels, colVals)
		c.emit("tikstat_collector_success", "Whether the collector succeeded or reported unsupported capability (1=ok, 0=error).", prometheus.GaugeValue, boolFloat(cr.Success), baseVals, colLabels, colVals)
		c.emit("tikstat_collector_supported", "Whether the collector endpoint is supported by the target RouterOS device (1=supported, 0=unsupported).", prometheus.GaugeValue, boolFloat(cr.Supported), baseVals, colLabels, colVals)
	}
}

func (c *snapshotCollector) renderSystem(sys *model.SystemInfo, baseVals []string) {
	if sys == nil {
		return
	}
	c.emit(
		"tikstat_system_info",
		"Static RouterOS system identity, version, and hardware metadata (constant 1).",
		prometheus.GaugeValue, 1, baseVals,
		[]string{"identity", "version", "architecture", "board_name", "platform", "model", "serial_number", "current_firmware", "upgrade_firmware"},
		[]string{sys.Identity, sys.Version, sys.Architecture, sys.BoardName, sys.Platform, sys.Model, sys.SerialNumber, sys.CurrentFirmware, sys.UpgradeFirmware},
	)
	if sys.Uptime != nil {
		c.emit("tikstat_system_uptime_seconds", "RouterOS system uptime in seconds.", prometheus.GaugeValue, sys.Uptime.Seconds(), baseVals, nil, nil)
	}
	c.emitGaugePtrF64("tikstat_system_cpu_load_ratio", "Overall RouterOS CPU load as a ratio from 0.0 to 1.0.", sys.CPULoadRatio, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_cpu_cores", "Number of logical CPU cores reported by RouterOS.", sys.CPUCount, baseVals, nil, nil)
	c.emitGaugePtrF64("tikstat_system_cpu_frequency_hertz", "RouterOS CPU clock frequency in hertz.", sys.CPUFreqHz, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_memory_free_bytes", "Free system RAM in bytes.", sys.MemoryFreeBytes, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_memory_total_bytes", "Total system RAM in bytes.", sys.MemoryTotalBytes, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_hdd_free_bytes", "Free internal storage space in bytes.", sys.HDDFreeBytes, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_hdd_total_bytes", "Total internal storage space in bytes.", sys.HDDTotalBytes, baseVals, nil, nil)
	c.emitGaugePtrF64("tikstat_system_nand_bad_blocks_ratio", "Fraction of bad NAND blocks as a ratio from 0.0 to 1.0.", sys.BadBlocksRatio, baseVals, nil, nil)
	c.emitGaugePtrU64("tikstat_system_sector_writes_since_reboot", "Flash sector writes reported since the last reboot.", sys.SectorWritesSinceReboot, baseVals, nil, nil)
	c.emitCounterPtrU64("tikstat_system_sector_writes_total", "Monotonic cumulative flash sector writes reported by RouterOS.", sys.SectorWritesTotal, baseVals, nil, nil)

	cpuLabels := []string{"cpu"}
	for _, core := range sys.CPUCores {
		cpuVals := []string{core.CPU}
		c.emitGaugePtrF64("tikstat_system_cpu_core_load_ratio", "Per-core CPU load as a ratio from 0.0 to 1.0.", core.LoadRatio, baseVals, cpuLabels, cpuVals)
		c.emitGaugePtrF64("tikstat_system_cpu_core_irq_ratio", "Per-core CPU IRQ load as a ratio from 0.0 to 1.0.", core.IRQRatio, baseVals, cpuLabels, cpuVals)
		c.emitGaugePtrF64("tikstat_system_cpu_core_disk_ratio", "Per-core CPU disk I/O load as a ratio from 0.0 to 1.0.", core.DiskRatio, baseVals, cpuLabels, cpuVals)
	}

	if sys.Cloud != nil {
		c.emit(
			"tikstat_cloud_info",
			"Non-sensitive RouterOS IP cloud DDNS status metadata (constant 1).",
			prometheus.GaugeValue, 1, baseVals,
			[]string{"ddns_enabled", "public_address", "public_address_ipv6", "dns_name", "status"},
			[]string{sys.Cloud.DDNSEnabled, sys.Cloud.PublicAddress, sys.Cloud.PublicAddressIPv6, sys.Cloud.DNSName, sys.Cloud.Status},
		)
	}
}

func (c *snapshotCollector) renderHealth(sensors []model.HealthSensor, baseVals []string) {
	sensorLabels := []string{"sensor"}
	stateLabels := []string{"sensor", "state"}
	for _, s := range sensors {
		vals := []string{s.Name}
		c.emitGaugePtrF64("tikstat_health_temperature_celsius", "RouterOS hardware health temperature sensor reading in degrees Celsius.", s.TemperatureC, baseVals, sensorLabels, vals)
		c.emitGaugePtrF64("tikstat_health_voltage_volts", "RouterOS hardware health voltage sensor reading in volts.", s.VoltageV, baseVals, sensorLabels, vals)
		c.emitGaugePtrF64("tikstat_health_current_amperes", "RouterOS hardware health current sensor reading in amperes.", s.CurrentA, baseVals, sensorLabels, vals)
		c.emitGaugePtrF64("tikstat_health_power_watts", "RouterOS hardware health power sensor reading in watts.", s.PowerW, baseVals, sensorLabels, vals)
		c.emitGaugePtrF64("tikstat_health_fan_speed_rpm", "RouterOS hardware health fan speed in revolutions per minute.", s.FanSpeedRPM, baseVals, sensorLabels, vals)
		if s.State != "" {
			c.emit("tikstat_health_sensor_state", "Discrete RouterOS hardware health sensor state (constant 1).", prometheus.GaugeValue, 1, baseVals, stateLabels, []string{s.Name, s.State})
		}
	}
}

func (c *snapshotCollector) renderDisks(disks []model.Disk, baseVals []string) {
	infoLabels := []string{"id", "slot", "mount_point", "model", "type", "fs", "fs_label", "state"}
	diskLabels := []string{"id", "slot", "mount_point"}
	for _, d := range disks {
		c.emit("tikstat_disk_info", "RouterOS disk inventory and filesystem metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{d.ID, d.Slot, d.MountPoint, d.Model, d.Type, d.FS, d.FSLabel, d.State})
		vals := []string{d.ID, d.Slot, d.MountPoint}
		c.emitGaugePtrBool("tikstat_disk_mounted", "Whether the disk is currently mounted (1=mounted, 0=unmounted).", d.Mounted, baseVals, diskLabels, vals)
		c.emitGaugePtrU64("tikstat_disk_size_bytes", "Total disk capacity in bytes.", d.SizeBytes, baseVals, diskLabels, vals)
		c.emitGaugePtrU64("tikstat_disk_free_bytes", "Available disk space in bytes.", d.FreeBytes, baseVals, diskLabels, vals)
		c.emitGaugePtrU64("tikstat_disk_used_bytes", "Used disk space in bytes.", d.UsedBytes, baseVals, diskLabels, vals)
		c.emitGaugePtrU64("tikstat_disk_inodes_capacity", "Total number of filesystem inodes on the disk.", d.InodesCapacity, baseVals, diskLabels, vals)
		c.emitGaugePtrU64("tikstat_disk_inodes_free", "Number of free filesystem inodes on the disk.", d.InodesFree, baseVals, diskLabels, vals)
	}
}

func (c *snapshotCollector) renderInterfaceCounters(counters []model.InterfaceCounter, baseVals []string) {
	labels := []string{"interface"}
	for _, ic := range counters {
		vals := []string{ic.Name}
		c.emitGaugePtrBool("tikstat_interface_running", "Whether the interface is currently running (1=running, 0=not running).", ic.Running, baseVals, labels, vals)
		c.emitGaugePtrBool("tikstat_interface_disabled", "Whether the interface is administratively disabled (1=disabled, 0=enabled).", ic.Disabled, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_link_downs_total", "Total number of interface link-down transitions.", ic.LinkDowns, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_rx_bytes_total", "Total bytes received on the interface.", ic.RxBytes, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_tx_bytes_total", "Total bytes transmitted on the interface.", ic.TxBytes, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_rx_packets_total", "Total packets received on the interface.", ic.RxPackets, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_tx_packets_total", "Total packets transmitted on the interface.", ic.TxPackets, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_rx_drops_total", "Total received packets dropped on the interface.", ic.RxDrops, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_tx_drops_total", "Total transmitted packets dropped on the interface.", ic.TxDrops, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_tx_queue_drops_total", "Total transmit queue packet drops on the interface.", ic.TxQueueDrops, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_rx_errors_total", "Total receive errors on the interface.", ic.RxErrors, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_tx_errors_total", "Total transmit errors on the interface.", ic.TxErrors, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_fp_rx_bytes_total", "Total FastPath bytes received on the interface.", ic.FPRxBytes, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_fp_tx_bytes_total", "Total FastPath bytes transmitted on the interface.", ic.FPTxBytes, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_fp_rx_packets_total", "Total FastPath packets received on the interface.", ic.FPRxPackets, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_fp_tx_packets_total", "Total FastPath packets transmitted on the interface.", ic.FPTxPackets, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_interface_fp_rps_drops_total", "Total FastPath RPS packet drops on the interface.", ic.FPRPSDrops, baseVals, labels, vals)
	}
}

func (c *snapshotCollector) renderInterfaces(ifaces []model.InterfaceMeta, baseVals []string) {
	infoLabels := []string{"interface", "id", "default_name", "type", "mac_address", "vrf", "comment", "slave", "dynamic", "inactive"}
	mtuLabels := []string{"interface"}
	for _, im := range ifaces {
		c.emit("tikstat_interface_info", "RouterOS interface inventory metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			im.Name, im.ID, im.DefaultName, im.Type, im.MACAddress, im.VRF, im.Comment,
			boolLabel(im.Slave), boolLabel(im.Dynamic), boolLabel(im.Inactive),
		})
		vals := []string{im.Name}
		c.emitGaugePtrU64("tikstat_interface_mtu_bytes", "Configured interface MTU in bytes.", im.MTU, baseVals, mtuLabels, vals)
		c.emitGaugePtrU64("tikstat_interface_actual_mtu_bytes", "Actual operational interface MTU in bytes.", im.ActualMTU, baseVals, mtuLabels, vals)
		c.emitGaugePtrU64("tikstat_interface_l2mtu_bytes", "Interface Layer 2 MTU in bytes.", im.L2MTU, baseVals, mtuLabels, vals)
	}
}

func (c *snapshotCollector) renderEthernetMonitors(monitors []model.EthernetMonitor, baseVals []string) {
	statusLabels := []string{"interface", "status", "auto_negotiation", "full_duplex", "fec", "combo_state"}
	ifaceLabels := []string{"interface"}
	sfpInfoLabels := []string{"interface", "sfp_type", "vendor_name", "part_number", "serial", "eeprom_checksum"}
	for _, em := range monitors {
		c.emit("tikstat_ethernet_link_status", "Ethernet link negotiation and status metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, statusLabels, []string{
			em.Name, em.Status, em.AutoNegotiation, boolLabel(em.FullDuplex), em.FEC, em.ComboState,
		})
		vals := []string{em.Name}
		c.emitGaugePtrF64("tikstat_ethernet_speed_bps", "Negotiated Ethernet link speed in bits per second.", em.SpeedBPS, baseVals, ifaceLabels, vals)

		if em.SFP == nil || em.SFP.ModulePresent == nil || !*em.SFP.ModulePresent {
			continue
		}
		sfp := em.SFP
		c.emit("tikstat_ethernet_sfp_info", "SFP transceiver inventory metadata for a populated cage (constant 1).", prometheus.GaugeValue, 1, baseVals, sfpInfoLabels, []string{
			em.Name, sfp.Type, sfp.VendorName, sfp.PartNumber, sfp.Serial, sfp.EEPROMChecksum,
		})
		c.emitGaugePtrBool("tikstat_ethernet_sfp_rx_loss", "Whether the SFP module reports receive signal loss (1=loss, 0=ok).", sfp.RxLoss, baseVals, ifaceLabels, vals)
		c.emitGaugePtrBool("tikstat_ethernet_sfp_tx_fault", "Whether the SFP module reports a transmit fault (1=fault, 0=ok).", sfp.TxFault, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_ethernet_sfp_temperature_celsius", "SFP transceiver temperature in degrees Celsius.", sfp.TemperatureC, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_ethernet_sfp_supply_voltage_volts", "SFP transceiver supply voltage in volts.", sfp.SupplyVoltageV, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_ethernet_sfp_tx_bias_current_amperes", "SFP transceiver laser bias current in amperes.", sfp.TxBiasCurrentA, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_ethernet_sfp_tx_power_dbm", "SFP transceiver transmit optical power in dBm.", sfp.TxPowerDBM, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_ethernet_sfp_rx_power_dbm", "SFP transceiver receive optical power in dBm.", sfp.RxPowerDBM, baseVals, ifaceLabels, vals)
	}
}

func (c *snapshotCollector) renderEthernetExtStats(stats []model.EthernetExtStats, baseVals []string) {
	labels := []string{"interface"}
	for _, es := range stats {
		vals := []string{es.Name}
		c.emitCounterPtrU64("tikstat_ethernet_rx_fcs_errors_total", "Total received frames with FCS errors.", es.RxFCSErrors, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_align_errors_total", "Total received frames with alignment errors.", es.RxAlignErrors, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_fragments_total", "Total received runt fragment frames.", es.RxFragments, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_overflows_total", "Total receive buffer overflow events.", es.RxOverflows, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_pauses_total", "Total received Ethernet pause frames.", es.RxPauses, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_broadcast_total", "Total received broadcast frames.", es.RxBroadcast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_multicast_total", "Total received multicast frames.", es.RxMulticast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rx_unicast_total", "Total received unicast frames.", es.RxUnicast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_pauses_total", "Total transmitted Ethernet pause frames.", es.TxPauses, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_broadcast_total", "Total transmitted broadcast frames.", es.TxBroadcast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_multicast_total", "Total transmitted multicast frames.", es.TxMulticast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_unicast_total", "Total transmitted unicast frames.", es.TxUnicast, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_collisions_total", "Total transmit collisions.", es.TxCollisions, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_late_collisions_total", "Total late transmit collisions.", es.TxLateCollisions, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_tx_underruns_total", "Total transmit buffer underrun events.", es.TxUnderruns, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rs_fec_corrected_total", "Total Reed-Solomon FEC corrected codewords.", es.RSFECCorrected, baseVals, labels, vals)
		c.emitCounterPtrU64("tikstat_ethernet_rs_fec_uncorrected_total", "Total Reed-Solomon FEC uncorrected codewords.", es.RSFECUncorrected, baseVals, labels, vals)
	}
}

func (c *snapshotCollector) renderPoE(ports []model.PoEPort, psus []model.PoEPSU, baseVals []string) {
	infoLabels := []string{"interface", "id", "port_type", "mode", "voltage_setting", "power_pair"}
	ifaceLabels := []string{"interface"}
	statusLabels := []string{"interface", "status"}
	for _, p := range ports {
		c.emit("tikstat_poe_port_info", "PoE-capable port configuration metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			p.Name, p.ID, p.PortType, p.Mode, p.VoltageSetting, p.PowerPair,
		})
		vals := []string{p.Name}
		if p.Priority != nil {
			c.emit("tikstat_poe_priority", "Configured PoE port priority.", prometheus.GaugeValue, float64(*p.Priority), baseVals, ifaceLabels, vals)
		}
		if p.OutStatus != "" {
			c.emit("tikstat_poe_out_status", "Current PoE output state for the port (constant 1).", prometheus.GaugeValue, 1, baseVals, statusLabels, []string{p.Name, p.OutStatus})
		}
		// Omit unmetered passive PoE voltage/current/power metrics when nil.
		c.emitGaugePtrF64("tikstat_poe_out_voltage_volts", "Metered PoE output voltage in volts.", p.OutVoltageV, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_poe_out_current_amperes", "Metered PoE output current in amperes.", p.OutCurrentA, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_poe_out_power_watts", "Metered PoE output power in watts.", p.OutPowerW, baseVals, ifaceLabels, vals)
	}
	psuLabels := []string{"psu"}
	for _, psu := range psus {
		c.emitGaugePtrF64("tikstat_poe_budget_max_watts", "Maximum board-level PoE power budget per PSU in watts.", psu.MaxPowerW, baseVals, psuLabels, []string{psu.PSU})
	}
}

func (c *snapshotCollector) renderDHCP(leases []model.DHCPLease, pools []model.IPPool, baseVals []string) {
	infoLabels := []string{"id", "address", "mac_address", "host_name", "comment", "server", "status", "dynamic", "disabled", "blocked"}
	timeLabels := []string{"id", "address", "mac_address", "server", "dynamic", "status"}
	countLabels := []string{"server", "dynamic", "status"}

	type leaseCountKey struct {
		server  string
		dynamic string
		status  string
	}
	counts := make(map[leaseCountKey]float64)

	for _, l := range leases {
		dyn := boolLabel(l.Dynamic)
		c.emit("tikstat_dhcp_lease_info", "DHCP server lease metadata keyed by RouterOS .id (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			l.ID, l.Address, l.MACAddress, l.HostName, l.Comment, l.Server, l.Status,
			dyn, boolLabel(l.Disabled), boolLabel(l.Blocked),
		})
		timeVals := []string{l.ID, l.Address, l.MACAddress, l.Server, dyn, l.Status}
		if l.ExpiresAfter != nil {
			c.emit("tikstat_dhcp_lease_expires_seconds", "Remaining DHCP lease expiration time in seconds.", prometheus.GaugeValue, l.ExpiresAfter.Seconds(), baseVals, timeLabels, timeVals)
		}
		if l.LastSeen != nil {
			c.emit("tikstat_dhcp_lease_last_seen_seconds", "Elapsed time in seconds since the DHCP client was last seen.", prometheus.GaugeValue, l.LastSeen.Seconds(), baseVals, timeLabels, timeVals)
		}
		counts[leaseCountKey{server: l.Server, dynamic: dyn, status: l.Status}]++
	}
	for k, v := range counts {
		c.emit("tikstat_dhcp_leases", "Number of DHCP leases grouped by server, dynamic flag, and status.", prometheus.GaugeValue, v, baseVals, countLabels, []string{k.server, k.dynamic, k.status})
	}

	poolLabels := []string{"pool"}
	for _, pool := range pools {
		vals := []string{pool.Name}
		c.emitGaugePtrU64("tikstat_dhcp_pool_capacity", "Total IP address capacity of a single IP pool.", pool.Capacity, baseVals, poolLabels, vals)
		c.emitGaugePtrU64("tikstat_dhcp_pool_used", "Number of used IP addresses in a single IP pool.", pool.Used, baseVals, poolLabels, vals)
		c.emitGaugePtrU64("tikstat_dhcp_pool_available", "Number of available IP addresses in a single IP pool.", pool.Available, baseVals, poolLabels, vals)
	}
}

func (c *snapshotCollector) renderWifiRadios(radios []model.WifiRadio, caps []model.RemoteCAP, baseVals []string) {
	infoLabels := []string{"interface", "id", "mac_address", "ssid", "band", "standard", "state", "mode", "running", "disabled", "comment"}
	ifaceLabels := []string{"interface"}
	for _, r := range radios {
		c.emit("tikstat_wifi_radio_info", "Driver-agnostic Wi-Fi radio inventory metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			r.Name, r.ID, r.MACAddress, r.SSID, r.Band, r.Standard, r.State, r.Mode,
			boolLabel(r.Running), boolLabel(r.Disabled), r.Comment,
		})
		vals := []string{r.Name}
		c.emitGaugePtrF64("tikstat_wifi_radio_frequency_hertz", "Operating Wi-Fi radio center frequency in hertz.", r.FrequencyHz, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_radio_channel_width_hertz", "Operating Wi-Fi radio channel width in hertz.", r.ChannelWidthHz, baseVals, ifaceLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_radio_tx_power_dbm", "Reported Wi-Fi radio transmit power in dBm.", r.TxPowerDBM, baseVals, ifaceLabels, vals)
		c.emitGaugePtrU64("tikstat_wifi_radio_registered_peers", "Number of registered peers on the Wi-Fi radio.", r.RegisteredPeers, baseVals, ifaceLabels, vals)
		c.emitGaugePtrU64("tikstat_wifi_radio_authorized_peers", "Number of authorized peers on the Wi-Fi radio.", r.AuthorizedPeers, baseVals, ifaceLabels, vals)
	}

	capInfoLabels := []string{"id", "identity", "address", "board_name", "version", "state", "base_mac", "serial_number"}
	capLabels := []string{"identity", "base_mac"}
	for _, capEntry := range caps {
		c.emit("tikstat_wifi_remote_cap_info", "Remote CAPsMAN access point inventory metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, capInfoLabels, []string{
			capEntry.ID, capEntry.Identity, capEntry.Address, capEntry.BoardName, capEntry.Version, capEntry.State, capEntry.BaseMAC, capEntry.SerialNumber,
		})
		vals := []string{capEntry.Identity, capEntry.BaseMAC}
		c.emitGaugePtrU64("tikstat_wifi_remote_cap_radios", "Number of radios managed on the remote CAP.", capEntry.Radios, baseVals, capLabels, vals)
		if capEntry.Uptime != nil {
			c.emit("tikstat_wifi_remote_cap_uptime_seconds", "Remote CAP uptime in seconds.", prometheus.GaugeValue, capEntry.Uptime.Seconds(), baseVals, capLabels, vals)
		}
	}
}

func (c *snapshotCollector) renderWifiClients(clients []model.WifiClient, baseVals []string) {
	infoLabels := []string{"interface", "mac_address", "ssid", "address", "host_name", "band", "auth_type", "vlan_id", "mfp", "authorized"}
	clientLabels := []string{"interface", "mac_address"}
	for _, wc := range clients {
		c.emit("tikstat_wifi_client_info", "Connected Wi-Fi client metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			wc.Interface, wc.MACAddress, wc.SSID, wc.Address, wc.HostName, wc.Band, wc.AuthType, wc.VLANID,
			boolLabel(wc.MFP), boolLabel(wc.Authorized),
		})
		vals := []string{wc.Interface, wc.MACAddress}
		c.emitGaugePtrF64("tikstat_wifi_client_signal_dbm", "Received Wi-Fi client signal strength in dBm.", wc.SignalDBM, baseVals, clientLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_client_ap_tx_rate_bps", "Negotiated PHY transmit rate from AP→client (download) in bits per second.", wc.APTxRateBPS, baseVals, clientLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_client_ap_rx_rate_bps", "Negotiated PHY receive rate from client→AP (upload) in bits per second.", wc.APRxRateBPS, baseVals, clientLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_client_ap_tx_bps", "Instantaneous traffic rate from AP→client (download) in bits per second.", wc.APTxBPS, baseVals, clientLabels, vals)
		c.emitGaugePtrF64("tikstat_wifi_client_ap_rx_bps", "Instantaneous traffic rate from client→AP (upload) in bits per second.", wc.APRxBPS, baseVals, clientLabels, vals)
		if wc.Uptime != nil {
			c.emit("tikstat_wifi_client_uptime_seconds", "Wi-Fi client association uptime in seconds.", prometheus.GaugeValue, wc.Uptime.Seconds(), baseVals, clientLabels, vals)
		}
		if wc.LastActivity != nil {
			c.emit("tikstat_wifi_client_last_activity_seconds", "Elapsed time in seconds since last Wi-Fi client activity.", prometheus.GaugeValue, wc.LastActivity.Seconds(), baseVals, clientLabels, vals)
		}
		c.emitCounterPtrU64("tikstat_wifi_client_ap_rx_bytes_total", "Total bytes received from client→AP (upload).", wc.APRxBytes, baseVals, clientLabels, vals)
		c.emitCounterPtrU64("tikstat_wifi_client_ap_tx_bytes_total", "Total bytes transmitted from AP→client (download).", wc.APTxBytes, baseVals, clientLabels, vals)
		c.emitCounterPtrU64("tikstat_wifi_client_ap_rx_packets_total", "Total packets received from client→AP (upload).", wc.APRxPackets, baseVals, clientLabels, vals)
		c.emitCounterPtrU64("tikstat_wifi_client_ap_tx_packets_total", "Total packets transmitted from AP→client (download).", wc.APTxPackets, baseVals, clientLabels, vals)
	}
}

func (c *snapshotCollector) renderBridgeHosts(hosts []model.BridgeHost, baseVals []string) {
	infoLabels := []string{"bridge", "interface", "mac_address", "vid", "dynamic", "local", "external", "remote_ip", "dhcpv4_ip", "dhcpv4_status"}
	countLabels := []string{"bridge", "interface", "dynamic", "local"}

	type hostCountKey struct {
		bridge  string
		iface   string
		dynamic string
		local   string
	}
	counts := make(map[hostCountKey]float64)

	for _, bh := range hosts {
		dyn := boolLabel(bh.Dynamic)
		loc := boolLabel(bh.Local)
		c.emit("tikstat_bridge_host_info", "Bridge forwarding database (FDB) entry metadata (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			bh.Bridge, bh.Interface, bh.MACAddress, bh.VID, dyn, loc, boolLabel(bh.External),
			bh.RemoteIP, bh.DHCPv4IP, bh.DHCPv4Status,
		})
		counts[hostCountKey{bridge: bh.Bridge, iface: bh.Interface, dynamic: dyn, local: loc}]++
	}
	for k, v := range counts {
		c.emit("tikstat_bridge_hosts", "Number of bridge FDB entries grouped by bridge, interface, dynamic, and local flags.", prometheus.GaugeValue, v, baseVals, countLabels, []string{k.bridge, k.iface, k.dynamic, k.local})
	}
}

func (c *snapshotCollector) renderARPEntries(entries []model.ARPEntry, baseVals []string) {
	infoLabels := []string{"address", "mac_address", "interface", "status", "vrf", "dynamic", "dhcp", "complete", "published"}
	countLabels := []string{"interface", "status", "dynamic"}

	type arpCountKey struct {
		iface   string
		status  string
		dynamic string
	}
	counts := make(map[arpCountKey]float64)

	for _, ae := range entries {
		dyn := boolLabel(ae.Dynamic)
		c.emit("tikstat_arp_entry_info", "ARP table entry metadata, including incomplete entries with empty mac_address (constant 1).", prometheus.GaugeValue, 1, baseVals, infoLabels, []string{
			ae.Address, ae.MACAddress, ae.Interface, ae.Status, ae.VRF, dyn,
			boolLabel(ae.DHCP), boolLabel(ae.Complete), boolLabel(ae.Published),
		})
		counts[arpCountKey{iface: ae.Interface, status: ae.Status, dynamic: dyn}]++
	}
	for k, v := range counts {
		c.emit("tikstat_arp_entries", "Number of ARP table entries grouped by interface, status, and dynamic flag.", prometheus.GaugeValue, v, baseVals, countLabels, []string{k.iface, k.status, k.dynamic})
	}
}

func collectSortedCustomLabelKeys(snapshots []model.RouterSnapshot) []string {
	keySet := make(map[string]struct{})
	for i := range snapshots {
		for k := range snapshots[i].Labels {
			if k == "router" {
				continue
			}
			keySet[k] = struct{}{}
		}
	}
	if len(keySet) == 0 {
		return nil
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func seriesDedupKey(name string, vals []string) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(name)))
	b.WriteByte(':')
	b.WriteString(name)
	for _, v := range vals {
		b.WriteByte(',')
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
	}
	return b.String()
}

func boolLabel(b *bool) string {
	if b == nil {
		return ""
	}
	return strconv.FormatBool(*b)
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
