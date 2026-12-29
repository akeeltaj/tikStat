// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package model defines pure-Go snapshot structs shared between collectors
// and exporters. It must never import Prometheus or other sink libraries.
package model

import "time"

// ScrapeResult aggregates all router snapshots produced for a single profile scrape.
type ScrapeResult struct {
	Profile   string
	Snapshots []RouterSnapshot
}

// RouterSnapshot holds the collected telemetry and scrape metadata for one router.
type RouterSnapshot struct {
	Router         string
	Labels         map[string]string
	Profile        string
	Up             bool
	SkippedBusy    bool
	FatalErr       error
	ScrapeDuration time.Duration
	Collectors     []CollectorResult

	System            *SystemInfo
	Health            []HealthSensor
	Disks             []Disk
	InterfaceCounters []InterfaceCounter
	Interfaces        []InterfaceMeta
	EthernetMonitors  []EthernetMonitor
	EthernetExtStats  []EthernetExtStats
	PoEPorts          []PoEPort
	PoEPSUs           []PoEPSU
	DHCPLeases        []DHCPLease
	IPPools           []IPPool
	WifiRadios        []WifiRadio
	RemoteCAPs        []RemoteCAP
	WifiClients       []WifiClient
	BridgeHosts       []BridgeHost
	ARPEntries        []ARPEntry
}

// CollectorResult records the execution outcome of an individual collector.
type CollectorResult struct {
	Name      string
	Duration  time.Duration
	Success   bool
	Supported bool
	Err       error
}

// SystemInfo captures /system/resource, /system/identity, /system/routerboard,
// /system/resource/cpu, and non-sensitive /ip/cloud fields.
type SystemInfo struct {
	Identity        string
	Version         string
	BuildTime       string
	Architecture    string
	BoardName       string
	Platform        string
	Model           string
	Revision        string
	SerialNumber    string
	FirmwareType    string
	MinimumFirmware string
	CurrentFirmware string
	UpgradeFirmware string
	CPU             string

	Uptime                  *time.Duration
	CPULoadRatio            *float64
	CPUCount                *uint64
	CPUFreqHz               *float64
	MemoryFreeBytes         *uint64
	MemoryTotalBytes        *uint64
	HDDFreeBytes            *uint64
	HDDTotalBytes           *uint64
	BadBlocksRatio          *float64
	SectorWritesSinceReboot *uint64
	SectorWritesTotal       *uint64

	CPUCores []CPUCore
	Cloud    *CloudInfo
}

// CPUCore represents per-core load statistics from /system/resource/cpu.
type CPUCore struct {
	ID        string
	CPU       string
	LoadRatio *float64
	IRQRatio  *float64
	DiskRatio *float64
}

// CloudInfo holds non-secret status fields from /ip/cloud.
type CloudInfo struct {
	DDNSEnabled       string
	PublicAddress     string
	PublicAddressIPv6 string
	DNSName           string
	Status            string
	Warning           string
}

// HealthSensor represents a normalized reading from /system/health
// across both array (non-x86) and flat-object (x86) RouterOS responses.
type HealthSensor struct {
	ID           string
	Name         string
	Type         string
	TemperatureC *float64
	VoltageV     *float64
	CurrentA     *float64
	PowerW       *float64
	FanSpeedRPM  *float64
	State        string
}

// Disk represents a storage entry from /disk keyed by RouterOS .id.
type Disk struct {
	ID             string
	Slot           string
	SlotDefault    string
	MountPoint     string
	Model          string
	Interface      string
	Type           string
	FS             string
	FSLabel        string
	Parent         string
	State          string
	Errors         string
	Mounted        *bool
	Disabled       *bool
	SizeBytes      *uint64
	FreeBytes      *uint64
	UsedBytes      *uint64
	InodesCapacity *uint64
	InodesFree     *uint64
}

// InterfaceCounter holds lean live-profile counters from /interface.
type InterfaceCounter struct {
	ID           string
	Name         string
	Running      *bool
	Disabled     *bool
	LinkDowns    *uint64
	RxBytes      *uint64
	TxBytes      *uint64
	RxPackets    *uint64
	TxPackets    *uint64
	RxDrops      *uint64
	TxDrops      *uint64
	TxQueueDrops *uint64
	RxErrors     *uint64
	TxErrors     *uint64
	FPRxBytes    *uint64
	FPTxBytes    *uint64
	FPRxPackets  *uint64
	FPTxPackets  *uint64
	FPRPSDrops   *uint64
}

// InterfaceMeta holds inventory metadata from /interface.
type InterfaceMeta struct {
	ID           string
	Name         string
	DefaultName  string
	Type         string
	MACAddress   string
	VRF          string
	Comment      string
	Slave        *bool
	Dynamic      *bool
	Inactive     *bool
	PowerLimited *bool
	MTU          *uint64
	ActualMTU    *uint64
	L2MTU        *uint64
	MaxL2MTU     *uint64
}

// EthernetMonitor holds link status and optional SFP DOM telemetry from
// /interface/ethernet/monitor.
type EthernetMonitor struct {
	ID              string
	Name            string
	Status          string
	AutoNegotiation string
	FullDuplex      *bool
	TxFlowControl   *bool
	RxFlowControl   *bool
	FEC             string
	ComboState      string
	SpeedBPS        *float64
	SFP             *SFPDOM
}

// SFPDOM holds optical transceiver inventory and DOM readings when present.
type SFPDOM struct {
	ModulePresent  *bool
	RxLoss         *bool
	TxFault        *bool
	Type           string
	VendorName     string
	PartNumber     string
	Serial         string
	Wavelength     string
	EEPROMChecksum string
	TemperatureC   *float64
	SupplyVoltageV *float64
	TxBiasCurrentA *float64
	TxPowerDBM     *float64
	RxPowerDBM     *float64
}

// EthernetExtStats holds optional switch-chip extended counters from /interface/ethernet.
type EthernetExtStats struct {
	ID               string
	Name             string
	RxFCSErrors      *uint64
	RxAlignErrors    *uint64
	RxFragments      *uint64
	RxOverflows      *uint64
	RxPauses         *uint64
	RxBroadcast      *uint64
	RxMulticast      *uint64
	RxUnicast        *uint64
	TxPauses         *uint64
	TxBroadcast      *uint64
	TxMulticast      *uint64
	TxUnicast        *uint64
	TxCollisions     *uint64
	TxLateCollisions *uint64
	TxUnderruns      *uint64
	RSFECCorrected   *uint64
	RSFECUncorrected *uint64
}

// PoEPort holds PoE configuration and optional metered readings for one port.
// OutVoltageV, OutCurrentA, and OutPowerW remain nil for unmetered passive PoE.
type PoEPort struct {
	ID                    string
	Name                  string
	PortType              string
	Mode                  string
	VoltageSetting        string
	PowerPair             string
	Priority              *int64
	OutStatus             string
	OutVoltageV           *float64
	OutCurrentA           *float64
	OutPowerW             *float64
	PowerCyclePingEnabled *bool
	PowerCycleHostAlive   *bool
}

// PoEPSU represents a board-level PoE power supply budget from /interface/ethernet/poe/settings.
type PoEPSU struct {
	PSU       string
	MaxPowerW *float64
}

// DHCPLease represents a lease entry from /ip/dhcp-server/lease keyed by RouterOS .id.
type DHCPLease struct {
	ID           string
	Address      string
	MACAddress   string
	HostName     string
	Comment      string
	Server       string
	Status       string
	Dynamic      *bool
	Disabled     *bool
	Blocked      *bool
	Radius       *bool
	ExpiresAfter *time.Duration
	LastSeen     *time.Duration
	Age          *time.Duration
}

// IPPool represents capacity and utilization for a single /ip/pool entry.
type IPPool struct {
	ID        string
	Name      string
	Ranges    string
	Capacity  *uint64
	Used      *uint64
	Available *uint64
}

// WifiRadio holds driver-agnostic radio state and inventory metadata.
type WifiRadio struct {
	ID               string
	Name             string
	MasterInterface  string
	MACAddress       string
	SSID             string
	Mode             string
	Band             string
	Standard         string
	State            string
	APAddress        string
	HWProtectionMode string
	AFCStatus        string
	Comment          string
	Running          *bool
	Disabled         *bool
	Dynamic          *bool
	FrequencyHz      *float64
	ChannelWidthHz   *float64
	TxPowerDBM       *float64
	RegisteredPeers  *uint64
	AuthorizedPeers  *uint64
}

// RemoteCAP represents a remote CAPsMAN AP from /interface/wifi/capsman/remote-cap.
type RemoteCAP struct {
	ID           string
	Identity     string
	Address      string
	BoardName    string
	Version      string
	State        string
	BaseMAC      string
	SerialNumber string
	Radios       *uint64
	Uptime       *time.Duration
}

// WifiClient holds driver-agnostic wireless client telemetry from the AP perspective
// (APTx = AP to client / download, APRx = client to AP / upload).
type WifiClient struct {
	ID           string
	Interface    string
	SSID         string
	MACAddress   string
	Address      string
	HostName     string
	Band         string
	AuthType     string
	VLANID       string
	MFP          *bool
	Authorized   *bool
	SignalDBM    *float64
	Uptime       *time.Duration
	LastActivity *time.Duration
	APTxRateBPS  *float64
	APRxRateBPS  *float64
	APTxBPS      *float64
	APRxBPS      *float64
	APTxBytes    *uint64
	APRxBytes    *uint64
	APTxPackets  *uint64
	APRxPackets  *uint64
}

// BridgeHost represents a learned or local FDB entry from /interface/bridge/host.
type BridgeHost struct {
	ID           string
	Bridge       string
	Interface    string
	MACAddress   string
	VID          string
	Dynamic      *bool
	Local        *bool
	External     *bool
	Disabled     *bool
	Invalid      *bool
	RemoteIP     string
	DHCPv4IP     string
	DHCPv4Status string
}

// ARPEntry represents an entry from /ip/arp, including incomplete entries with empty MACAddress.
type ARPEntry struct {
	ID         string
	Address    string
	MACAddress string
	Interface  string
	Status     string
	VRF        string
	Dynamic    *bool
	DHCP       *bool
	Complete   *bool
	Published  *bool
	Disabled   *bool
	Invalid    *bool
}
