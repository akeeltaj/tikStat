// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package prometheus_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil/promlint"
	dto "github.com/prometheus/client_model/go"

	exporter "github.com/akeeltaj/tikstat/internal/exporter/prometheus"
	"github.com/akeeltaj/tikstat/internal/model"
)

func bptr(v bool) *bool                   { return &v }
func uptr(v uint64) *uint64               { return &v }
func iptr(v int64) *int64                 { return &v }
func fptr(v float64) *float64             { return &v }
func dptr(v time.Duration) *time.Duration { return &v }

func fullSnapshot(profile string) model.RouterSnapshot {
	return model.RouterSnapshot{
		Router:         "router-edge",
		Labels:         map[string]string{"site": "site-a", "role": "edge"},
		Profile:        profile,
		Up:             true,
		ScrapeDuration: 250 * time.Millisecond,
		Collectors: []model.CollectorResult{
			{Name: "system", Duration: 40 * time.Millisecond, Success: true, Supported: true},
			{Name: "health", Duration: 10 * time.Millisecond, Success: true, Supported: true},
			{Name: "disk", Duration: 12 * time.Millisecond, Success: true, Supported: true},
			{Name: "interface_counters", Duration: 15 * time.Millisecond, Success: true, Supported: true},
			{Name: "interface_inventory", Duration: 30 * time.Millisecond, Success: true, Supported: true},
			{Name: "poe", Duration: 20 * time.Millisecond, Success: true, Supported: true},
			{Name: "dhcp", Duration: 25 * time.Millisecond, Success: true, Supported: true},
			{Name: "wifi_radios", Duration: 22 * time.Millisecond, Success: true, Supported: true},
			{Name: "wifi_clients", Duration: 18 * time.Millisecond, Success: true, Supported: true},
			{Name: "bridge_host", Duration: 16 * time.Millisecond, Success: true, Supported: true},
			{Name: "arp", Duration: 14 * time.Millisecond, Success: true, Supported: true},
		},
		System: &model.SystemInfo{
			Identity:                "router-edge.example.com",
			Version:                 "7.16.2",
			Architecture:            "arm64",
			BoardName:               "RB5009UPr+S+IN",
			Platform:                "MikroTik",
			Model:                   "RB5009UPr+S+IN",
			SerialNumber:            "SYNTH00001",
			CurrentFirmware:         "7.16.2",
			UpgradeFirmware:         "7.16.2",
			Uptime:                  dptr(72 * time.Hour),
			CPULoadRatio:            fptr(0.12),
			CPUCount:                uptr(4),
			CPUFreqHz:               fptr(1.4e9),
			MemoryFreeBytes:         uptr(800_000_000),
			MemoryTotalBytes:        uptr(1_073_741_824),
			HDDFreeBytes:            uptr(500_000_000),
			HDDTotalBytes:           uptr(1_000_000_000),
			BadBlocksRatio:          fptr(0.0),
			SectorWritesSinceReboot: uptr(1234),
			SectorWritesTotal:       uptr(567890),
			CPUCores: []model.CPUCore{
				{ID: "*1", CPU: "cpu0", LoadRatio: fptr(0.10), IRQRatio: fptr(0.02), DiskRatio: fptr(0.01)},
			},
			Cloud: &model.CloudInfo{
				DDNSEnabled:       "true",
				PublicAddress:     "203.0.113.10",
				PublicAddressIPv6: "2001:db8::10",
				DNSName:           "router-edge.example.com",
				Status:            "updated",
			},
		},
		Health: []model.HealthSensor{
			{ID: "*1", Name: "cpu-temperature", Type: "C", TemperatureC: fptr(44.5)},
			{ID: "*2", Name: "voltage", Type: "V", VoltageV: fptr(24.1)},
			{ID: "*3", Name: "current", Type: "A", CurrentA: fptr(0.5)},
			{ID: "*4", Name: "power-consumption", Type: "W", PowerW: fptr(12.05)},
			{ID: "*5", Name: "fan1-speed", Type: "RPM", FanSpeedRPM: fptr(2400)},
			{ID: "*6", Name: "psu1-state", State: "ok"},
		},
		Disks: []model.Disk{
			{
				ID:             "*1",
				Slot:           "usb1",
				MountPoint:     "/usb1",
				Model:          "Synthetic Flash",
				Type:           "hardware",
				FS:             "ext4",
				FSLabel:        "DATA",
				State:          "mounted",
				Mounted:        bptr(true),
				SizeBytes:      uptr(16_000_000_000),
				FreeBytes:      uptr(10_000_000_000),
				UsedBytes:      uptr(6_000_000_000),
				InodesCapacity: uptr(1_000_000),
				InodesFree:     uptr(950_000),
			},
		},
		InterfaceCounters: []model.InterfaceCounter{
			{
				ID:           "*1",
				Name:         "ether1",
				Running:      bptr(true),
				Disabled:     bptr(false),
				LinkDowns:    uptr(1),
				RxBytes:      uptr(1000),
				TxBytes:      uptr(2000),
				RxPackets:    uptr(10),
				TxPackets:    uptr(20),
				RxDrops:      uptr(0),
				TxDrops:      uptr(0),
				TxQueueDrops: uptr(0),
				RxErrors:     uptr(0),
				TxErrors:     uptr(0),
				FPRxBytes:    uptr(900),
				FPTxBytes:    uptr(1800),
				FPRxPackets:  uptr(9),
				FPTxPackets:  uptr(18),
				FPRPSDrops:   uptr(0),
			},
		},
		Interfaces: []model.InterfaceMeta{
			{
				ID:          "*1",
				Name:        "ether1",
				DefaultName: "ether1",
				Type:        "ether",
				MACAddress:  "02:00:00:00:00:01",
				VRF:         "main",
				Comment:     "uplink",
				Slave:       bptr(false),
				Dynamic:     bptr(false),
				Inactive:    bptr(false),
				MTU:         uptr(1500),
				ActualMTU:   uptr(1500),
				L2MTU:       uptr(1514),
			},
		},
		EthernetMonitors: []model.EthernetMonitor{
			{
				ID:              "*2",
				Name:            "sfp-sfpplus1",
				Status:          "link-ok",
				AutoNegotiation: "done",
				FullDuplex:      bptr(true),
				FEC:             "off",
				ComboState:      "sfp",
				SpeedBPS:        fptr(10e9),
				SFP: &model.SFPDOM{
					ModulePresent:  bptr(true),
					RxLoss:         bptr(false),
					TxFault:        bptr(false),
					Type:           "SFP+",
					VendorName:     "ExampleOptics",
					PartNumber:     "EX-10G-SR",
					Serial:         "OPT0001",
					EEPROMChecksum: "good",
					TemperatureC:   fptr(38.0),
					SupplyVoltageV: fptr(3.31),
					TxBiasCurrentA: fptr(0.008),
					TxPowerDBM:     fptr(-2.1),
					RxPowerDBM:     fptr(-2.5),
				},
			},
		},
		EthernetExtStats: []model.EthernetExtStats{
			{
				ID:               "*1",
				Name:             "ether1",
				RxFCSErrors:      uptr(0),
				RxAlignErrors:    uptr(0),
				RxFragments:      uptr(0),
				RxOverflows:      uptr(0),
				RxPauses:         uptr(0),
				RxBroadcast:      uptr(1),
				RxMulticast:      uptr(2),
				RxUnicast:        uptr(7),
				TxPauses:         uptr(0),
				TxBroadcast:      uptr(1),
				TxMulticast:      uptr(2),
				TxUnicast:        uptr(17),
				TxCollisions:     uptr(0),
				TxLateCollisions: uptr(0),
				TxUnderruns:      uptr(0),
				RSFECCorrected:   uptr(0),
				RSFECUncorrected: uptr(0),
			},
		},
		PoEPorts: []model.PoEPort{
			{
				ID:             "*1",
				Name:           "ether2",
				PortType:       "poe-out",
				Mode:           "forced-on",
				VoltageSetting: "low",
				PowerPair:      "b",
				Priority:       iptr(10),
				OutStatus:      "powered-on",
				// Passive PoE: nil metered fields.
			},
			{
				ID:             "*2",
				Name:           "ether3",
				PortType:       "poe-out",
				Mode:           "auto-on",
				VoltageSetting: "auto",
				PowerPair:      "a",
				Priority:       iptr(20),
				OutStatus:      "powered-on",
				OutVoltageV:    fptr(48.2),
				OutCurrentA:    fptr(0.15),
				OutPowerW:      fptr(7.23),
			},
		},
		PoEPSUs: []model.PoEPSU{
			{PSU: "psu1", MaxPowerW: fptr(120)},
		},
		DHCPLeases: []model.DHCPLease{
			{
				ID:           "*1",
				Address:      "192.0.2.100",
				MACAddress:   "02:00:00:00:01:01",
				HostName:     "host-static",
				Comment:      "reserved",
				Server:       "dhcp-lan",
				Status:       "bound",
				Dynamic:      bptr(false),
				Disabled:     bptr(false),
				Blocked:      bptr(false),
				ExpiresAfter: dptr(10 * time.Minute),
				LastSeen:     dptr(30 * time.Second),
			},
			{
				ID:         "*2",
				Address:    "192.0.2.101",
				MACAddress: "02:00:00:00:01:02",
				HostName:   "host-dyn",
				Server:     "dhcp-lan",
				Status:     "bound",
				Dynamic:    bptr(true),
				Disabled:   bptr(false),
				Blocked:    bptr(false),
			},
		},
		IPPools: []model.IPPool{
			{ID: "*1", Name: "pool-lan", Capacity: uptr(200), Used: uptr(50), Available: uptr(150)},
		},
		WifiRadios: []model.WifiRadio{
			{
				ID:              "*1",
				Name:            "wifi1",
				MACAddress:      "02:00:00:00:02:01",
				SSID:            "example-net",
				Band:            "5ghz-ax",
				Standard:        "ax",
				State:           "running",
				Mode:            "ap",
				Running:         bptr(true),
				Disabled:        bptr(false),
				Comment:         "main",
				FrequencyHz:     fptr(5.18e9),
				ChannelWidthHz:  fptr(80e6),
				TxPowerDBM:      fptr(20),
				RegisteredPeers: uptr(3),
				AuthorizedPeers: uptr(3),
			},
		},
		RemoteCAPs: []model.RemoteCAP{
			{
				ID:           "*1",
				Identity:     "ap-lobby",
				Address:      "192.0.2.50",
				BoardName:    "cAPGi-5HaxD2HaxD",
				Version:      "7.16.2",
				State:        "ok",
				BaseMAC:      "02:00:00:00:02:10",
				SerialNumber: "CAP0001",
				Radios:       uptr(2),
				Uptime:       dptr(48 * time.Hour),
			},
		},
		WifiClients: []model.WifiClient{
			{
				ID:           "*1",
				Interface:    "wifi1",
				SSID:         "example-net",
				MACAddress:   "02:00:00:00:03:01",
				Address:      "192.0.2.150",
				HostName:     "laptop-example",
				Band:         "5ghz-ax",
				AuthType:     "wpa2-psk",
				VLANID:       "10",
				MFP:          bptr(true),
				Authorized:   bptr(true),
				SignalDBM:    fptr(-58),
				Uptime:       dptr(2 * time.Hour),
				LastActivity: dptr(5 * time.Second),
				APTxRateBPS:  fptr(1.2e9),
				APRxRateBPS:  fptr(866e6),
				APTxBPS:      fptr(5e6),
				APRxBPS:      fptr(1e6),
				APTxBytes:    uptr(50_000_000),
				APRxBytes:    uptr(10_000_000),
				APTxPackets:  uptr(40_000),
				APRxPackets:  uptr(15_000),
			},
		},
		BridgeHosts: []model.BridgeHost{
			{
				ID:           "*1",
				Bridge:       "bridge",
				Interface:    "ether2",
				MACAddress:   "02:00:00:00:04:01",
				VID:          "1",
				Dynamic:      bptr(true),
				Local:        bptr(false),
				External:     bptr(false),
				RemoteIP:     "",
				DHCPv4IP:     "192.0.2.101",
				DHCPv4Status: "bound",
			},
		},
		ARPEntries: []model.ARPEntry{
			{
				ID:         "*1",
				Address:    "192.0.2.101",
				MACAddress: "02:00:00:00:04:01",
				Interface:  "bridge",
				Status:     "reachable",
				VRF:        "main",
				Dynamic:    bptr(true),
				DHCP:       bptr(true),
				Complete:   bptr(true),
				Published:  bptr(false),
			},
			{
				ID:         "*2",
				Address:    "192.0.2.200",
				MACAddress: "",
				Interface:  "bridge",
				Status:     "incomplete",
				VRF:        "main",
				Dynamic:    bptr(true),
				DHCP:       bptr(false),
				Complete:   bptr(false),
				Published:  bptr(false),
			},
		},
	}
}

func gatherMap(t *testing.T, reg *prometheus.Registry) map[string]*dto.MetricFamily {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather failed: %v", err)
	}
	out := make(map[string]*dto.MetricFamily, len(mfs))
	for _, mf := range mfs {
		out[mf.GetName()] = mf
	}
	return out
}

func labelValue(m *dto.Metric, name string) string {
	for _, lp := range m.GetLabel() {
		if lp.GetName() == name {
			return lp.GetValue()
		}
	}
	return ""
}

func TestPromlintAllProfiles(t *testing.T) {
	for _, profile := range []string{"full", "live", "inventory"} {
		t.Run(profile, func(t *testing.T) {
			snap := fullSnapshot(profile)
			reg := exporter.NewRegistry([]model.RouterSnapshot{snap}, false)

			mfs, err := reg.Gather()
			if err != nil {
				t.Fatalf("Gather failed: %v", err)
			}

			problems, err := promlint.NewWithMetricFamilies(mfs).Lint()
			if err != nil {
				t.Fatalf("promlint error: %v", err)
			}
			if len(problems) > 0 {
				for _, p := range problems {
					t.Errorf("promlint: %s: %s", p.Metric, p.Text)
				}
			}
		})
	}
}

func TestExactMetricNames(t *testing.T) {
	snaps := []model.RouterSnapshot{
		fullSnapshot("full"),
		{
			Router:         "router-busy",
			Labels:         map[string]string{"site": "site-a", "role": "ap"},
			Profile:        "live",
			Up:             false,
			SkippedBusy:    true,
			ScrapeDuration: 100 * time.Millisecond,
		},
	}

	reg := exporter.NewRegistry(snaps, false)
	mfs := gatherMap(t, reg)

	required := []string{
		"tikstat_disk_inodes_capacity",
		"tikstat_dhcp_pool_capacity",
		"tikstat_wifi_client_ap_tx_bytes_total",
		"tikstat_wifi_client_ap_rx_bytes_total",
		"tikstat_wifi_client_ap_tx_rate_bps",
		"tikstat_wifi_client_ap_rx_rate_bps",
		"tikstat_wifi_client_ap_tx_bps",
		"tikstat_wifi_client_ap_rx_bps",
		"tikstat_wifi_client_ap_tx_packets_total",
		"tikstat_wifi_client_ap_rx_packets_total",
		"tikstat_scrape_skipped_busy",
		"tikstat_up",
	}
	for _, name := range required {
		if _, ok := mfs[name]; !ok {
			t.Errorf("missing expected metric %q", name)
		}
	}

	// router-busy must have tikstat_scrape_skipped_busy=1 and must NOT have tikstat_up.
	upMF := mfs["tikstat_up"]
	for _, m := range upMF.GetMetric() {
		if labelValue(m, "router") == "router-busy" {
			t.Errorf("router-busy must omit tikstat_up when SkippedBusy=true")
		}
	}
	busyMF := mfs["tikstat_scrape_skipped_busy"]
	foundBusy := false
	for _, m := range busyMF.GetMetric() {
		if labelValue(m, "router") == "router-busy" {
			foundBusy = true
			if got := m.GetGauge().GetValue(); got != 1 {
				t.Errorf("router-busy tikstat_scrape_skipped_busy = %v, want 1", got)
			}
		}
	}
	if !foundBusy {
		t.Errorf("expected tikstat_scrape_skipped_busy series for router-busy")
	}
}

func TestPassivePoEOmitsPowerMetrics(t *testing.T) {
	snap := model.RouterSnapshot{
		Router:  "router-passive",
		Profile: "inventory",
		Up:      true,
		PoEPorts: []model.PoEPort{
			{
				ID:             "*1",
				Name:           "ether5",
				PortType:       "poe-out",
				Mode:           "forced-on",
				VoltageSetting: "low",
				PowerPair:      "b",
				OutStatus:      "powered-on",
				// Voltage, current, power intentionally nil.
			},
		},
	}

	reg := exporter.NewRegistry([]model.RouterSnapshot{snap}, false)
	mfs := gatherMap(t, reg)

	for _, present := range []string{"tikstat_poe_port_info", "tikstat_poe_out_status"} {
		if _, ok := mfs[present]; !ok {
			t.Errorf("expected passive PoE metric %q to be emitted", present)
		}
	}
	for _, absent := range []string{
		"tikstat_poe_out_voltage_volts",
		"tikstat_poe_out_current_amperes",
		"tikstat_poe_out_power_watts",
	} {
		if _, ok := mfs[absent]; ok {
			t.Errorf("passive PoE port must NOT emit %q", absent)
		}
	}
}

func TestDeduplicatesCollidingSeries(t *testing.T) {
	snap := model.RouterSnapshot{
		Router:  "router-dup",
		Profile: "inventory",
		Up:      true,
		DHCPLeases: []model.DHCPLease{
			{ID: "*1", Address: "192.0.2.100", MACAddress: "02:00:00:00:00:01", Server: "dhcp", Status: "bound", Dynamic: bptr(true), Disabled: bptr(false), Blocked: bptr(false)},
			{ID: "*1", Address: "192.0.2.100", MACAddress: "02:00:00:00:00:01", Server: "dhcp", Status: "bound", Dynamic: bptr(true), Disabled: bptr(false), Blocked: bptr(false)},
		},
		ARPEntries: []model.ARPEntry{
			{ID: "*1", Address: "192.0.2.100", MACAddress: "02:00:00:00:00:01", Interface: "bridge", Status: "reachable", VRF: "main", Dynamic: bptr(true), DHCP: bptr(true), Complete: bptr(true), Published: bptr(false)},
			{ID: "*2", Address: "192.0.2.100", MACAddress: "02:00:00:00:00:01", Interface: "bridge", Status: "reachable", VRF: "main", Dynamic: bptr(true), DHCP: bptr(true), Complete: bptr(true), Published: bptr(false)},
		},
		BridgeHosts: []model.BridgeHost{
			{ID: "*1", Bridge: "bridge", Interface: "ether2", MACAddress: "02:00:00:00:00:01", VID: "1", Dynamic: bptr(true), Local: bptr(false), External: bptr(false)},
			{ID: "*2", Bridge: "bridge", Interface: "ether2", MACAddress: "02:00:00:00:00:01", VID: "1", Dynamic: bptr(true), Local: bptr(false), External: bptr(false)},
		},
	}

	reg := exporter.NewRegistry([]model.RouterSnapshot{snap}, false)
	mfs := gatherMap(t, reg)
	if len(mfs["tikstat_dhcp_lease_info"].GetMetric()) != 1 {
		t.Errorf("got %d dhcp_lease_info series, want 1", len(mfs["tikstat_dhcp_lease_info"].GetMetric()))
	}
	if len(mfs["tikstat_arp_entry_info"].GetMetric()) != 1 {
		t.Errorf("got %d arp_entry_info series, want 1", len(mfs["tikstat_arp_entry_info"].GetMetric()))
	}
	if len(mfs["tikstat_bridge_host_info"].GetMetric()) != 1 {
		t.Errorf("got %d bridge_host_info series, want 1", len(mfs["tikstat_bridge_host_info"].GetMetric()))
	}
}

func TestWifiClientHelpMentionsAPPerspective(t *testing.T) {
	reg := exporter.NewRegistry([]model.RouterSnapshot{fullSnapshot("live")}, false)
	mfs := gatherMap(t, reg)

	txMetrics := []string{
		"tikstat_wifi_client_ap_tx_rate_bps",
		"tikstat_wifi_client_ap_tx_bps",
		"tikstat_wifi_client_ap_tx_bytes_total",
		"tikstat_wifi_client_ap_tx_packets_total",
	}
	for _, name := range txMetrics {
		mf, ok := mfs[name]
		if !ok {
			t.Fatalf("missing metric %q", name)
		}
		if !strings.Contains(mf.GetHelp(), "AP→client") {
			t.Errorf("%s HELP %q does not state AP→client perspective", name, mf.GetHelp())
		}
	}

	rxMetrics := []string{
		"tikstat_wifi_client_ap_rx_rate_bps",
		"tikstat_wifi_client_ap_rx_bps",
		"tikstat_wifi_client_ap_rx_bytes_total",
		"tikstat_wifi_client_ap_rx_packets_total",
	}
	for _, name := range rxMetrics {
		mf, ok := mfs[name]
		if !ok {
			t.Fatalf("missing metric %q", name)
		}
		if !strings.Contains(mf.GetHelp(), "client→AP") {
			t.Errorf("%s HELP %q does not state client→AP perspective", name, mf.GetHelp())
		}
	}
}

func TestWriteHandlerAndGoProcessFlag(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	exporter.Write(rec, req, []model.RouterSnapshot{fullSnapshot("full")}, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("Write status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "tikstat_up") {
		t.Errorf("expected tikstat_up in response body")
	}
	if strings.Contains(body, "go_goroutines") {
		t.Errorf("did not expect go_goroutines when includeGoProcess=false")
	}

	rec2 := httptest.NewRecorder()
	exporter.Write(rec2, req, []model.RouterSnapshot{fullSnapshot("full")}, true)
	if !strings.Contains(rec2.Body.String(), "go_goroutines") {
		t.Errorf("expected go_goroutines when includeGoProcess=true")
	}
}
