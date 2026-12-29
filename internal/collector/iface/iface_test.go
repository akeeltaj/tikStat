// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package iface_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/iface"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
	"github.com/akeeltaj/tikstat/internal/transport/rest"
)

type postCall struct {
	path string
	body map[string]string
}

type fakeTransport struct {
	getFn    func(path string, query url.Values) ([]byte, error)
	postFn   func(path string, body map[string]string) ([]byte, error)
	getCalls []struct {
		path  string
		query url.Values
	}
	postCalls []postCall
}

func (f *fakeTransport) Get(_ context.Context, path string, query url.Values) ([]byte, error) {
	f.getCalls = append(f.getCalls, struct {
		path  string
		query url.Values
	}{path: path, query: query})
	if f.getFn == nil {
		return nil, errors.New("unexpected GET: " + path)
	}
	return f.getFn(path, query)
}

func (f *fakeTransport) Post(_ context.Context, path string, body any) ([]byte, error) {
	m := map[string]string{}
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
	}
	f.postCalls = append(f.postCalls, postCall{path: path, body: m})
	if f.postFn == nil {
		return nil, errors.New("unexpected POST: " + path)
	}
	return f.postFn(path, m)
}

func (f *fakeTransport) Close() error { return nil }

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "iface", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func assertBool(t *testing.T, label string, got *bool, want bool) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func assertUint64(t *testing.T, label string, got *uint64, want uint64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %d", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %d, want %d", label, *got, want)
	}
}

func assertFloat64(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCountersCollector(t *testing.T) {
	c := iface.NewCounters()
	if c.Name() != "interface_counters" {
		t.Fatalf("Name() = %q, want interface_counters", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			if path != "/interface" {
				return nil, errors.New("unexpected path: " + path)
			}
			return readFixture(t, "interfaces_live.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if len(ft.getCalls) != 1 {
		t.Fatalf("len(getCalls) = %d, want 1", len(ft.getCalls))
	}
	proplist := ft.getCalls[0].query.Get(".proplist")
	wantProplist := ".id,name,running,disabled,link-downs,rx-byte,tx-byte,rx-packet,tx-packet,rx-drop,tx-drop,tx-queue-drop,rx-error,tx-error,fp-rx-byte,fp-tx-byte,fp-rx-packet,fp-tx-packet,fp-rps-drop"
	if proplist != wantProplist {
		t.Errorf(".proplist = %q, want %q", proplist, wantProplist)
	}
	for _, forbidden := range []string{"comment", "type", "default-name"} {
		for _, field := range strings.Split(proplist, ",") {
			if field == forbidden {
				t.Errorf("live .proplist must not contain %q", forbidden)
			}
		}
	}

	if len(snap.InterfaceCounters) != 2 {
		t.Fatalf("len(InterfaceCounters) = %d, want 2", len(snap.InterfaceCounters))
	}

	eth1 := snap.InterfaceCounters[0]
	if eth1.ID != "*1" || eth1.Name != "ether1-wan" {
		t.Errorf("eth1 identity = %+v", eth1)
	}
	assertBool(t, "eth1.Running", eth1.Running, true)
	assertBool(t, "eth1.Disabled", eth1.Disabled, false)
	assertUint64(t, "eth1.LinkDowns", eth1.LinkDowns, 2)
	assertUint64(t, "eth1.RxBytes", eth1.RxBytes, 1048576)
	assertUint64(t, "eth1.TxBytes", eth1.TxBytes, 524288)
	assertUint64(t, "eth1.RxPackets", eth1.RxPackets, 1200)
	assertUint64(t, "eth1.TxPackets", eth1.TxPackets, 800)
	assertUint64(t, "eth1.RxDrops", eth1.RxDrops, 3)
	assertUint64(t, "eth1.TxDrops", eth1.TxDrops, 1)
	assertUint64(t, "eth1.TxQueueDrops", eth1.TxQueueDrops, 4)
	assertUint64(t, "eth1.RxErrors", eth1.RxErrors, 0)
	assertUint64(t, "eth1.TxErrors", eth1.TxErrors, 0)
	assertUint64(t, "eth1.FPRxBytes", eth1.FPRxBytes, 900000)
	assertUint64(t, "eth1.FPTxBytes", eth1.FPTxBytes, 450000)
	assertUint64(t, "eth1.FPRxPackets", eth1.FPRxPackets, 1000)
	assertUint64(t, "eth1.FPTxPackets", eth1.FPTxPackets, 650)
	assertUint64(t, "eth1.FPRPSDrops", eth1.FPRPSDrops, 2)

	br := snap.InterfaceCounters[1]
	if br.ID != "*2" || br.Name != "bridge-lan" {
		t.Errorf("br identity = %+v", br)
	}
	if br.FPRxBytes != nil || br.FPTxBytes != nil || br.FPRxPackets != nil || br.FPTxPackets != nil || br.FPRPSDrops != nil {
		t.Errorf("expected absent Fast Path counters to be nil, got %+v", br)
	}
}

func TestCountersEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "array with empty object", data: "[{}]"},
		{name: "blank body", data: "  "},
		{name: "null body", data: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := iface.NewCounters()
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.InterfaceCounters) != 0 {
				t.Fatalf("expected 0 counters, got %d", len(snap.InterfaceCounters))
			}
		})
	}
}

func TestInventoryCollector(t *testing.T) {
	c := iface.NewInventory(false)
	if c.Name() != "interface_inventory" {
		t.Fatalf("Name() = %q, want interface_inventory", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface":
				return readFixture(t, "interfaces_inv.json"), nil
			case "/interface/ethernet":
				return readFixture(t, "ethernet.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(path string, _ map[string]string) ([]byte, error) {
			if path != "/interface/ethernet/monitor" {
				return nil, errors.New("unexpected POST: " + path)
			}
			return readFixture(t, "ethernet_monitor.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	// Verify exact .proplist on /interface and /interface/ethernet (without extended counters).
	if len(ft.getCalls) != 2 {
		t.Fatalf("len(getCalls) = %d, want 2", len(ft.getCalls))
	}
	wantIfaceProp := ".id,name,default-name,type,mac-address,mtu,actual-mtu,l2mtu,max-l2mtu,slave,dynamic,inactive,power-limited,vrf,comment"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantIfaceProp {
		t.Errorf("/interface .proplist = %q, want %q", got, wantIfaceProp)
	}
	wantEthProp := ".id,name,default-name,switch,loop-protect-status"
	if got := ft.getCalls[1].query.Get(".proplist"); got != wantEthProp {
		t.Errorf("/interface/ethernet .proplist = %q, want %q", got, wantEthProp)
	}

	// Verify batched monitor POST.
	if len(ft.postCalls) != 1 {
		t.Fatalf("len(postCalls) = %d, want 1", len(ft.postCalls))
	}
	pc := ft.postCalls[0]
	if pc.path != "/interface/ethernet/monitor" {
		t.Errorf("post path = %q", pc.path)
	}
	if pc.body["numbers"] != "*1,*2,*3" || pc.body["once"] != "" {
		t.Errorf("post body = %+v", pc.body)
	}
	wantMonProp := "name,status,auto-negotiation,rate,full-duplex,tx-flow-control,rx-flow-control,fec,combo-state,sfp-module-present,sfp-rx-loss,sfp-tx-fault,sfp-type,sfp-vendor-name,sfp-vendor-part-number,sfp-vendor-serial,sfp-wavelength,sfp-temperature,sfp-supply-voltage,sfp-tx-bias-current,sfp-tx-power,sfp-rx-power,eeprom-checksum"
	if pc.body[".proplist"] != wantMonProp {
		t.Errorf("monitor .proplist = %q, want %q", pc.body[".proplist"], wantMonProp)
	}

	// Interfaces metadata.
	if len(snap.Interfaces) != 3 {
		t.Fatalf("len(Interfaces) = %d, want 3", len(snap.Interfaces))
	}
	if snap.Interfaces[0].MACAddress != "02:00:00:00:01:01" || snap.Interfaces[0].DefaultName != "ether1" || snap.Interfaces[0].Comment != "WAN uplink" {
		t.Errorf("iface[0] = %+v", snap.Interfaces[0])
	}
	assertUint64(t, "iface[0].MTU", snap.Interfaces[0].MTU, 1500)
	assertUint64(t, "iface[0].ActualMTU", snap.Interfaces[0].ActualMTU, 1500)
	assertUint64(t, "iface[0].L2MTU", snap.Interfaces[0].L2MTU, 1598)
	assertUint64(t, "iface[0].MaxL2MTU", snap.Interfaces[0].MaxL2MTU, 9214)
	assertBool(t, "iface[0].PowerLimited", snap.Interfaces[0].PowerLimited, false)
	assertBool(t, "iface[1].Slave", snap.Interfaces[1].Slave, true)
	assertBool(t, "iface[2].Inactive", snap.Interfaces[2].Inactive, true)

	// Ethernet monitors.
	if len(snap.EthernetMonitors) != 3 {
		t.Fatalf("len(EthernetMonitors) = %d, want 3", len(snap.EthernetMonitors))
	}

	m0 := snap.EthernetMonitors[0]
	if m0.ID != "*1" || m0.Name != "ether1-wan" || m0.Status != "link-ok" || m0.ComboState != "copper" {
		t.Errorf("mon[0] = %+v", m0)
	}
	assertFloat64(t, "mon[0].SpeedBPS", m0.SpeedBPS, 2.5e9)
	assertBool(t, "mon[0].FullDuplex", m0.FullDuplex, true)
	assertBool(t, "mon[0].TxFlowControl", m0.TxFlowControl, true)
	assertBool(t, "mon[0].RxFlowControl", m0.RxFlowControl, false)
	if m0.SFP != nil {
		t.Errorf("mon[0].SFP must be nil when sfp-module-present=false, got %+v", m0.SFP)
	}

	m1 := snap.EthernetMonitors[1]
	if m1.ID != "*2" || m1.FEC != "fec91" {
		t.Errorf("mon[1] = %+v", m1)
	}
	assertFloat64(t, "mon[1].SpeedBPS", m1.SpeedBPS, 10e9)
	if m1.SFP == nil {
		t.Fatalf("mon[1].SFP is nil, want populated SFP DOM")
	}
	assertBool(t, "sfp.ModulePresent", m1.SFP.ModulePresent, true)
	assertBool(t, "sfp.RxLoss", m1.SFP.RxLoss, false)
	assertBool(t, "sfp.TxFault", m1.SFP.TxFault, false)
	if m1.SFP.VendorName != "EXAMPLE-OPTICS" || m1.SFP.PartNumber != "EX-SFP-10G-SR" || m1.SFP.Serial != "EX000001" || m1.SFP.EEPROMChecksum != "good" || m1.SFP.Wavelength != "850" {
		t.Errorf("sfp metadata = %+v", m1.SFP)
	}
	assertFloat64(t, "sfp.TemperatureC", m1.SFP.TemperatureC, 41.5)
	assertFloat64(t, "sfp.SupplyVoltageV", m1.SFP.SupplyVoltageV, 3.28)
	// 12.5 mA -> 0.0125 A.
	assertFloat64(t, "sfp.TxBiasCurrentA", m1.SFP.TxBiasCurrentA, 0.0125)
	assertFloat64(t, "sfp.TxPowerDBM", m1.SFP.TxPowerDBM, -2.4)
	assertFloat64(t, "sfp.RxPowerDBM", m1.SFP.RxPowerDBM, -3.1)

	m2 := snap.EthernetMonitors[2]
	if m2.ID != "*3" || m2.Status != "no-link" {
		t.Errorf("mon[2] = %+v", m2)
	}
	if m2.SpeedBPS != nil {
		t.Errorf("mon[2].SpeedBPS should be nil for unknown rate, got %v", *m2.SpeedBPS)
	}
	if m2.SFP != nil {
		t.Errorf("mon[2].SFP should be nil, got %+v", m2.SFP)
	}

	if len(snap.EthernetExtStats) != 0 {
		t.Errorf("expected 0 EthernetExtStats when extendedStats=false, got %d", len(snap.EthernetExtStats))
	}
}

func TestInventoryExtendedStats(t *testing.T) {
	c := iface.NewInventory(true)
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface":
				return readFixture(t, "interfaces_inv.json"), nil
			case "/interface/ethernet":
				return readFixture(t, "ethernet.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(_ string, _ map[string]string) ([]byte, error) {
			return readFixture(t, "ethernet_monitor.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	ethProp := ft.getCalls[1].query.Get(".proplist")
	for _, want := range []string{"rx-fcs-error", "tx-underrun", "rs-fec-corrected", "rs-fec-uncorrected"} {
		if !strings.Contains(ethProp, want) {
			t.Errorf("extended .proplist missing %q: %q", want, ethProp)
		}
	}

	if len(snap.EthernetExtStats) != 1 {
		t.Fatalf("len(EthernetExtStats) = %d, want 1 (only rows returning counters)", len(snap.EthernetExtStats))
	}
	st := snap.EthernetExtStats[0]
	if st.ID != "*1" || st.Name != "ether1-wan" {
		t.Errorf("ext stats identity = %+v", st)
	}
	assertUint64(t, "RxFCSErrors", st.RxFCSErrors, 1)
	assertUint64(t, "RxAlignErrors", st.RxAlignErrors, 2)
	assertUint64(t, "RxFragments", st.RxFragments, 3)
	assertUint64(t, "RxOverflows", st.RxOverflows, 4)
	assertUint64(t, "RxPauses", st.RxPauses, 5)
	assertUint64(t, "RxBroadcast", st.RxBroadcast, 60)
	assertUint64(t, "RxMulticast", st.RxMulticast, 70)
	assertUint64(t, "RxUnicast", st.RxUnicast, 800)
	assertUint64(t, "TxPauses", st.TxPauses, 6)
	assertUint64(t, "TxBroadcast", st.TxBroadcast, 20)
	assertUint64(t, "TxMulticast", st.TxMulticast, 30)
	assertUint64(t, "TxUnicast", st.TxUnicast, 900)
	assertUint64(t, "TxCollisions", st.TxCollisions, 7)
	assertUint64(t, "TxLateCollisions", st.TxLateCollisions, 8)
	assertUint64(t, "TxUnderruns", st.TxUnderruns, 9)
	assertUint64(t, "RSFECCorrected", st.RSFECCorrected, 10)
	assertUint64(t, "RSFECUncorrected", st.RSFECUncorrected, 11)
}

func TestInventorySkipsUnsupportedEthernet(t *testing.T) {
	c := iface.NewInventory(true)
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface":
				return readFixture(t, "interfaces_inv.json"), nil
			case "/interface/ethernet":
				return nil, transport.ErrNotSupported
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "router-chr"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v, want nil on ErrNotSupported", err)
	}
	if len(snap.Interfaces) != 3 {
		t.Fatalf("len(Interfaces) = %d, want 3", len(snap.Interfaces))
	}
	if len(snap.EthernetMonitors) != 0 || len(snap.EthernetExtStats) != 0 {
		t.Errorf("expected no ethernet data, got mons=%d ext=%d", len(snap.EthernetMonitors), len(snap.EthernetExtStats))
	}
	if len(ft.postCalls) != 0 {
		t.Errorf("expected no monitor POSTs when ethernet unsupported, got %d", len(ft.postCalls))
	}
}

func TestInventoryMonitorChurnFallback(t *testing.T) {
	c := iface.NewInventory(false)
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface":
				return readFixture(t, "interfaces_inv.json"), nil
			case "/interface/ethernet":
				return readFixture(t, "ethernet.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(_ string, body map[string]string) ([]byte, error) {
			switch body["numbers"] {
			case "*1,*2,*3":
				return nil, rest.ErrNoSuchItem
			case "*1":
				return []byte(`[{"name":"ether1-wan","status":"link-ok","rate":"1Gbps"}]`), nil
			case "*2":
				return nil, rest.ErrNoSuchItem
			case "*3":
				return []byte(`{"name":"sfp-sfpplus2","status":"no-link","rate":"unknown"}`), nil
			default:
				return nil, errors.New("unexpected numbers: " + body["numbers"])
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(snap.EthernetMonitors) != 2 {
		t.Fatalf("len(EthernetMonitors) = %d, want 2 (skipping vanished *2)", len(snap.EthernetMonitors))
	}
	if snap.EthernetMonitors[0].ID != "*1" || snap.EthernetMonitors[1].ID != "*3" {
		t.Errorf("unexpected monitors: %+v", snap.EthernetMonitors)
	}
}

func TestInventoryEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "array with empty object", data: "[{}]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := iface.NewInventory(true)
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.Interfaces) != 0 || len(snap.EthernetMonitors) != 0 || len(snap.EthernetExtStats) != 0 {
				t.Fatalf("expected empty snapshot, got ifaces=%d mons=%d ext=%d",
					len(snap.Interfaces), len(snap.EthernetMonitors), len(snap.EthernetExtStats))
			}
			if len(ft.postCalls) != 0 {
				t.Fatalf("expected 0 monitor POSTs, got %d", len(ft.postCalls))
			}
		})
	}
}
