// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package wifi_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector/wifi"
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
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "wifi", name))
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
	if math.Abs(*got-want) > 1e-6 {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func assertDuration(t *testing.T, label string, got *time.Duration, want time.Duration) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCollectWifiRadiosAndRemoteCAP(t *testing.T) {
	c := wifi.NewRadios()
	if c.Name() != "wifi_radios" {
		t.Fatalf("Name() = %q, want wifi_radios", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface/wifi":
				return readFixture(t, "interfaces.json"), nil
			case "/interface/wifi/capsman/remote-cap":
				return readFixture(t, "remote_cap.json"), nil
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(path string, _ map[string]string) ([]byte, error) {
			if path != "/interface/wifi/monitor" {
				return nil, errors.New("unexpected POST: " + path)
			}
			return readFixture(t, "monitor.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "ap-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	wantWifiProp := ".id,name,master-interface,mac-address,configuration.ssid,configuration.mode,channel.band,channel.frequency,channel.width,running,disabled,dynamic,comment"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantWifiProp {
		t.Errorf("/interface/wifi .proplist = %q, want %q", got, wantWifiProp)
	}
	wantCapProp := ".id,identity,address,board-name,version,state,base-mac,radios,serial-number,uptime"
	if got := ft.getCalls[1].query.Get(".proplist"); got != wantCapProp {
		t.Errorf("remote-cap .proplist = %q, want %q", got, wantCapProp)
	}

	// Only running interface *1 should be monitored; disabled *2 skipped.
	if len(ft.postCalls) != 1 {
		t.Fatalf("len(postCalls) = %d, want 1", len(ft.postCalls))
	}
	wantMonProp := "state,channel,ap-address,registered-peers,authorized-peers,tx-power,hw-protection-mode,afc-status"
	if ft.postCalls[0].body["numbers"] != "*1" || ft.postCalls[0].body["once"] != "" {
		t.Errorf("monitor body = %+v", ft.postCalls[0].body)
	}
	if got := ft.postCalls[0].body[".proplist"]; got != wantMonProp {
		t.Errorf("monitor .proplist = %q, want %q", got, wantMonProp)
	}

	if len(snap.WifiRadios) != 2 {
		t.Fatalf("len(WifiRadios) = %d, want 2", len(snap.WifiRadios))
	}
	r0 := snap.WifiRadios[0]
	if r0.ID != "*1" || r0.Name != "wifi1" || r0.MACAddress != "02:00:00:10:00:01" || r0.SSID != "corp-example" || r0.Mode != "ap" || r0.Band != "5ghz-ax" || r0.Standard != "ax" || r0.State != "running" || r0.APAddress != "02:00:00:10:00:01" || r0.HWProtectionMode != "rts-cts" || r0.AFCStatus != "not-applicable" {
		t.Errorf("r0 = %+v", r0)
	}
	assertFloat64(t, "r0.FrequencyHz", r0.FrequencyHz, 5180e6)
	assertFloat64(t, "r0.ChannelWidthHz", r0.ChannelWidthHz, 80e6)
	assertFloat64(t, "r0.TxPowerDBM", r0.TxPowerDBM, 20)
	assertUint64(t, "r0.RegisteredPeers", r0.RegisteredPeers, 4)
	assertUint64(t, "r0.AuthorizedPeers", r0.AuthorizedPeers, 3)

	r1 := snap.WifiRadios[1]
	if r1.ID != "*2" || r1.MasterInterface != "wifi1" {
		t.Errorf("r1 = %+v", r1)
	}
	assertBool(t, "r1.Running", r1.Running, false)
	assertBool(t, "r1.Disabled", r1.Disabled, true)
	assertBool(t, "r1.Dynamic", r1.Dynamic, true)
	assertFloat64(t, "r1.FrequencyHz fallback", r1.FrequencyHz, 5500e6)
	assertFloat64(t, "r1.ChannelWidthHz fallback", r1.ChannelWidthHz, 80e6)

	if len(snap.RemoteCAPs) != 1 {
		t.Fatalf("len(RemoteCAPs) = %d, want 1", len(snap.RemoteCAPs))
	}
	cap0 := snap.RemoteCAPs[0]
	if cap0.ID != "*1" || cap0.Identity != "ap-floor1.example.com" || cap0.Address != "192.0.2.51" || cap0.BaseMAC != "02:00:00:20:00:01" || cap0.BoardName != "cAP ax" || cap0.Version != "7.16.2" || cap0.State != "running" || cap0.SerialNumber != "SYN0000001" {
		t.Errorf("cap0 = %+v", cap0)
	}
	assertUint64(t, "cap0.Radios", cap0.Radios, 2)
	assertDuration(t, "cap0.Uptime", cap0.Uptime, 3*24*time.Hour+4*time.Hour+5*time.Minute+6*time.Second)
}

func TestCollectWifiRadiosChurnFallbackAndSkipsMissingRemoteCAP(t *testing.T) {
	c := wifi.NewRadios()
	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			switch path {
			case "/interface/wifi":
				return []byte(`[
					{".id":"*1","name":"wifi1","configuration.mode":"ap","running":"true","disabled":"false"},
					{".id":"*2","name":"wifi2","configuration.mode":"ap","running":"true","disabled":"false"}
				]`), nil
			case "/interface/wifi/capsman/remote-cap":
				return nil, transport.ErrNotSupported
			default:
				return nil, errors.New("unexpected GET: " + path)
			}
		},
		postFn: func(_ string, body map[string]string) ([]byte, error) {
			switch body["numbers"] {
			case "*1,*2":
				return nil, rest.ErrNoSuchItem
			case "*1":
				// Strictly match wifiMonitorProplist (no .id or name returned).
				return []byte(`[{"state":"running","channel":"2412/ax/Ce","tx-power":"17","registered-peers":"5","authorized-peers":"4"}]`), nil
			case "*2":
				return nil, rest.ErrNoSuchItem
			default:
				return nil, errors.New("unexpected numbers: " + body["numbers"])
			}
		},
	}

	snap := &model.RouterSnapshot{Router: "ap-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(ft.postCalls) != 3 {
		t.Fatalf("len(postCalls) = %d, want 3", len(ft.postCalls))
	}

	// Surviving radio (*1) must receive monitor fields correlated directly to its queried .id.
	r0 := snap.WifiRadios[0]
	if r0.State != "running" {
		t.Errorf("r0.State = %q, want running", r0.State)
	}
	assertFloat64(t, "r0.FrequencyHz", r0.FrequencyHz, 2412e6)
	assertFloat64(t, "r0.ChannelWidthHz", r0.ChannelWidthHz, 40e6)
	if r0.Standard != "ax" {
		t.Errorf("r0.Standard = %q, want ax", r0.Standard)
	}
	assertFloat64(t, "r0.TxPowerDBM", r0.TxPowerDBM, 17)
	assertUint64(t, "r0.RegisteredPeers", r0.RegisteredPeers, 5)
	assertUint64(t, "r0.AuthorizedPeers", r0.AuthorizedPeers, 4)

	// Vanished radio (*2) retains config fields without monitor fields.
	r1 := snap.WifiRadios[1]
	if r1.ID != "*2" || r1.Name != "wifi2" || r1.Mode != "ap" {
		t.Errorf("r1 config fields = %+v", r1)
	}
	assertBool(t, "r1.Running", r1.Running, true)
	assertBool(t, "r1.Disabled", r1.Disabled, false)
	if r1.State != "" || r1.Standard != "" || r1.FrequencyHz != nil || r1.ChannelWidthHz != nil || r1.TxPowerDBM != nil || r1.RegisteredPeers != nil || r1.AuthorizedPeers != nil {
		t.Errorf("vanished r1 must not have monitor fields populated, got %+v", r1)
	}

	if len(snap.RemoteCAPs) != 0 {
		t.Errorf("expected 0 RemoteCAPs when unsupported, got %d", len(snap.RemoteCAPs))
	}
}

func TestCollectWifiRadiosPropagatesNotSupported(t *testing.T) {
	c := wifi.NewRadios()
	ft := &fakeTransport{
		getFn: func(_ string, _ url.Values) ([]byte, error) {
			return nil, transport.ErrNotSupported
		},
	}
	if err := c.Collect(context.Background(), ft, &model.RouterSnapshot{}); !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestCollectWifiClientsAPPerspective(t *testing.T) {
	c := wifi.NewClients()
	if c.Name() != "wifi_clients" {
		t.Fatalf("Name() = %q, want wifi_clients", c.Name())
	}

	ft := &fakeTransport{
		getFn: func(path string, _ url.Values) ([]byte, error) {
			if path != "/interface/wifi/registration-table" {
				return nil, errors.New("unexpected GET: " + path)
			}
			return readFixture(t, "registration_table.json"), nil
		},
	}

	snap := &model.RouterSnapshot{Router: "ap-core"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	wantProp := ".id,interface,ssid,mac-address,dhcp-address,dhcp-hostname,uptime,last-activity,signal,auth-type,mfp,band,tx-rate,rx-rate,packets,bytes,tx-bits-per-second,rx-bits-per-second,vlan-id,authorized"
	if got := ft.getCalls[0].query.Get(".proplist"); got != wantProp {
		t.Errorf("registration-table .proplist = %q, want %q", got, wantProp)
	}

	if len(snap.WifiClients) != 1 {
		t.Fatalf("len(WifiClients) = %d, want 1", len(snap.WifiClients))
	}
	cl := snap.WifiClients[0]
	if cl.ID != "*1" || cl.Interface != "wifi1" || cl.SSID != "corp-example" || cl.MACAddress != "02:00:00:30:00:AA" || cl.Address != "192.0.2.150" || cl.HostName != "laptop-1" || cl.Band != "5ghz-ax" || cl.AuthType != "wpa3-psk" || cl.VLANID != "10" {
		t.Errorf("cl = %+v", cl)
	}
	assertBool(t, "cl.MFP", cl.MFP, true)
	assertBool(t, "cl.Authorized", cl.Authorized, true)
	assertFloat64(t, "cl.SignalDBM", cl.SignalDBM, -58)
	assertDuration(t, "cl.Uptime", cl.Uptime, time.Hour+2*time.Minute+3*time.Second)
	assertDuration(t, "cl.LastActivity", cl.LastActivity, 500*time.Millisecond)
	assertFloat64(t, "cl.APTxRateBPS", cl.APTxRateBPS, 1200900000)
	assertFloat64(t, "cl.APRxRateBPS", cl.APRxRateBPS, 866700000)
	assertFloat64(t, "cl.APTxBPS", cl.APTxBPS, 4200000)
	assertFloat64(t, "cl.APRxBPS", cl.APRxBPS, 1800000)
	// AP perspective: "1200,3400" -> APTxBytes=1200, APRxBytes=3400; "10,30" -> APTxPackets=10, APRxPackets=30.
	assertUint64(t, "cl.APTxBytes", cl.APTxBytes, 1200)
	assertUint64(t, "cl.APRxBytes", cl.APRxBytes, 3400)
	assertUint64(t, "cl.APTxPackets", cl.APTxPackets, 10)
	assertUint64(t, "cl.APRxPackets", cl.APRxPackets, 30)
}

func TestCollectWifiClientsPropagatesNotSupported(t *testing.T) {
	c := wifi.NewClients()
	ft := &fakeTransport{
		getFn: func(_ string, _ url.Values) ([]byte, error) {
			return nil, transport.ErrNotSupported
		},
	}
	if err := c.Collect(context.Background(), ft, &model.RouterSnapshot{}); !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}

func TestCollectWifiEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "empty object row", data: "[{}]"},
		{name: "null", data: "null"},
		{name: "blank", data: "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{
				getFn: func(_ string, _ url.Values) ([]byte, error) {
					return []byte(tc.data), nil
				},
			}
			snap := &model.RouterSnapshot{Router: "ap-core"}
			if err := wifi.NewRadios().Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Radios.Collect() error = %v", err)
			}
			if err := wifi.NewClients().Collect(context.Background(), ft, snap); err != nil {
				t.Fatalf("Clients.Collect() error = %v", err)
			}
			if len(snap.WifiRadios) != 0 || len(snap.RemoteCAPs) != 0 || len(snap.WifiClients) != 0 {
				t.Fatalf("expected empty wifi snapshot, got radios=%d caps=%d clients=%d", len(snap.WifiRadios), len(snap.RemoteCAPs), len(snap.WifiClients))
			}
		})
	}
}
