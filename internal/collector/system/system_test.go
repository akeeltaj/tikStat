// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package system_test

import (
	"context"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/collector"
	"github.com/akeeltaj/tikstat/internal/collector/system"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
)

type recordedCall struct {
	path  string
	query url.Values
}

type fakeTransport struct {
	responses map[string][]byte
	errs      map[string]error
	calls     []recordedCall
}

func (f *fakeTransport) Get(_ context.Context, path string, query url.Values) ([]byte, error) {
	f.calls = append(f.calls, recordedCall{path: path, query: query})
	if err, ok := f.errs[path]; ok {
		return nil, err
	}
	data, ok := f.responses[path]
	if !ok {
		return nil, errors.New("unexpected path: " + path)
	}
	return data, nil
}

func (f *fakeTransport) Post(_ context.Context, path string, _ any) ([]byte, error) {
	return nil, errors.New("unexpected POST: " + path)
}

func (f *fakeTransport) Close() error { return nil }

func (f *fakeTransport) queryFor(path string) (url.Values, bool) {
	for _, c := range f.calls {
		if c.path == path {
			return c.query, true
		}
	}
	return nil, false
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "system", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func assertFloatClose(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if math.Abs(*got-want) > 1e-9 {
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

func TestCollectSystemFull(t *testing.T) {
	c := system.New()
	if c.Name() != "system" {
		t.Fatalf("Name() = %q, want %q", c.Name(), "system")
	}

	reg := collector.NewRegistry()
	reg.Register(c)
	gotCol, ok := reg.Get("system")
	if !ok || gotCol.Name() != "system" {
		t.Fatalf("registry lookup failed: ok=%v col=%v", ok, gotCol)
	}

	ft := &fakeTransport{
		responses: map[string][]byte{
			"/system/resource":     readFixture(t, "resource.json"),
			"/system/resource/cpu": readFixture(t, "cpu.json"),
			"/system/identity":     readFixture(t, "identity.json"),
			"/system/routerboard":  readFixture(t, "routerboard.json"),
			"/ip/cloud":            readFixture(t, "cloud.json"),
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if snap.System == nil {
		t.Fatal("snap.System is nil")
	}
	sys := snap.System

	if sys.Identity != "router-edge.example.com" {
		t.Errorf("Identity = %q, want router-edge.example.com", sys.Identity)
	}
	if sys.Version != "7.18.2 (stable)" {
		t.Errorf("Version = %q, want 7.18.2 (stable)", sys.Version)
	}
	if sys.BuildTime != "2026-01-15 10:20:30" {
		t.Errorf("BuildTime = %q", sys.BuildTime)
	}
	if sys.Architecture != "arm64" {
		t.Errorf("Architecture = %q", sys.Architecture)
	}
	if sys.BoardName != "RB5009UG+S+IN" {
		t.Errorf("BoardName = %q", sys.BoardName)
	}
	if sys.Platform != "MikroTik" {
		t.Errorf("Platform = %q", sys.Platform)
	}
	if sys.CPU != "ARM64" {
		t.Errorf("CPU = %q", sys.CPU)
	}
	if sys.Model != "RB5009UG+S+IN" || sys.Revision != "r2" || sys.SerialNumber != "EXAMPLE00001" {
		t.Errorf("routerboard fields mismatch: %+v", sys)
	}
	if sys.FirmwareType != "70x0" || sys.MinimumFirmware != "7.10" || sys.CurrentFirmware != "7.18.2" || sys.UpgradeFirmware != "7.18.2" {
		t.Errorf("firmware fields mismatch: %+v", sys)
	}

	wantUptime := 17*24*time.Hour + 4*time.Hour + 5*time.Minute + 6*time.Second
	if sys.Uptime == nil || *sys.Uptime != wantUptime {
		t.Errorf("Uptime = %v, want %v", sys.Uptime, wantUptime)
	}
	assertFloatClose(t, "CPULoadRatio", sys.CPULoadRatio, 0.12)
	assertUint64(t, "CPUCount", sys.CPUCount, 4)
	assertFloatClose(t, "CPUFreqHz", sys.CPUFreqHz, 2000e6)
	assertUint64(t, "MemoryFreeBytes", sys.MemoryFreeBytes, 805306368)
	assertUint64(t, "MemoryTotalBytes", sys.MemoryTotalBytes, 1073741824)
	assertUint64(t, "HDDFreeBytes", sys.HDDFreeBytes, 100663296)
	assertUint64(t, "HDDTotalBytes", sys.HDDTotalBytes, 134217728)
	assertFloatClose(t, "BadBlocksRatio", sys.BadBlocksRatio, 0.005)
	assertUint64(t, "SectorWritesSinceReboot", sys.SectorWritesSinceReboot, 456)
	assertUint64(t, "SectorWritesTotal", sys.SectorWritesTotal, 123456)

	if len(sys.CPUCores) != 2 {
		t.Fatalf("len(CPUCores) = %d, want 2", len(sys.CPUCores))
	}
	if sys.CPUCores[0].ID != "*0" || sys.CPUCores[0].CPU != "cpu0" {
		t.Errorf("CPUCores[0] id/cpu = %+v", sys.CPUCores[0])
	}
	assertFloatClose(t, "cpu0.LoadRatio", sys.CPUCores[0].LoadRatio, 0.15)
	assertFloatClose(t, "cpu0.IRQRatio", sys.CPUCores[0].IRQRatio, 0.03)
	assertFloatClose(t, "cpu0.DiskRatio", sys.CPUCores[0].DiskRatio, 0.01)
	assertFloatClose(t, "cpu1.LoadRatio", sys.CPUCores[1].LoadRatio, 0.09)
	assertFloatClose(t, "cpu1.IRQRatio", sys.CPUCores[1].IRQRatio, 0.01)
	assertFloatClose(t, "cpu1.DiskRatio", sys.CPUCores[1].DiskRatio, 0.0)

	if sys.Cloud == nil {
		t.Fatal("sys.Cloud is nil")
	}
	if sys.Cloud.DDNSEnabled != "true" ||
		sys.Cloud.PublicAddress != "203.0.113.10" ||
		sys.Cloud.PublicAddressIPv6 != "2001:db8::10" ||
		sys.Cloud.DNSName != "router-edge.example.com" ||
		sys.Cloud.Status != "updated" {
		t.Errorf("Cloud mismatch: %+v", sys.Cloud)
	}

	// Verify /ip/cloud .proplist strictly excludes private key fields.
	cloudQuery, ok := ft.queryFor("/ip/cloud")
	if !ok {
		t.Fatal("missing call to /ip/cloud")
	}
	wantCloudProplist := "ddns-enabled,public-address,public-address-ipv6,dns-name,status,warning"
	if got := cloudQuery.Get(".proplist"); got != wantCloudProplist {
		t.Errorf("/ip/cloud .proplist = %q, want %q", got, wantCloudProplist)
	}
	for _, forbidden := range []string{"vpn-private-key", "vpn-peer-private-key", "vpn-wireguard-client-config"} {
		if strings.Contains(cloudQuery.Get(".proplist"), forbidden) {
			t.Errorf("/ip/cloud .proplist must not contain %q", forbidden)
		}
	}

	// Verify exact .proplist on remaining endpoints.
	wantProplists := map[string]string{
		"/system/resource":     "uptime,version,build-time,free-memory,total-memory,cpu,cpu-count,cpu-frequency,cpu-load,free-hdd-space,total-hdd-space,write-sect-since-reboot,write-sect-total,bad-blocks,architecture-name,board-name,platform",
		"/system/resource/cpu": ".id,cpu,load,irq,disk",
		"/system/identity":     "name",
		"/system/routerboard":  "routerboard,board-name,model,revision,serial-number,firmware-type,minimum-firmware,current-firmware,upgrade-firmware",
	}
	for path, want := range wantProplists {
		q, ok := ft.queryFor(path)
		if !ok {
			t.Errorf("missing call to %s", path)
			continue
		}
		if got := q.Get(".proplist"); got != want {
			t.Errorf("%s .proplist = %q, want %q", path, got, want)
		}
	}
}

func TestCollectSystemSkipsUnsupportedOptionalEndpoints(t *testing.T) {
	c := system.New()
	ft := &fakeTransport{
		responses: map[string][]byte{
			"/system/resource":     readFixture(t, "resource.json"),
			"/system/resource/cpu": []byte("[]"),
			"/system/identity":     readFixture(t, "identity.json"),
		},
		errs: map[string]error{
			"/system/routerboard": transport.ErrNotSupported,
			"/ip/cloud":           transport.ErrNotSupported,
		},
	}

	snap := &model.RouterSnapshot{Router: "chr-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() unexpected error = %v", err)
	}
	if snap.System == nil {
		t.Fatal("snap.System is nil")
	}
	if snap.System.Cloud != nil {
		t.Errorf("expected nil Cloud when unsupported, got %+v", snap.System.Cloud)
	}
	if snap.System.SerialNumber != "" {
		t.Errorf("expected empty SerialNumber when routerboard unsupported, got %q", snap.System.SerialNumber)
	}
	if len(snap.System.CPUCores) != 0 {
		t.Errorf("expected 0 CPUCores for empty [], got %d", len(snap.System.CPUCores))
	}
}

func TestCollectSystemEmptyCloudObject(t *testing.T) {
	c := system.New()
	ft := &fakeTransport{
		responses: map[string][]byte{
			"/system/resource":     readFixture(t, "resource.json"),
			"/system/resource/cpu": []byte("[]"),
			"/system/identity":     readFixture(t, "identity.json"),
			"/system/routerboard":  []byte("{}"),
			"/ip/cloud":            []byte("{}"),
		},
	}

	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if snap.System.Cloud != nil {
		t.Errorf("expected nil Cloud for empty {}, got %+v", snap.System.Cloud)
	}
}

func TestCollectSystemPropagatesRequiredErrors(t *testing.T) {
	for _, failPath := range []string{"/system/resource", "/system/resource/cpu", "/system/identity"} {
		t.Run(failPath, func(t *testing.T) {
			c := system.New()
			ft := &fakeTransport{
				responses: map[string][]byte{
					"/system/resource":     readFixture(t, "resource.json"),
					"/system/resource/cpu": readFixture(t, "cpu.json"),
					"/system/identity":     readFixture(t, "identity.json"),
					"/system/routerboard":  readFixture(t, "routerboard.json"),
					"/ip/cloud":            readFixture(t, "cloud.json"),
				},
				errs: map[string]error{
					failPath: transport.ErrUnauthorized,
				},
			}
			snap := &model.RouterSnapshot{Router: "router-edge"}
			err := c.Collect(context.Background(), ft, snap)
			if !errors.Is(err, transport.ErrUnauthorized) {
				t.Fatalf("expected ErrUnauthorized for %s, got %v", failPath, err)
			}
		})
	}
}
