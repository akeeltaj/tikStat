// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package disk_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/akeeltaj/tikstat/internal/collector/disk"
	"github.com/akeeltaj/tikstat/internal/model"
	"github.com/akeeltaj/tikstat/internal/transport"
)

type fakeTransport struct {
	data      []byte
	err       error
	lastPath  string
	lastQuery url.Values
}

func (f *fakeTransport) Get(_ context.Context, path string, query url.Values) ([]byte, error) {
	f.lastPath = path
	f.lastQuery = query
	return f.data, f.err
}

func (f *fakeTransport) Post(_ context.Context, path string, _ any) ([]byte, error) {
	return nil, errors.New("unexpected POST: " + path)
}

func (f *fakeTransport) Close() error { return nil }

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "disk", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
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

func assertBool(t *testing.T, label string, got *bool, want bool) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s: got %v, want %v", label, *got, want)
	}
}

func TestCollectDisks(t *testing.T) {
	c := disk.New()
	if c.Name() != "disk" {
		t.Fatalf("Name() = %q, want %q", c.Name(), "disk")
	}

	ft := &fakeTransport{data: readFixture(t, "disks.json")}
	snap := &model.RouterSnapshot{Router: "router-edge"}
	if err := c.Collect(context.Background(), ft, snap); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if ft.lastPath != "/disk" {
		t.Errorf("path = %q, want /disk", ft.lastPath)
	}
	wantProplist := ".id,slot,slot-default,mount-point,model,interface,type,fs,fs-label,size,free,total-inodes,free-inodes,mounted,disabled,parent,state,errors"
	if got := ft.lastQuery.Get(".proplist"); got != wantProplist {
		t.Errorf(".proplist = %q, want %q", got, wantProplist)
	}

	if len(snap.Disks) != 3 {
		t.Fatalf("len(Disks) = %d, want 3", len(snap.Disks))
	}

	// Mounted ext4 USB disk.
	usb1 := snap.Disks[0]
	if usb1.ID != "*1" || usb1.Slot != "usb1" || usb1.MountPoint != "usb1" || usb1.FS != "ext4" || usb1.FSLabel != "DATA" || usb1.State != "ready" {
		t.Errorf("usb1 metadata = %+v", usb1)
	}
	assertBool(t, "usb1.Mounted", usb1.Mounted, true)
	assertBool(t, "usb1.Disabled", usb1.Disabled, false)
	assertUint64(t, "usb1.SizeBytes", usb1.SizeBytes, 32000000000)
	assertUint64(t, "usb1.FreeBytes", usb1.FreeBytes, 24000000000)
	assertUint64(t, "usb1.UsedBytes", usb1.UsedBytes, 8000000000)
	assertUint64(t, "usb1.InodesCapacity", usb1.InodesCapacity, 1953792)
	assertUint64(t, "usb1.InodesFree", usb1.InodesFree, 1950000)

	// Unmounted media with empty string numeric fields.
	usb2 := snap.Disks[1]
	if usb2.ID != "*2" || usb2.Slot != "usb2" || usb2.State != "no media" {
		t.Errorf("usb2 metadata = %+v", usb2)
	}
	assertBool(t, "usb2.Mounted", usb2.Mounted, false)
	if usb2.SizeBytes != nil || usb2.FreeBytes != nil || usb2.UsedBytes != nil || usb2.InodesCapacity != nil || usb2.InodesFree != nil {
		t.Errorf("usb2 numeric fields should be nil, got %+v", usb2)
	}

	// tmpfs with free > size clamps used_bytes to 0.
	tmp1 := snap.Disks[2]
	if tmp1.ID != "*3" || tmp1.Type != "tmpfs" {
		t.Errorf("tmp1 metadata = %+v", tmp1)
	}
	assertUint64(t, "tmp1.UsedBytes", tmp1.UsedBytes, 0)
	if tmp1.InodesCapacity != nil || tmp1.InodesFree != nil {
		t.Errorf("tmp1 inode fields should be nil, got cap=%v free=%v", tmp1.InodesCapacity, tmp1.InodesFree)
	}
}

func TestCollectDisksEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{name: "empty array", data: "[]"},
		{name: "array with empty object", data: "[{}]"},
		{name: "blank body", data: "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := disk.New()
			snap := &model.RouterSnapshot{Router: "router-edge"}
			if err := c.Collect(context.Background(), &fakeTransport{data: []byte(tc.data)}, snap); err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			if len(snap.Disks) != 0 {
				t.Fatalf("expected 0 disks, got %d", len(snap.Disks))
			}
		})
	}
}

func TestCollectDisksPropagatesNotSupported(t *testing.T) {
	c := disk.New()
	snap := &model.RouterSnapshot{Router: "router-edge"}
	err := c.Collect(context.Background(), &fakeTransport{err: transport.ErrNotSupported}, snap)
	if !errors.Is(err, transport.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}
}
