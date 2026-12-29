// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package ros

import (
	"testing"
	"time"
)

func TestParseBool(t *testing.T) {
	tests := []struct {
		in   string
		want bool
		ok   bool
	}{
		{"true", true, true},
		{"TRUE", true, true},
		{"yes", true, true},
		{" Yes ", true, true},
		{"false", false, true},
		{"FALSE", false, true},
		{"no", false, true},
		{" No ", false, true},
		{"", false, false},
		{"   ", false, false},
		{"maybe", false, false},
		{"1", false, false},
	}
	for _, tc := range tests {
		got, ok := ParseBool(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseBool(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseNumbers(t *testing.T) {
	t.Run("int64", func(t *testing.T) {
		tests := []struct {
			in   string
			want int64
			ok   bool
		}{
			{"0", 0, true},
			{"42", 42, true},
			{" -17 ", -17, true},
			{"", 0, false},
			{"   ", 0, false},
			{"abc", 0, false},
			{"3.14", 0, false},
		}
		for _, tc := range tests {
			got, ok := ParseInt64(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("ParseInt64(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}
	})

	t.Run("uint64", func(t *testing.T) {
		tests := []struct {
			in   string
			want uint64
			ok   bool
		}{
			{"0", 0, true},
			{"123456789", 123456789, true},
			{" 99 ", 99, true},
			{"-1", 0, false},
			{"", 0, false},
			{"   ", 0, false},
			{"xyz", 0, false},
		}
		for _, tc := range tests {
			got, ok := ParseUint64(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("ParseUint64(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}
	})

	t.Run("float64", func(t *testing.T) {
		tests := []struct {
			in   string
			want float64
			ok   bool
		}{
			{"0", 0, true},
			{"24.5", 24.5, true},
			{" -65.25 ", -65.25, true},
			{"", 0, false},
			{"   ", 0, false},
			{"nope", 0, false},
			{"NaN", 0, false},
			{"Inf", 0, false},
			{"-Inf", 0, false},
		}
		for _, tc := range tests {
			got, ok := ParseFloat64(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("ParseFloat64(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}
	})
}

func TestParseDuration(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"1w2d3h4m5s", (7+2)*24*time.Hour + 3*time.Hour + 4*time.Minute + 5*time.Second, true},
		{"1d7h44m20s", 24*time.Hour + 7*time.Hour + 44*time.Minute + 20*time.Second, true},
		{"500ms", 500 * time.Millisecond, true},
		{"551us", 551 * time.Microsecond, true},
		{"0s", 0, true},
		{"2h15m", 2*time.Hour + 15*time.Minute, true},
		{" 3m10s ", 3*time.Minute + 10*time.Second, true},
		{"", 0, false},
		{"never", 0, false},
		{"sometime", 0, false},
		{"123", 0, false},
		{"1d foo", 0, false},
	}
	for _, tc := range tests {
		got, ok := ParseDuration(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseDuration(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseCompositeUint64(t *testing.T) {
	tests := []struct {
		in     string
		first  uint64
		second uint64
		ok     bool
	}{
		{"1234,5678", 1234, 5678, true},
		{"0, 42", 0, 42, true},
		{" 10 , 20 ", 10, 20, true},
		{"", 0, 0, false},
		{"1234", 0, 0, false},
		{"a,b", 0, 0, false},
		{"1,2,3", 0, 0, false},
		{"-1,2", 0, 0, false},
	}
	for _, tc := range tests {
		f, s, ok := ParseCompositeUint64(tc.in)
		if f != tc.first || s != tc.second || ok != tc.ok {
			t.Errorf("ParseCompositeUint64(%q) = (%d, %d, %v), want (%d, %d, %v)",
				tc.in, f, s, ok, tc.first, tc.second, tc.ok)
		}
	}
}

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"02:00:00:ab:cd:ef", "02:00:00:AB:CD:EF"},
		{"02-00-00-ab-cd-ef", "02:00:00:AB:CD:EF"},
		{" 02:00:00:11:22:33 ", "02:00:00:11:22:33"},
		{"", ""},
		{"   ", ""},
		{"not-a-mac", "NOT-A-MAC"},
	}
	for _, tc := range tests {
		got := NormalizeMAC(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseEthernetRateBPS(t *testing.T) {
	tests := []struct {
		in   string
		want float64
		ok   bool
	}{
		{"10Mbps", 1e7, true},
		{"100Mbps", 1e8, true},
		{"1Gbps", 1e9, true},
		{"2.5Gbps", 2.5e9, true},
		{"5Gbps", 5e9, true},
		{"10Gbps", 1e10, true},
		{"25Gbps", 2.5e10, true},
		{"40Gbps", 4e10, true},
		{"100Gbps", 1e11, true},
		{"unknown", 0, false},
		{"", 0, false},
		{"100", 0, false},
		{"-1Gbps", 0, false},
	}
	for _, tc := range tests {
		got, ok := ParseEthernetRateBPS(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseEthernetRateBPS(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseWifiChannel(t *testing.T) {
	tests := []struct {
		in       string
		freqHz   float64
		widthHz  float64
		standard string
		ok       bool
	}{
		{"5180/ax/Ceee", 5180e6, 80e6, "ax", true},
		{"2412/ax/Ce", 2412e6, 40e6, "ax", true},
		{"5500/ax/eeeC/D", 5500e6, 80e6, "ax", true},
		{"2437/n", 2437e6, 20e6, "n", true},
		{"6115/be/Ceeeeeee", 6115e6, 160e6, "be", true},
		{"", 0, 0, "", false},
		{"invalid", 0, 0, "", false},
		{"abc/ax/Ce", 0, 0, "", false},
	}
	for _, tc := range tests {
		freq, width, std, ok := ParseWifiChannel(tc.in)
		if freq != tc.freqHz || width != tc.widthHz || std != tc.standard || ok != tc.ok {
			t.Errorf("ParseWifiChannel(%q) = (%v, %v, %q, %v), want (%v, %v, %q, %v)",
				tc.in, freq, width, std, ok, tc.freqHz, tc.widthHz, tc.standard, tc.ok)
		}
	}
}

func TestCountIPv4Ranges(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"192.0.2.10-192.0.2.20", 11, true},
		{"192.0.2.1-192.0.2.10,192.0.2.20-192.0.2.29", 20, true},
		{"192.0.2.5", 1, true},
		{" 198.51.100.1 - 198.51.100.5 , 203.0.113.10 ", 6, true},
		{"192.0.2.20-192.0.2.10", 0, false},
		{"2001:db8::1-2001:db8::10", 0, false},
		{"2001:db8::1", 0, false},
		{"", 0, false},
		{"192.0.2.1-192.0.2.2-192.0.2.3", 0, false},
		{"not-an-ip", 0, false},
	}
	for _, tc := range tests {
		got, ok := CountIPv4Ranges(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("CountIPv4Ranges(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
