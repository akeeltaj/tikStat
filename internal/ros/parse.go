// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package ros provides parsers for RouterOS v7 string-encoded REST API values.
package ros

import (
	"encoding/binary"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	durationTokenRe = regexp.MustCompile(`(\d+)(ms|us|µs|ns|w|d|h|m|s)`)
	rateRe          = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*(Tbps|Gbps|Mbps|Kbps|bps)$`)
)

// ParseBool parses RouterOS boolean strings ("true", "yes", "false", "no") case-insensitively.
func ParseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes":
		return true, true
	case "false", "no":
		return false, true
	default:
		return false, false
	}
}

// ParseInt64 parses a base-10 signed integer string from RouterOS.
func ParseInt64(s string) (int64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParseUint64 parses a base-10 unsigned integer string from RouterOS.
func ParseUint64(s string) (uint64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParseFloat64 parses a finite floating-point string from RouterOS.
func ParseFloat64(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// ParseDuration parses RouterOS duration strings such as "1w2d3h4m5s", "500ms", "551us", or "0s".
// It rejects empty strings, sentinel words like "never", and inputs with unparsed trailing text.
func ParseDuration(s string) (time.Duration, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}

	var (
		total time.Duration
		pos   int
	)
	for pos < len(trimmed) {
		loc := durationTokenRe.FindStringSubmatchIndex(trimmed[pos:])
		if loc == nil || loc[0] != 0 {
			return 0, false
		}
		numStr := trimmed[pos+loc[2] : pos+loc[3]]
		unit := trimmed[pos+loc[4] : pos+loc[5]]
		val, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, false
		}
		var mult time.Duration
		switch unit {
		case "w":
			mult = 7 * 24 * time.Hour
		case "d":
			mult = 24 * time.Hour
		case "h":
			mult = time.Hour
		case "m":
			mult = time.Minute
		case "s":
			mult = time.Second
		case "ms":
			mult = time.Millisecond
		case "us", "µs":
			mult = time.Microsecond
		case "ns":
			mult = time.Nanosecond
		default:
			return 0, false
		}
		if val > math.MaxInt64/int64(mult) {
			return 0, false
		}
		step := time.Duration(val) * mult
		if total > math.MaxInt64-step {
			return 0, false
		}
		total += step
		pos += loc[1]
	}

	return total, true
}

// ParseCompositeUint64 parses a comma-separated pair of unsigned integers (e.g. "1234,5678").
func ParseCompositeUint64(s string) (first, second uint64, ok bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, 0, false
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) != 2 {
		return 0, 0, false
	}
	first, ok1 := ParseUint64(parts[0])
	second, ok2 := ParseUint64(parts[1])
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return first, second, true
}

// NormalizeMAC returns an uppercase colon-separated MAC address when valid,
// "" for empty/whitespace inputs, or uppercased trimmed input if malformed.
func NormalizeMAC(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	hw, err := net.ParseMAC(trimmed)
	if err != nil {
		return strings.ToUpper(trimmed)
	}
	return strings.ToUpper(hw.String())
}

// ParseEthernetRateBPS parses RouterOS Ethernet speed enums such as "1Gbps",
// "2.5Gbps", or "100Mbps" into bits per second.
func ParseEthernetRateBPS(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	m := rateRe.FindStringSubmatch(trimmed)
	if m == nil {
		return 0, false
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, false
	}
	var mult float64
	switch m[2] {
	case "bps":
		mult = 1
	case "Kbps":
		mult = 1e3
	case "Mbps":
		mult = 1e6
	case "Gbps":
		mult = 1e9
	case "Tbps":
		mult = 1e12
	default:
		return 0, false
	}
	return val * mult, true
}

// ParseWifiChannel parses RouterOS v7 Wi-Fi monitor channel strings such as
// "5180/ax/Ceee", "2412/ax/Ce", "5500/ax/eeeC/D", or "2437/n" into
// frequency (Hz), channel width (Hz), and PHY standard.
func ParseWifiChannel(s string) (freqHz, widthHz float64, standard string, ok bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, 0, "", false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 {
		return 0, 0, "", false
	}
	freqMHz, ok := ParseFloat64(parts[0])
	if !ok || freqMHz <= 0 {
		return 0, 0, "", false
	}
	standard = strings.TrimSpace(parts[1])
	var channels int
	if len(parts) >= 3 {
		for _, r := range strings.TrimSpace(parts[2]) {
			if r == 'C' || r == 'e' {
				channels++
			}
		}
	}
	if channels == 0 {
		channels = 1
	}
	return freqMHz * 1e6, float64(channels) * 20e6, standard, true
}

// CountIPv4Ranges counts total addresses across comma-separated IPv4 addresses or
// inclusive ranges (e.g. "192.0.2.1-192.0.2.10,192.0.2.20"). Rejects empty input,
// inverted ranges, IPv6, and malformed segments.
func CountIPv4Ranges(ranges string) (uint64, bool) {
	trimmed := strings.TrimSpace(ranges)
	if trimmed == "" {
		return 0, false
	}
	var total uint64
	for _, seg := range strings.Split(trimmed, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return 0, false
		}
		bounds := strings.Split(seg, "-")
		switch len(bounds) {
		case 1:
			if _, ok := parseIPv4Uint32(bounds[0]); !ok {
				return 0, false
			}
			total++
		case 2:
			start, ok1 := parseIPv4Uint32(bounds[0])
			end, ok2 := parseIPv4Uint32(bounds[1])
			if !ok1 || !ok2 || end < start {
				return 0, false
			}
			total += uint64(end) - uint64(start) + 1
		default:
			return 0, false
		}
	}
	return total, true
}

func parseIPv4Uint32(s string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}
