// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/akeeltaj/tikstat/internal/config"
)

func TestLoadValidMinimal(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	yamlData := []byte(`
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`)

	cfg, err := config.LoadBytes(yamlData)
	if err != nil {
		t.Fatalf("LoadBytes() unexpected error: %v", err)
	}

	if cfg.Server.ListenAddress != ":9436" {
		t.Errorf("Server.ListenAddress = %q, want %q", cfg.Server.ListenAddress, ":9436")
	}
	if cfg.Server.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("Server.ReadHeaderTimeout = %v, want 5s", cfg.Server.ReadHeaderTimeout)
	}
	if cfg.Server.IdleTimeout != 60*time.Second {
		t.Errorf("Server.IdleTimeout = %v, want 60s", cfg.Server.IdleTimeout)
	}
	if cfg.Server.ExposeGoMetrics {
		t.Errorf("Server.ExposeGoMetrics = true, want false")
	}
	if cfg.Scrape.MaxConcurrency != 8 {
		t.Errorf("Scrape.MaxConcurrency = %d, want 8", cfg.Scrape.MaxConcurrency)
	}
	if cfg.Defaults.RequestTimeout != 5*time.Second {
		t.Errorf("Defaults.RequestTimeout = %v, want 5s", cfg.Defaults.RequestTimeout)
	}
	if cfg.Defaults.AllowHTTP {
		t.Errorf("Defaults.AllowHTTP = true, want false")
	}

	// Verify built-in profiles and timeouts.
	wantProfiles := map[string]struct {
		timeout    time.Duration
		collectors []string
	}{
		"live": {
			timeout:    4 * time.Second,
			collectors: []string{"interface_counters", "wifi_clients"},
		},
		"inventory": {
			timeout: 15 * time.Second,
			collectors: []string{
				"system", "health", "disk", "interface_inventory",
				"poe", "dhcp", "wifi_radios", "bridge_host", "arp",
			},
		},
		"full": {
			timeout:    20 * time.Second,
			collectors: config.RegisteredCollectors,
		},
	}

	if len(config.RegisteredCollectors) != 11 {
		t.Fatalf("len(RegisteredCollectors) = %d, want 11", len(config.RegisteredCollectors))
	}

	for name, want := range wantProfiles {
		got, ok := cfg.Scrape.Profiles[name]
		if !ok {
			t.Fatalf("missing built-in profile %q", name)
		}
		if got.Timeout != want.timeout {
			t.Errorf("profile %q timeout = %v, want %v", name, got.Timeout, want.timeout)
		}
		if !reflect.DeepEqual(got.Collectors, want.collectors) {
			t.Errorf("profile %q collectors = %v, want %v", name, got.Collectors, want.collectors)
		}
	}

	if len(cfg.Routers) != 1 {
		t.Fatalf("len(Routers) = %d, want 1", len(cfg.Routers))
	}
	r := cfg.Routers[0]
	if r.Name != "router-edge" || r.Address != "192.0.2.10" {
		t.Errorf("router identity = (%q, %q), want (router-edge, 192.0.2.10)", r.Name, r.Address)
	}
	if r.Username.Raw() != "metrics-ro" || r.Password.Raw() != "synthetic-pass" {
		t.Errorf("router credentials mismatch")
	}
	if r.RequestTimeout != 5*time.Second {
		t.Errorf("router RequestTimeout = %v, want 5s", r.RequestTimeout)
	}

	// Verify all 11 collectors enabled and specific defaults.
	c := r.Collectors
	if !c.System.Enabled || !c.Health.Enabled || !c.Disk.Enabled ||
		!c.InterfaceCounters.Enabled || !c.InterfaceInventory.Enabled ||
		!c.PoE.Enabled || !c.DHCP.Enabled || !c.WifiRadios.Enabled ||
		!c.WifiClients.Enabled || !c.BridgeHost.Enabled || !c.ARP.Enabled {
		t.Errorf("expected all 11 collectors enabled by default, got %+v", c)
	}
	if c.InterfaceInventory.EthernetExtendedStats {
		t.Errorf("InterfaceInventory.EthernetExtendedStats = true, want false")
	}
	if !c.BridgeHost.IncludeLocal {
		t.Errorf("BridgeHost.IncludeLocal = false, want true")
	}
}

func TestRejectPlaintextPassword(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "defaults plaintext password",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password: "secret"
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
		{
			name: "router plaintext password",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
    password: "secret"
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadBytes([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for plaintext password, got nil")
			}
			msg := err.Error()
			if !strings.Contains(msg, "password_env") || !strings.Contains(msg, "password_file") {
				t.Errorf("error %q must mention password_env and password_file", msg)
			}
			if strings.Contains(msg, "secret") {
				t.Errorf("error %q must not leak password value", msg)
			}
		})
	}
}

func TestSecretFileTrimAndRedaction(t *testing.T) {
	dir := t.TempDir()
	pwPath := filepath.Join(dir, "ros_pw")
	if err := os.WriteFile(pwPath, []byte("s3cr3t\r\n"), 0o600); err != nil {
		t.Fatalf("write pw file: %v", err)
	}
	userPath := filepath.Join(dir, "ros_user")
	if err := os.WriteFile(userPath, []byte("ro-user\n"), 0o600); err != nil {
		t.Fatalf("write user file: %v", err)
	}

	yamlData := fmt.Sprintf(`
defaults:
  username_file: %q
  password_file: %q
routers:
  - name: router-edge
    address: 192.0.2.10
`, userPath, pwPath)

	cfg, err := config.LoadBytes([]byte(yamlData))
	if err != nil {
		t.Fatalf("LoadBytes() unexpected error: %v", err)
	}

	s := cfg.Routers[0].Password
	if s.Raw() != "s3cr3t" {
		t.Errorf("Raw() = %q, want %q", s.Raw(), "s3cr3t")
	}
	if cfg.Routers[0].Username.Raw() != "ro-user" {
		t.Errorf("Username.Raw() = %q, want %q", cfg.Routers[0].Username.Raw(), "ro-user")
	}
	if s.String() != "[REDACTED]" {
		t.Errorf("String() = %q, want [REDACTED]", s.String())
	}
	if got := fmt.Sprintf("%s", s); got != "[REDACTED]" { //nolint:staticcheck // Explicitly verifying fmt %s formatting redacts Secret.
		t.Errorf("fmt.Sprintf(%%s) = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%v", s); got != "[REDACTED]" {
		t.Errorf("fmt.Sprintf(%%v) = %q, want [REDACTED]", got)
	}
	text, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText() unexpected error: %v", err)
	}
	if string(text) != "[REDACTED]" {
		t.Errorf("MarshalText() = %q, want [REDACTED]", string(text))
	}
}

func TestTimeoutBounds(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "default request_timeout 55s",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
  request_timeout: 55s
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
		{
			name: "default request_timeout 0s",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
  request_timeout: 0s
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
		{
			name: "router request_timeout 55s",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
    request_timeout: 55s
`,
		},
		{
			name: "router request_timeout negative",
			yaml: `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
    request_timeout: -2s
`,
		},
		{
			name: "profile timeout 60s",
			yaml: `
scrape:
  profiles:
    live:
      timeout: 60s
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
		{
			name: "profile timeout 55s",
			yaml: `
scrape:
  profiles:
    custom:
      timeout: 55s
      collectors: [system]
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
		{
			name: "profile timeout 0s",
			yaml: `
scrape:
  profiles:
    live:
      timeout: 0s
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.LoadBytes([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected timeout validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAddressValidation(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	valid := []string{
		"192.0.2.10",
		"192.0.2.10:8443",
		"router-edge.example.com",
		"router-edge.example.com:443",
		"[2001:db8::1]",
		"[2001:db8::1]:443",
	}

	for _, addr := range valid {
		t.Run("valid_"+addr, func(t *testing.T) {
			yamlData := fmt.Sprintf(`
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: %q
`, addr)
			if _, err := config.LoadBytes([]byte(yamlData)); err != nil {
				t.Errorf("address %q unexpectedly rejected: %v", addr, err)
			}
		})
	}

	invalid := []string{
		"",
		"https://192.0.2.10",
		"http://192.0.2.10:80",
		"192.0.2.10/rest",
		"192.0.2.10?foo=bar",
		"192.0.2.10#frag",
		"user:pw@192.0.2.10",
		"192.0.2.10:notaport",
		"192.0.2.10:70000",
		"2001:db8::1",
		"[2001:db8::1]:0",
		"bad host",
	}

	for _, addr := range invalid {
		t.Run("invalid_"+addr, func(t *testing.T) {
			yamlData := fmt.Sprintf(`
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: %q
`, addr)
			if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
				t.Errorf("address %q expected error, got nil", addr)
			}
		})
	}
}

func TestRejectInvalidAndReservedLabels(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	t.Run("empty router name", func(t *testing.T) {
		yamlData := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: ""
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
			t.Fatal("expected error for empty router name")
		}
	})

	t.Run("duplicate router name", func(t *testing.T) {
		yamlData := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
  - name: router-edge
    address: 192.0.2.11
`
		if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
			t.Fatal("expected error for duplicate router name")
		}
	})

	badKeys := []string{
		"bad-key",
		"1leadingdigit",
		"__meta_foo",
		"router",
		"interface",
		"status",
		"collector",
		"profile",
		"mac_address",
		"address",
		"id",
		"pool",
		"sensor",
		"cpu",
		"bridge",
		"psu",
		"slot",
		"mount_point",
		"model",
		"type",
		"fs",
		"fs_label",
		"state",
		"server",
		"dynamic",
		"disabled",
		"blocked",
		"host_name",
		"comment",
		"ssid",
		"band",
		"standard",
		"mode",
		"running",
		"auth_type",
		"vlan_id",
		"mfp",
		"authorized",
		"vrf",
		"dhcp",
		"complete",
		"published",
		"vid",
		"local",
		"external",
		"remote_ip",
		"dhcpv4_ip",
		"dhcpv4_status",
		"identity",
		"version",
		"architecture",
		"board_name",
		"platform",
		"serial_number",
		"current_firmware",
		"upgrade_firmware",
		"ddns_enabled",
		"public_address",
		"public_address_ipv6",
		"dns_name",
		"default_name",
		"auto_negotiation",
		"full_duplex",
		"fec",
		"combo_state",
		"sfp_type",
		"vendor_name",
		"part_number",
		"serial",
		"eeprom_checksum",
		"port_type",
		"voltage_setting",
		"power_pair",
		"base_mac",
		"slave",
		"inactive",
	}

	for _, key := range badKeys {
		t.Run("label_"+key, func(t *testing.T) {
			yamlData := fmt.Sprintf(`
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
    labels:
      %q: "val"
`, key)
			if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
				t.Errorf("label key %q expected error, got nil", key)
			}
		})
	}
}

func TestProfileAndOverrideMerging(t *testing.T) {
	t.Setenv("TIKSTAT_DEF_USER", "default-user")
	t.Setenv("TIKSTAT_DEF_PASS", "default-pass")
	t.Setenv("TIKSTAT_OVR_USER", "override-user")

	dir := t.TempDir()
	pwPath := filepath.Join(dir, "ovr_pw")
	if err := os.WriteFile(pwPath, []byte("override-pass\n"), 0o600); err != nil {
		t.Fatalf("write pw file: %v", err)
	}

	t.Run("unknown collector in custom profile fails", func(t *testing.T) {
		yamlData := `
scrape:
  profiles:
    custom:
      timeout: 5s
      collectors:
        - system
        - nonexistent_collector
defaults:
  username_env: TIKSTAT_DEF_USER
  password_env: TIKSTAT_DEF_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
			t.Fatal("expected error for unknown collector in profile")
		}
	})

	t.Run("empty collectors in custom profile fails", func(t *testing.T) {
		yamlData := `
scrape:
  profiles:
    custom:
      timeout: 5s
      collectors: []
defaults:
  username_env: TIKSTAT_DEF_USER
  password_env: TIKSTAT_DEF_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(yamlData)); err == nil {
			t.Fatal("expected error for empty collectors list")
		}
	})

	t.Run("router overrides do not mutate defaults or sibling routers", func(t *testing.T) {
		yamlData := fmt.Sprintf(`
scrape:
  max_concurrency: 4
  profiles:
    fast:
      timeout: 3s
      collectors:
        - system
    live:
      timeout: 2s
defaults:
  username_env: TIKSTAT_DEF_USER
  password_env: TIKSTAT_DEF_PASS
  allow_http: false
  request_timeout: 5s
  tls:
    ca_file: /etc/tikstat/default-ca.crt
    insecure_skip_verify: false
  collectors:
    dhcp:
      enabled: true
    bridge_host:
      enabled: true
      include_local: true
    interface_inventory:
      enabled: true
      ethernet_extended_stats: false
routers:
  - name: router-a
    address: 192.0.2.10
    labels:
      site: site-a
      role: edge
    username_env: TIKSTAT_OVR_USER
    password_file: %q
    allow_http: true
    request_timeout: 12s
    tls:
      ca_file: /etc/tikstat/custom-ca.crt
      insecure_skip_verify: true
    collectors:
      dhcp:
        enabled: false
      bridge_host:
        include_local: false
      interface_inventory:
        ethernet_extended_stats: true
  - name: router-b
    address: 192.0.2.11
    labels:
      site: site-b
`, pwPath)

		cfg, err := config.LoadBytes([]byte(yamlData))
		if err != nil {
			t.Fatalf("LoadBytes() unexpected error: %v", err)
		}

		if cfg.Scrape.MaxConcurrency != 4 {
			t.Errorf("MaxConcurrency = %d, want 4", cfg.Scrape.MaxConcurrency)
		}
		if got := cfg.Scrape.Profiles["live"]; got.Timeout != 2*time.Second || len(got.Collectors) != 2 {
			t.Errorf("overridden live profile = %+v, want timeout=2s and 2 default collectors", got)
		}
		if got := cfg.Scrape.Profiles["fast"]; got.Timeout != 3*time.Second || !reflect.DeepEqual(got.Collectors, []string{"system"}) {
			t.Errorf("custom fast profile = %+v", got)
		}

		if len(cfg.Routers) != 2 {
			t.Fatalf("len(Routers) = %d, want 2", len(cfg.Routers))
		}

		ra, rb := cfg.Routers[0], cfg.Routers[1]

		if ra.Username.Raw() != "override-user" || ra.Password.Raw() != "override-pass" {
			t.Errorf("router-a creds not overridden")
		}
		if !ra.AllowHTTP || ra.RequestTimeout != 12*time.Second {
			t.Errorf("router-a transport overrides = (%v, %v)", ra.AllowHTTP, ra.RequestTimeout)
		}
		if ra.TLS.CAFile != "/etc/tikstat/custom-ca.crt" || !ra.TLS.InsecureSkipVerify {
			t.Errorf("router-a TLS overrides = %+v", ra.TLS)
		}
		if ra.Collectors.DHCP.Enabled {
			t.Errorf("router-a DHCP should be disabled")
		}
		if !ra.Collectors.BridgeHost.Enabled || ra.Collectors.BridgeHost.IncludeLocal {
			t.Errorf("router-a BridgeHost = %+v, want enabled=true include_local=false", ra.Collectors.BridgeHost)
		}
		if !ra.Collectors.InterfaceInventory.Enabled || !ra.Collectors.InterfaceInventory.EthernetExtendedStats {
			t.Errorf("router-a InterfaceInventory = %+v, want enabled=true extended=true", ra.Collectors.InterfaceInventory)
		}

		// Ensure router-b kept defaults untouched.
		if rb.Username.Raw() != "default-user" || rb.Password.Raw() != "default-pass" {
			t.Errorf("router-b creds mutated")
		}
		if rb.AllowHTTP || rb.RequestTimeout != 5*time.Second {
			t.Errorf("router-b transport mutated = (%v, %v)", rb.AllowHTTP, rb.RequestTimeout)
		}
		if rb.TLS.CAFile != "/etc/tikstat/default-ca.crt" || rb.TLS.InsecureSkipVerify {
			t.Errorf("router-b TLS mutated = %+v", rb.TLS)
		}
		if !rb.Collectors.DHCP.Enabled || !rb.Collectors.BridgeHost.IncludeLocal || rb.Collectors.InterfaceInventory.EthernetExtendedStats {
			t.Errorf("router-b collectors mutated = %+v", rb.Collectors)
		}
	})
}

func TestLoadFromFileAndEdgeCases(t *testing.T) {
	t.Setenv("TIKSTAT_TEST_USER", "metrics-ro")
	t.Setenv("TIKSTAT_TEST_PASS", "synthetic-pass")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "tikstat.yaml")
	content := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
routers:
  - name: router-edge
    address: 192.0.2.10
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if _, err := config.Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("Load() expected error for missing file")
	}

	t.Run("unknown field rejected", func(t *testing.T) {
		bad := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
  unknown_option: true
routers:
  - name: router-edge
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(bad)); err == nil {
			t.Fatal("expected error for unknown YAML field")
		}
	})

	t.Run("mutually exclusive password sources", func(t *testing.T) {
		bad := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_TEST_PASS
  password_file: /run/secrets/pw
routers:
  - name: router-edge
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(bad)); err == nil {
			t.Fatal("expected error for multiple password sources")
		}
	})

	t.Run("missing env var fails", func(t *testing.T) {
		bad := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_env: TIKSTAT_UNSET_VAR_XYZ
routers:
  - name: router-edge
    address: 192.0.2.10
`
		if _, err := config.LoadBytes([]byte(bad)); err == nil {
			t.Fatal("expected error for unset password_env")
		}
	})

	t.Run("router override skips unused default password_file", func(t *testing.T) {
		okYAML := `
defaults:
  username_env: TIKSTAT_TEST_USER
  password_file: /nonexistent/unused/default_pw
routers:
  - name: router-edge
    address: 192.0.2.10
    password_env: TIKSTAT_TEST_PASS
`
		if _, err := config.LoadBytes([]byte(okYAML)); err != nil {
			t.Fatalf("unexpected error when router overrides missing default password_file: %v", err)
		}
	})

	t.Run("invalid server and scrape bounds", func(t *testing.T) {
		cases := []string{
			"server:\n  read_header_timeout: 0s\n",
			"server:\n  idle_timeout: -1s\n",
			"scrape:\n  max_concurrency: 0\n",
		}
		base := "defaults:\n  username_env: TIKSTAT_TEST_USER\n  password_env: TIKSTAT_TEST_PASS\nrouters:\n  - name: r1\n    address: 192.0.2.10\n"
		for _, prefix := range cases {
			if _, err := config.LoadBytes([]byte(prefix + base)); err == nil {
				t.Errorf("expected error for %q", prefix)
			}
		}
	})
}
