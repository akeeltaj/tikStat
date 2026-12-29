// Copyright 2026 The tikstat Authors
// SPDX-License-Identifier: Apache-2.0

// Package config loads, strictly validates, and merges tikstat YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultListenAddress     = ":9436"
	defaultReadHeaderTimeout = 5 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultMaxConcurrency    = 8
	defaultRequestTimeout    = 5 * time.Second
	maxRouterOSTimeout       = 55 * time.Second
)

// RegisteredCollectors lists all Phase 1 collector names in deterministic order.
var RegisteredCollectors = []string{
	"system",
	"health",
	"disk",
	"interface_counters",
	"interface_inventory",
	"poe",
	"dhcp",
	"wifi_radios",
	"wifi_clients",
	"bridge_host",
	"arp",
}

var registeredCollectorSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(RegisteredCollectors))
	for _, name := range RegisteredCollectors {
		m[name] = struct{}{}
	}
	return m
}()

var (
	labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	hostLabelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
)

// reservedLabelKeys contains built-in exporter and collector label names that
// custom router labels must not collide with.
var reservedLabelKeys = map[string]struct{}{
	"router":              {},
	"interface":           {},
	"status":              {},
	"collector":           {},
	"profile":             {},
	"mac_address":         {},
	"address":             {},
	"id":                  {},
	"pool":                {},
	"sensor":              {},
	"cpu":                 {},
	"bridge":              {},
	"psu":                 {},
	"slot":                {},
	"mount_point":         {},
	"model":               {},
	"type":                {},
	"fs":                  {},
	"fs_label":            {},
	"state":               {},
	"server":              {},
	"dynamic":             {},
	"disabled":            {},
	"blocked":             {},
	"host_name":           {},
	"comment":             {},
	"ssid":                {},
	"band":                {},
	"standard":            {},
	"mode":                {},
	"running":             {},
	"auth_type":           {},
	"vlan_id":             {},
	"mfp":                 {},
	"authorized":          {},
	"vrf":                 {},
	"dhcp":                {},
	"complete":            {},
	"published":           {},
	"vid":                 {},
	"local":               {},
	"external":            {},
	"remote_ip":           {},
	"dhcpv4_ip":           {},
	"dhcpv4_status":       {},
	"identity":            {},
	"version":             {},
	"architecture":        {},
	"board_name":          {},
	"platform":            {},
	"serial_number":       {},
	"current_firmware":    {},
	"upgrade_firmware":    {},
	"ddns_enabled":        {},
	"public_address":      {},
	"public_address_ipv6": {},
	"dns_name":            {},
	"default_name":        {},
	"auto_negotiation":    {},
	"full_duplex":         {},
	"fec":                 {},
	"combo_state":         {},
	"sfp_type":            {},
	"vendor_name":         {},
	"part_number":         {},
	"serial":              {},
	"eeprom_checksum":     {},
	"port_type":           {},
	"voltage_setting":     {},
	"power_pair":          {},
	"base_mac":            {},
	"slave":               {},
	"inactive":            {},
}

// Config is the validated, resolved configuration for tikstat.
type Config struct {
	Server   ServerConfig
	Scrape   ScrapeConfig
	Defaults DefaultsConfig
	Routers  []RouterConfig
}

// ServerConfig configures the HTTP exposition server.
type ServerConfig struct {
	ListenAddress     string
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	ExposeGoMetrics   bool
}

// ScrapeConfig configures fleet-wide scrape concurrency and named profiles.
type ScrapeConfig struct {
	MaxConcurrency int
	Profiles       map[string]ProfileConfig
}

// ProfileConfig defines a timeout and collector set for a scrape profile.
type ProfileConfig struct {
	Timeout    time.Duration
	Collectors []string
}

// DefaultsConfig holds default router credentials, transport settings, and collectors.
type DefaultsConfig struct {
	Username       Secret
	Password       Secret
	TLS            TLSConfig
	AllowHTTP      bool
	RequestTimeout time.Duration
	Collectors     CollectorsConfig
}

// TLSConfig configures TLS verification for RouterOS HTTPS REST connections.
type TLSConfig struct {
	CAFile             string
	InsecureSkipVerify bool
}

// BaseCollectorConfig holds settings shared by standard collectors.
type BaseCollectorConfig struct {
	Enabled bool
}

// InterfaceInventoryConfig configures the interface_inventory collector.
type InterfaceInventoryConfig struct {
	Enabled               bool
	EthernetExtendedStats bool
}

// BridgeHostConfig configures the bridge_host collector.
type BridgeHostConfig struct {
	Enabled      bool
	IncludeLocal bool
}

// CollectorsConfig holds resolved settings for all Phase 1 collectors.
type CollectorsConfig struct {
	System             BaseCollectorConfig
	Health             BaseCollectorConfig
	Disk               BaseCollectorConfig
	InterfaceCounters  BaseCollectorConfig
	InterfaceInventory InterfaceInventoryConfig
	PoE                BaseCollectorConfig
	DHCP               BaseCollectorConfig
	WifiRadios         BaseCollectorConfig
	WifiClients        BaseCollectorConfig
	BridgeHost         BridgeHostConfig
	ARP                BaseCollectorConfig
}

// RouterConfig holds validated, resolved settings for a single MikroTik router target.
type RouterConfig struct {
	Name           string
	Address        string
	Username       Secret
	Password       Secret
	Labels         map[string]string
	TLS            TLSConfig
	AllowHTTP      bool
	RequestTimeout time.Duration
	Collectors     CollectorsConfig
}

// Raw YAML structs use pointers so omitted fields are distinguishable from explicit zero/false values.

type rawConfig struct {
	Server   *rawServerConfig   `yaml:"server"`
	Scrape   *rawScrapeConfig   `yaml:"scrape"`
	Defaults *rawDefaultsConfig `yaml:"defaults"`
	Routers  []rawRouterConfig  `yaml:"routers"`
}

type rawServerConfig struct {
	ListenAddress     *string        `yaml:"listen_address"`
	ReadHeaderTimeout *time.Duration `yaml:"read_header_timeout"`
	IdleTimeout       *time.Duration `yaml:"idle_timeout"`
	ExposeGoMetrics   *bool          `yaml:"expose_go_metrics"`
}

type rawScrapeConfig struct {
	MaxConcurrency *int                        `yaml:"max_concurrency"`
	Profiles       map[string]rawProfileConfig `yaml:"profiles"`
}

type rawProfileConfig struct {
	Timeout    *time.Duration `yaml:"timeout"`
	Collectors []string       `yaml:"collectors"`
}

type rawTLSConfig struct {
	CAFile             *string `yaml:"ca_file"`
	InsecureSkipVerify *bool   `yaml:"insecure_skip_verify"`
}

type rawBaseCollectorConfig struct {
	Enabled *bool `yaml:"enabled"`
}

type rawInterfaceInventoryConfig struct {
	Enabled               *bool `yaml:"enabled"`
	EthernetExtendedStats *bool `yaml:"ethernet_extended_stats"`
}

type rawBridgeHostConfig struct {
	Enabled      *bool `yaml:"enabled"`
	IncludeLocal *bool `yaml:"include_local"`
}

type rawCollectorsConfig struct {
	System             *rawBaseCollectorConfig      `yaml:"system"`
	Health             *rawBaseCollectorConfig      `yaml:"health"`
	Disk               *rawBaseCollectorConfig      `yaml:"disk"`
	InterfaceCounters  *rawBaseCollectorConfig      `yaml:"interface_counters"`
	InterfaceInventory *rawInterfaceInventoryConfig `yaml:"interface_inventory"`
	PoE                *rawBaseCollectorConfig      `yaml:"poe"`
	DHCP               *rawBaseCollectorConfig      `yaml:"dhcp"`
	WifiRadios         *rawBaseCollectorConfig      `yaml:"wifi_radios"`
	WifiClients        *rawBaseCollectorConfig      `yaml:"wifi_clients"`
	BridgeHost         *rawBridgeHostConfig         `yaml:"bridge_host"`
	ARP                *rawBaseCollectorConfig      `yaml:"arp"`
}

type rawDefaultsConfig struct {
	Username       *string              `yaml:"username"`
	UsernameEnv    *string              `yaml:"username_env"`
	UsernameFile   *string              `yaml:"username_file"`
	PasswordEnv    *string              `yaml:"password_env"`
	PasswordFile   *string              `yaml:"password_file"`
	TLS            *rawTLSConfig        `yaml:"tls"`
	AllowHTTP      *bool                `yaml:"allow_http"`
	RequestTimeout *time.Duration       `yaml:"request_timeout"`
	Collectors     *rawCollectorsConfig `yaml:"collectors"`
}

type rawRouterConfig struct {
	Name           string               `yaml:"name"`
	Address        string               `yaml:"address"`
	Labels         map[string]string    `yaml:"labels"`
	Username       *string              `yaml:"username"`
	UsernameEnv    *string              `yaml:"username_env"`
	UsernameFile   *string              `yaml:"username_file"`
	PasswordEnv    *string              `yaml:"password_env"`
	PasswordFile   *string              `yaml:"password_file"`
	TLS            *rawTLSConfig        `yaml:"tls"`
	AllowHTTP      *bool                `yaml:"allow_http"`
	RequestTimeout *time.Duration       `yaml:"request_timeout"`
	Collectors     *rawCollectorsConfig `yaml:"collectors"`
}

// Load reads and validates a tikstat YAML configuration file from disk.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: reading %q: %w", path, err)
	}
	return LoadBytes(data)
}

// LoadBytes strictly decodes, resolves secrets for, and validates YAML configuration bytes.
func LoadBytes(data []byte) (*Config, error) {
	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, formatDecodeError(err)
	}

	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("config: unexpected trailing YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, formatDecodeError(err)
	}

	serverCfg, err := buildServerConfig(raw.Server)
	if err != nil {
		return nil, err
	}

	scrapeCfg, err := buildScrapeConfig(raw.Scrape)
	if err != nil {
		return nil, err
	}

	defCfg, defUserSrc, defPassSrc, err := buildDefaultsConfig(raw.Defaults)
	if err != nil {
		return nil, err
	}

	routers, resolvedDefUser, resolvedDefPass, err := buildRoutersConfig(raw.Routers, defCfg, defUserSrc, defPassSrc)
	if err != nil {
		return nil, err
	}
	defCfg.Username = resolvedDefUser
	defCfg.Password = resolvedDefPass

	return &Config{
		Server:   serverCfg,
		Scrape:   scrapeCfg,
		Defaults: defCfg,
		Routers:  routers,
	}, nil
}

func formatDecodeError(err error) error {
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		for _, msg := range typeErr.Errors {
			if strings.Contains(msg, "field password not found") {
				return fmt.Errorf("config: plaintext \"password\" is not allowed; use \"password_env\" or \"password_file\" instead (%w)", err)
			}
		}
	} else if strings.Contains(err.Error(), "field password not found") {
		return fmt.Errorf("config: plaintext \"password\" is not allowed; use \"password_env\" or \"password_file\" instead (%w)", err)
	}
	return fmt.Errorf("config: decoding YAML: %w", err)
}

func buildServerConfig(raw *rawServerConfig) (ServerConfig, error) {
	cfg := ServerConfig{
		ListenAddress:     defaultListenAddress,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultIdleTimeout,
		ExposeGoMetrics:   false,
	}
	if raw == nil {
		return cfg, nil
	}
	if raw.ListenAddress != nil {
		if strings.TrimSpace(*raw.ListenAddress) == "" {
			return cfg, errors.New("config: server.listen_address must not be empty")
		}
		cfg.ListenAddress = *raw.ListenAddress
	}
	if raw.ReadHeaderTimeout != nil {
		if *raw.ReadHeaderTimeout <= 0 {
			return cfg, fmt.Errorf("config: server.read_header_timeout must be > 0, got %s", *raw.ReadHeaderTimeout)
		}
		cfg.ReadHeaderTimeout = *raw.ReadHeaderTimeout
	}
	if raw.IdleTimeout != nil {
		if *raw.IdleTimeout <= 0 {
			return cfg, fmt.Errorf("config: server.idle_timeout must be > 0, got %s", *raw.IdleTimeout)
		}
		cfg.IdleTimeout = *raw.IdleTimeout
	}
	if raw.ExposeGoMetrics != nil {
		cfg.ExposeGoMetrics = *raw.ExposeGoMetrics
	}
	return cfg, nil
}

func defaultProfiles() map[string]ProfileConfig {
	full := make([]string, len(RegisteredCollectors))
	copy(full, RegisteredCollectors)

	return map[string]ProfileConfig{
		"live": {
			Timeout:    4 * time.Second,
			Collectors: []string{"interface_counters", "wifi_clients"},
		},
		"inventory": {
			Timeout: 15 * time.Second,
			Collectors: []string{
				"system",
				"health",
				"disk",
				"interface_inventory",
				"poe",
				"dhcp",
				"wifi_radios",
				"bridge_host",
				"arp",
			},
		},
		"full": {
			Timeout:    20 * time.Second,
			Collectors: full,
		},
	}
}

func buildScrapeConfig(raw *rawScrapeConfig) (ScrapeConfig, error) {
	cfg := ScrapeConfig{
		MaxConcurrency: defaultMaxConcurrency,
		Profiles:       defaultProfiles(),
	}
	if raw == nil {
		return cfg, nil
	}
	if raw.MaxConcurrency != nil {
		if *raw.MaxConcurrency <= 0 {
			return cfg, fmt.Errorf("config: scrape.max_concurrency must be > 0, got %d", *raw.MaxConcurrency)
		}
		cfg.MaxConcurrency = *raw.MaxConcurrency
	}
	for name, override := range raw.Profiles {
		if name == "" {
			return cfg, errors.New("config: scrape.profiles contains an empty profile name")
		}
		p, exists := cfg.Profiles[name]
		if !exists {
			if override.Timeout == nil {
				return cfg, fmt.Errorf("config: scrape.profiles.%s: timeout is required for custom profiles", name)
			}
			if len(override.Collectors) == 0 {
				return cfg, fmt.Errorf("config: scrape.profiles.%s: collectors must not be empty", name)
			}
		}
		if override.Timeout != nil {
			p.Timeout = *override.Timeout
		}
		if override.Collectors != nil {
			if len(override.Collectors) == 0 {
				return cfg, fmt.Errorf("config: scrape.profiles.%s: collectors must not be empty", name)
			}
			cols := make([]string, len(override.Collectors))
			copy(cols, override.Collectors)
			p.Collectors = cols
		}
		if err := validateTimeout(fmt.Sprintf("config: scrape.profiles.%s.timeout", name), p.Timeout); err != nil {
			return cfg, err
		}
		for _, c := range p.Collectors {
			if _, ok := registeredCollectorSet[c]; !ok {
				return cfg, fmt.Errorf("config: scrape.profiles.%s: unknown collector %q", name, c)
			}
		}
		cfg.Profiles[name] = p
	}
	return cfg, nil
}

func defaultCollectorsConfig() CollectorsConfig {
	return CollectorsConfig{
		System:             BaseCollectorConfig{Enabled: true},
		Health:             BaseCollectorConfig{Enabled: true},
		Disk:               BaseCollectorConfig{Enabled: true},
		InterfaceCounters:  BaseCollectorConfig{Enabled: true},
		InterfaceInventory: InterfaceInventoryConfig{Enabled: true, EthernetExtendedStats: false},
		PoE:                BaseCollectorConfig{Enabled: true},
		DHCP:               BaseCollectorConfig{Enabled: true},
		WifiRadios:         BaseCollectorConfig{Enabled: true},
		WifiClients:        BaseCollectorConfig{Enabled: true},
		BridgeHost:         BridgeHostConfig{Enabled: true, IncludeLocal: true},
		ARP:                BaseCollectorConfig{Enabled: true},
	}
}

func mergeTLS(base TLSConfig, raw *rawTLSConfig) TLSConfig {
	if raw == nil {
		return base
	}
	if raw.CAFile != nil {
		base.CAFile = *raw.CAFile
	}
	if raw.InsecureSkipVerify != nil {
		base.InsecureSkipVerify = *raw.InsecureSkipVerify
	}
	return base
}

func mergeCollectors(base CollectorsConfig, raw *rawCollectorsConfig) CollectorsConfig {
	if raw == nil {
		return base
	}
	if raw.System != nil && raw.System.Enabled != nil {
		base.System.Enabled = *raw.System.Enabled
	}
	if raw.Health != nil && raw.Health.Enabled != nil {
		base.Health.Enabled = *raw.Health.Enabled
	}
	if raw.Disk != nil && raw.Disk.Enabled != nil {
		base.Disk.Enabled = *raw.Disk.Enabled
	}
	if raw.InterfaceCounters != nil && raw.InterfaceCounters.Enabled != nil {
		base.InterfaceCounters.Enabled = *raw.InterfaceCounters.Enabled
	}
	if raw.InterfaceInventory != nil {
		if raw.InterfaceInventory.Enabled != nil {
			base.InterfaceInventory.Enabled = *raw.InterfaceInventory.Enabled
		}
		if raw.InterfaceInventory.EthernetExtendedStats != nil {
			base.InterfaceInventory.EthernetExtendedStats = *raw.InterfaceInventory.EthernetExtendedStats
		}
	}
	if raw.PoE != nil && raw.PoE.Enabled != nil {
		base.PoE.Enabled = *raw.PoE.Enabled
	}
	if raw.DHCP != nil && raw.DHCP.Enabled != nil {
		base.DHCP.Enabled = *raw.DHCP.Enabled
	}
	if raw.WifiRadios != nil && raw.WifiRadios.Enabled != nil {
		base.WifiRadios.Enabled = *raw.WifiRadios.Enabled
	}
	if raw.WifiClients != nil && raw.WifiClients.Enabled != nil {
		base.WifiClients.Enabled = *raw.WifiClients.Enabled
	}
	if raw.BridgeHost != nil {
		if raw.BridgeHost.Enabled != nil {
			base.BridgeHost.Enabled = *raw.BridgeHost.Enabled
		}
		if raw.BridgeHost.IncludeLocal != nil {
			base.BridgeHost.IncludeLocal = *raw.BridgeHost.IncludeLocal
		}
	}
	if raw.ARP != nil && raw.ARP.Enabled != nil {
		base.ARP.Enabled = *raw.ARP.Enabled
	}
	return base
}

func buildDefaultsConfig(raw *rawDefaultsConfig) (DefaultsConfig, usernameSource, passwordSource, error) {
	cfg := DefaultsConfig{
		AllowHTTP:      false,
		RequestTimeout: defaultRequestTimeout,
		Collectors:     defaultCollectorsConfig(),
	}
	var userSrc usernameSource
	var passSrc passwordSource
	if raw == nil {
		return cfg, userSrc, passSrc, nil
	}

	userSrc = usernameSource{
		literal: raw.Username,
		envVar:  raw.UsernameEnv,
		file:    raw.UsernameFile,
	}
	passSrc = passwordSource{
		envVar: raw.PasswordEnv,
		file:   raw.PasswordFile,
	}
	if err := userSrc.validate("config: defaults"); err != nil {
		return cfg, userSrc, passSrc, err
	}
	if err := passSrc.validate("config: defaults"); err != nil {
		return cfg, userSrc, passSrc, err
	}

	cfg.TLS = mergeTLS(cfg.TLS, raw.TLS)
	if raw.AllowHTTP != nil {
		cfg.AllowHTTP = *raw.AllowHTTP
	}
	if raw.RequestTimeout != nil {
		if err := validateTimeout("config: defaults.request_timeout", *raw.RequestTimeout); err != nil {
			return cfg, userSrc, passSrc, err
		}
		cfg.RequestTimeout = *raw.RequestTimeout
	}
	cfg.Collectors = mergeCollectors(cfg.Collectors, raw.Collectors)
	return cfg, userSrc, passSrc, nil
}

func buildRoutersConfig(
	rawRouters []rawRouterConfig,
	defaults DefaultsConfig,
	defUserSrc usernameSource,
	defPassSrc passwordSource,
) ([]RouterConfig, Secret, Secret, error) {
	var (
		resolvedDefUser Secret
		resolvedDefPass Secret
		defUserDone     bool
		defPassDone     bool
	)

	if len(rawRouters) == 0 {
		var err error
		if defUserSrc.isSet() {
			resolvedDefUser, err = defUserSrc.resolve("config: defaults")
			if err != nil {
				return nil, "", "", err
			}
		}
		if defPassSrc.isSet() {
			resolvedDefPass, err = defPassSrc.resolve("config: defaults")
			if err != nil {
				return nil, "", "", err
			}
		}
		return nil, resolvedDefUser, resolvedDefPass, nil
	}

	seenNames := make(map[string]struct{}, len(rawRouters))
	routers := make([]RouterConfig, 0, len(rawRouters))

	for i, raw := range rawRouters {
		scope := fmt.Sprintf("config: routers[%d]", i)
		if raw.Name == "" || strings.TrimSpace(raw.Name) == "" {
			return nil, "", "", fmt.Errorf("%s: name must not be empty", scope)
		}
		scope = fmt.Sprintf("config: router %q", raw.Name)

		if _, dup := seenNames[raw.Name]; dup {
			return nil, "", "", fmt.Errorf("%s: duplicate router name", scope)
		}
		seenNames[raw.Name] = struct{}{}

		if err := validateAddress(raw.Address); err != nil {
			return nil, "", "", fmt.Errorf("%s: invalid address %q: %w", scope, raw.Address, err)
		}

		labels, err := validateAndCloneLabels(scope, raw.Labels)
		if err != nil {
			return nil, "", "", err
		}

		userSrc := usernameSource{
			literal: raw.Username,
			envVar:  raw.UsernameEnv,
			file:    raw.UsernameFile,
		}
		passSrc := passwordSource{
			envVar: raw.PasswordEnv,
			file:   raw.PasswordFile,
		}
		if err := userSrc.validate(scope); err != nil {
			return nil, "", "", err
		}
		if err := passSrc.validate(scope); err != nil {
			return nil, "", "", err
		}

		var username Secret
		if userSrc.isSet() {
			username, err = userSrc.resolve(scope)
			if err != nil {
				return nil, "", "", err
			}
		} else {
			if !defUserDone {
				resolvedDefUser, err = defUserSrc.resolve(scope)
				if err != nil {
					return nil, "", "", err
				}
				defUserDone = true
			}
			username = resolvedDefUser
		}

		var password Secret
		if passSrc.isSet() {
			password, err = passSrc.resolve(scope)
			if err != nil {
				return nil, "", "", err
			}
		} else {
			if !defPassDone {
				resolvedDefPass, err = defPassSrc.resolve(scope)
				if err != nil {
					return nil, "", "", err
				}
				defPassDone = true
			}
			password = resolvedDefPass
		}

		rc := RouterConfig{
			Name:           raw.Name,
			Address:        raw.Address,
			Username:       username,
			Password:       password,
			Labels:         labels,
			TLS:            mergeTLS(defaults.TLS, raw.TLS),
			AllowHTTP:      defaults.AllowHTTP,
			RequestTimeout: defaults.RequestTimeout,
			Collectors:     mergeCollectors(defaults.Collectors, raw.Collectors),
		}
		if raw.AllowHTTP != nil {
			rc.AllowHTTP = *raw.AllowHTTP
		}
		if raw.RequestTimeout != nil {
			if err := validateTimeout(scope+".request_timeout", *raw.RequestTimeout); err != nil {
				return nil, "", "", err
			}
			rc.RequestTimeout = *raw.RequestTimeout
		}

		routers = append(routers, rc)
	}

	return routers, resolvedDefUser, resolvedDefPass, nil
}

func validateTimeout(field string, d time.Duration) error {
	if d <= 0 || d >= maxRouterOSTimeout {
		return fmt.Errorf("%s must be > 0 and < %s, got %s", field, maxRouterOSTimeout, d)
	}
	return nil
}

func validateAndCloneLabels(scope string, raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	cloned := make(map[string]string, len(raw))
	for k, v := range raw {
		if !labelNameRE.MatchString(k) {
			return nil, fmt.Errorf("%s: invalid label name %q (must match %s)", scope, k, labelNameRE.String())
		}
		if strings.HasPrefix(k, "__") {
			return nil, fmt.Errorf("%s: label name %q must not start with \"__\"", scope, k)
		}
		if _, reserved := reservedLabelKeys[k]; reserved {
			return nil, fmt.Errorf("%s: label name %q collides with a reserved built-in label", scope, k)
		}
		cloned[k] = v
	}
	return cloned, nil
}

func validateAddress(addr string) error {
	if addr == "" {
		return errors.New("address must not be empty")
	}
	if strings.ContainsAny(addr, " \t\r\n/?#@") || strings.Contains(addr, "://") {
		return errors.New("must be host or host:port without scheme, path, query, fragment, userinfo, or whitespace")
	}

	if strings.HasPrefix(addr, "[") {
		if host, port, err := net.SplitHostPort(addr); err == nil {
			if !isIPv6(host) {
				return errors.New("bracketed host must be a valid IPv6 address")
			}
			return validatePort(port)
		}
		if strings.HasSuffix(addr, "]") {
			inner := addr[1 : len(addr)-1]
			if !isIPv6(inner) {
				return errors.New("bracketed host must be a valid IPv6 address")
			}
			return nil
		}
		return errors.New("malformed bracketed IPv6 address")
	}

	if host, port, err := net.SplitHostPort(addr); err == nil {
		if err := validateHost(host); err != nil {
			return err
		}
		return validatePort(port)
	}

	if strings.Contains(addr, ":") {
		return errors.New("must use [ipv6] or [ipv6]:port for IPv6 addresses, or valid host:port")
	}

	return validateHost(addr)
}

func isIPv6(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}

func validatePort(port string) error {
	if port == "" {
		return errors.New("port must not be empty")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q (must be 1-65535)", port)
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return errors.New("host must not be empty")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return errors.New("IPv6 addresses must be enclosed in brackets")
		}
		return nil
	}
	if len(host) > 253 {
		return errors.New("hostname exceeds 253 characters")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || !hostLabelRE.MatchString(label) {
			return fmt.Errorf("invalid hostname %q", host)
		}
	}
	return nil
}
