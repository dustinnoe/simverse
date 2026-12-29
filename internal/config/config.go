package config

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Config holds all runtime configuration for simversed.
type Config struct {
	TLD            string
	DeviceCIDR     netip.Prefix
	DSN            string
	DataDir        string
	ScenarioPath   string
	HTTPAddr       string
	HTTPSAddr      string
	AdminAddr      string
	DNSAddr        string
	DNSUpstream    string
	DNSIngressIP   string
	EnableDNS      bool
	EnableNetRoute bool
	EnableWG       bool
	WGListenPort   int
	WGEndpoint     string
	EnableTUN      bool
	TUNName        string
	WintunDLL      string
	DeviceSSHPort        int
	DeviceSNMPPort       int
	DeviceHTTPPort       int
	DeviceSMBPort        int
	DeviceWinRMHTTPPort  int
	DeviceWinRMHTTPSPort int
	DeviceBasePort       int // Port-offset fallback base on 127.0.0.1 when NET_ADMIN is unavailable
	LogLevel             string
	ShowVersion          bool
}

// Default returns the default configuration matching the v0.1 working specification.
func Default() Config {
	return Config{
		TLD:                  "simverse",
		DeviceCIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		DSN:                  "sqlite://./var/simverse/state.db",
		DataDir:              "./var/simverse",
		ScenarioPath:         "",
		HTTPAddr:             ":8080",
		HTTPSAddr:            ":8443",
		AdminAddr:            ":9090",
		DNSAddr:              ":53",
		DNSUpstream:          "",
		DNSIngressIP:         "127.0.0.1",
		EnableDNS:            true,
		EnableNetRoute:       true,
		EnableWG:             true,
		WGListenPort:         51820,
		WGEndpoint:           "127.0.0.1:51820",
		EnableTUN:            false,
		TUNName:              "simverse",
		DeviceSSHPort:        22,
		DeviceSNMPPort:       161,
		DeviceHTTPPort:       443,
		DeviceSMBPort:        445,
		DeviceWinRMHTTPPort:  5985,
		DeviceWinRMHTTPSPort: 5986,
		DeviceBasePort:       22000,
		LogLevel:             "info",
	}
}

// Load parses configuration from environment variables and optional CLI flags.
func Load(args []string) (Config, error) {
	cfg := Default()

	// Apply SIMVERSE_* environment variables first.
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_TLD")); v != "" {
		cfg.TLD = strings.TrimPrefix(v, ".")
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DEVICE_CIDR")); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_DEVICE_CIDR %q: %w", v, err)
		}
		cfg.DeviceCIDR = p
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DSN")); v != "" {
		cfg.DSN = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DATA_DIR")); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_SCENARIO")); v != "" {
		cfg.ScenarioPath = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_HTTP_ADDR")); v != "" {
		cfg.HTTPAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_HTTPS_ADDR")); v != "" {
		cfg.HTTPSAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_ADMIN_ADDR")); v != "" {
		cfg.AdminAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DNS_ADDR")); v != "" {
		cfg.DNSAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DNS_UPSTREAM")); v != "" {
		cfg.DNSUpstream = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DNS_INGRESS_IP")); v != "" {
		cfg.DNSIngressIP = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_ENABLE_DNS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_ENABLE_DNS %q: %w", v, err)
		}
		cfg.EnableDNS = b
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_ENABLE_NET_ROUTE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_ENABLE_NET_ROUTE %q: %w", v, err)
		}
		cfg.EnableNetRoute = b
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_ENABLE_WG")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_ENABLE_WG %q: %w", v, err)
		}
		cfg.EnableWG = b
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_WG_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_WG_PORT %q: %w", v, err)
		}
		cfg.WGListenPort = p
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_WG_ENDPOINT")); v != "" {
		cfg.WGEndpoint = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_ENABLE_TUN")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_ENABLE_TUN %q: %w", v, err)
		}
		cfg.EnableTUN = b
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_TUN_NAME")); v != "" {
		cfg.TUNName = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_WINTUN_DLL")); v != "" {
		cfg.WintunDLL = v
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_DEVICE_BASE_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid SIMVERSE_DEVICE_BASE_PORT %q: %w", v, err)
		}
		cfg.DeviceBasePort = p
	}
	if v := strings.TrimSpace(os.Getenv("SIMVERSE_LOG_LEVEL")); v != "" {
		cfg.LogLevel = strings.ToLower(v)
	}

	// CLI flags override environment variables.
	fs := flag.NewFlagSet("simversed", flag.ContinueOnError)
	cidrStr := cfg.DeviceCIDR.String()
	fs.StringVar(&cfg.TLD, "tld", cfg.TLD, "Custom TLD for SaaS and device twins (default: simverse)")
	fs.StringVar(&cidrStr, "device-cidr", cidrStr, "Virtual CIDR for dedicated device IPs")
	fs.StringVar(&cfg.DSN, "dsn", cfg.DSN, "Persistence DSN (sqlite://... or postgres://...)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Directory for Root CA, WireGuard keys, and local state")
	fs.StringVar(&cfg.ScenarioPath, "scenario", cfg.ScenarioPath, "Path to initial YAML/JSON scenario file")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", cfg.HTTPAddr, "HTTP listener address")
	fs.StringVar(&cfg.HTTPSAddr, "https-addr", cfg.HTTPSAddr, "HTTPS listener address")
	fs.StringVar(&cfg.AdminAddr, "admin-addr", cfg.AdminAddr, "Control plane (/_admin) listener address")
	fs.StringVar(&cfg.DNSAddr, "dns-addr", cfg.DNSAddr, "Embedded DNS listener address")
	fs.StringVar(&cfg.DNSIngressIP, "dns-ingress-ip", cfg.DNSIngressIP, "A-record IP returned for SaaS *.TLD queries")
	fs.BoolVar(&cfg.EnableDNS, "enable-dns", cfg.EnableDNS, "Enable embedded Split-DNS server")
	fs.BoolVar(&cfg.EnableNetRoute, "enable-net-route", cfg.EnableNetRoute, "Attempt Linux local route for virtual device CIDR")
	fs.BoolVar(&cfg.EnableWG, "enable-wg", cfg.EnableWG, "Enable embedded userspace WireGuard + netstack")
	fs.IntVar(&cfg.WGListenPort, "wg-port", cfg.WGListenPort, "WireGuard UDP listen port")
	fs.StringVar(&cfg.WGEndpoint, "wg-endpoint", cfg.WGEndpoint, "Public endpoint advertised in /_admin/wg-client.conf")
	fs.BoolVar(&cfg.EnableTUN, "enable-tun", cfg.EnableTUN, "Enable direct local OS TUN adapter (Wintun/tun/utun; no WireGuard client needed; requires Admin/root)")
	fs.StringVar(&cfg.TUNName, "tun-name", cfg.TUNName, "Interface name for direct local TUN mode (default: simverse)")
	fs.StringVar(&cfg.WintunDLL, "wintun-dll", cfg.WintunDLL, "Optional explicit path to wintun.dll on Windows")
	fs.IntVar(&cfg.DeviceBasePort, "device-base-port", cfg.DeviceBasePort, "Fallback localhost base port when NET_ADMIN is unavailable")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug, info, warn, error)")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print version information and exit")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	cfg.TLD = strings.TrimPrefix(strings.TrimSpace(cfg.TLD), ".")
	if cfg.TLD == "" {
		return cfg, fmt.Errorf("TLD must not be empty")
	}

	parsedCIDR, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		return cfg, fmt.Errorf("invalid device-cidr %q: %w", cidrStr, err)
	}
	cfg.DeviceCIDR = parsedCIDR

	return cfg, nil
}
