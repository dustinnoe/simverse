package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dustinnoe/simverse/internal/config"
	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/scenarios"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/saas/github"
	"github.com/dustinnoe/simverse/internal/twins/saas/jira"
	"github.com/dustinnoe/simverse/internal/twins/saas/slack"
	"github.com/dustinnoe/simverse/internal/version"
)

func main() {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		slog.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	if cfg.ShowVersion {
		fmt.Println(version.String())
		return
	}

	logger := newLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("starting simversed",
		"version", version.Version,
		"tld", "*."+cfg.TLD,
		"device_cidr", cfg.DeviceCIDR.String(),
		"dsn", cfg.DSN,
	)

	// 1. Unified Persistence Store (SQLite default -> PostgreSQL via DSN)
	st, err := store.Open(ctx, cfg.DSN)
	if err != nil {
		logger.Error("failed to open store", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	// 2. Auto-generated Root CA & on-the-fly leaf cert minter
	ca, err := core.LoadOrCreateCA(cfg.DataDir, cfg.TLD)
	if err != nil {
		logger.Error("failed to initialize Root CA", "err", err)
		os.Exit(1)
	}

	// 3. Twin Registry, Fault Injection Engine & Virtual Network Topology Engine
	registry := core.NewRegistry(cfg.TLD)
	faults := core.NewFaultEngine()
	topology := core.NewTopologyEngine()

	// Register v0.1 SaaS Twins
	for _, twin := range []core.SaaSTwin{
		github.New(cfg.TLD, st),
		jira.New(cfg.TLD, st),
		slack.New(cfg.TLD, st),
	} {
		if err := registry.RegisterSaaS(twin); err != nil {
			logger.Error("failed to register SaaS twin", "twin", twin.Name(), "err", err)
			os.Exit(1)
		}
	}

	// Register default v0.1 Network Device Twins
	fwIP, swIP := defaultDeviceIPs(cfg.DeviceCIDR)
	for _, dev := range []core.DeviceTwin{
		paloalto.New("fw01", fwIP, "fw01.net."+cfg.TLD, st),
		cisco_ios.New("sw01", swIP, "sw01.net."+cfg.TLD, st),
	} {
		if err := registry.RegisterDevice(dev); err != nil {
			logger.Error("failed to register device twin", "device", dev.ID(), "err", err)
			os.Exit(1)
		}
	}

	// 4. Scenario Loader & Dynamic Twin Manager (seed initial scenario before binding listeners so any extra devices are registered)
	loader := scenarios.NewLoader(registry, st, faults)
	loader.SetTopology(topology)
	loader.SetCA(ca)
	loader.SetDeviceCIDR(cfg.DeviceCIDR)
	if cfg.EnableWG || cfg.EnableTUN {
		srvIP, cliIP := core.DeriveTunnelIPs(cfg.DeviceCIDR)
		loader.SetReservedIPs(srvIP, cliIP)
	}
	if cfg.ScenarioPath != "" {
		summary, err := loader.LoadFile(ctx, cfg.ScenarioPath)
		if err != nil {
			logger.Error("failed to load initial scenario", "path", cfg.ScenarioPath, "err", err)
			os.Exit(1)
		}
		logger.Info("loaded initial scenario", "path", cfg.ScenarioPath, "summary", summary)
	}

	// 5. Virtual Device Network Router (Tier 1 Linux local route / localhost fallback)
	netRouter := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           cfg.DeviceCIDR,
		EnableNetRoute: cfg.EnableNetRoute,
		SSHPort:        cfg.DeviceSSHPort,
		SNMPPort:       cfg.DeviceSNMPPort,
		HTTPSPort:      cfg.DeviceHTTPPort,
		SMBPort:        cfg.DeviceSMBPort,
		WinRMHTTPPort:  cfg.DeviceWinRMHTTPPort,
		WinRMHTTPSPort: cfg.DeviceWinRMHTTPSPort,
		BasePort:       cfg.DeviceBasePort,
	}, registry, faults, st, ca, logger)
	if err := netRouter.Start(ctx); err != nil {
		logger.Warn("virtual device network router started with warnings", "err", err)
	}
	defer netRouter.Shutdown()

	// 6. Tier 2 Embedded Userspace WireGuard + gVisor Netstack
	wgSrv, err := core.NewWireGuardServer(core.WGConfig{
		Enabled:        cfg.EnableWG,
		ListenPort:     cfg.WGListenPort,
		Endpoint:       cfg.WGEndpoint,
		DeviceCIDR:     cfg.DeviceCIDR,
		DataDir:        cfg.DataDir,
		SSHPort:        cfg.DeviceSSHPort,
		SNMPPort:       cfg.DeviceSNMPPort,
		HTTPSPort:      cfg.DeviceHTTPPort,
		SMBPort:        cfg.DeviceSMBPort,
		WinRMHTTPPort:  cfg.DeviceWinRMHTTPPort,
		WinRMHTTPSPort: cfg.DeviceWinRMHTTPSPort,
	}, registry, netRouter, ca, logger)
	if err != nil {
		logger.Warn("failed to initialize WireGuard server", "err", err)
	} else {
		wgSrv.SetTopology(topology)
		if cfg.EnableWG {
			if err := wgSrv.Start(ctx); err != nil {
				logger.Warn("embedded WireGuard failed to start (continuing without WG)", "err", err)
			} else {
				defer wgSrv.Shutdown()
			}
		}
	}

	// 6b. Direct Local OS TUN Adapter + gVisor Netstack (optional; no WireGuard client needed)
	var tunSrv *core.TUNServer
	if cfg.EnableTUN {
		tunSrv = core.NewTUNServer(core.TUNConfig{
			Enabled:    cfg.EnableTUN,
			Name:       cfg.TUNName,
			DeviceCIDR: cfg.DeviceCIDR,
			DataDir:    cfg.DataDir,
			WintunDLL:  cfg.WintunDLL,
			Ports: core.NetstackPorts{
				SSHPort:        cfg.DeviceSSHPort,
				SNMPPort:       cfg.DeviceSNMPPort,
				HTTPSPort:      cfg.DeviceHTTPPort,
				SMBPort:        cfg.DeviceSMBPort,
				WinRMHTTPPort:  cfg.DeviceWinRMHTTPPort,
				WinRMHTTPSPort: cfg.DeviceWinRMHTTPSPort,
			},
		}, registry, netRouter, ca, logger)
		tunSrv.SetTopology(topology)
		if err := tunSrv.Start(ctx); err != nil {
			logger.Warn("embedded local TUN failed to start (continuing without TUN)", "err", err)
		} else {
			defer tunSrv.Shutdown()
		}
	}

	// 7. Embedded Split-DNS Server
	var dnsSrv *core.DNSServer
	if cfg.EnableDNS {
		dnsSrv, err = core.NewDNSServer(cfg.DNSAddr, cfg.TLD, cfg.DNSIngressIP, cfg.DNSUpstream, registry, logger)
		if err != nil {
			logger.Warn("failed to initialize embedded DNS", "err", err)
		} else {
			dnsSrv.SetTopology(topology)
			if err := dnsSrv.Start(); err != nil {
				logger.Warn("embedded DNS failed to bind (continuing; set SIMVERSE_DNS_ADDR or run in Docker)", "addr", cfg.DNSAddr, "err", err)
			}
		}
	}

	// 8. Control Plane (/_admin) + Host/SNI HTTP/HTTPS Router
	adminHandler := core.NewAdminHandler(registry, st, faults, ca, loader, wgSrv)
	adminHandler.SetTopology(topology)
	if tunSrv != nil {
		adminHandler.SetTUNProvider(tunSrv)
	}
	router := core.NewRouter(registry, faults, st, adminHandler, logger)

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}
	httpsSrv := &http.Server{
		Addr:              cfg.HTTPSAddr,
		Handler:           router,
		TLSConfig:         ca.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           adminHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("HTTP SaaS router listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP router error", "err", err)
		}
	}()
	go func() {
		logger.Info("HTTPS SaaS router listening", "addr", cfg.HTTPSAddr)
		ln, err := tls.Listen("tcp", cfg.HTTPSAddr, ca.TLSConfig())
		if err != nil {
			logger.Error("HTTPS listener error", "err", err)
			return
		}
		if err := httpsSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTPS router error", "err", err)
		}
	}()
	go func() {
		logger.Info("Control plane /_admin listening", "addr", cfg.AdminAddr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Admin server error", "err", err)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down simversed...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = httpsSrv.Shutdown(shutdownCtx)
	_ = adminSrv.Shutdown(shutdownCtx)
	if dnsSrv != nil {
		_ = dnsSrv.Shutdown(shutdownCtx)
	}
	logger.Info("simversed stopped cleanly")
}

func defaultDeviceIPs(prefix netip.Prefix) (netip.Addr, netip.Addr) {
	base := prefix.Masked().Addr()
	if base.Is4() {
		b := base.As4()
		return netip.AddrFrom4([4]byte{b[0], b[1], b[2], 1}),
			netip.AddrFrom4([4]byte{b[0], b[1], b[2], 2})
	}
	return netip.MustParseAddr("10.10.0.1"), netip.MustParseAddr("10.10.0.2")
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
