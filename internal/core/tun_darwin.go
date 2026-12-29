//go:build darwin

package core

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

func openPlatformTUN(_ context.Context, cfg TUNConfig, hostIP, serverIP netip.Addr) (tun.Device, string, error) {
	ifName := strings.TrimSpace(cfg.Name)
	if !strings.HasPrefix(ifName, "utun") {
		ifName = "utun"
	}

	dev, err := tun.CreateTUN(ifName, tunMTU)
	if err != nil {
		return nil, "", fmt.Errorf("create macOS utun device (requires sudo / root): %w", err)
	}

	actualName, err := dev.Name()
	if err != nil || actualName == "" {
		_ = dev.Close()
		return nil, "", fmt.Errorf("resolve macOS utun interface name: %w", err)
	}

	if out, err := exec.Command("ifconfig", actualName, "inet", hostIP.String(), serverIP.String(), "mtu", fmt.Sprintf("%d", tunMTU), "up").CombinedOutput(); err != nil {
		_ = dev.Close()
		return nil, "", fmt.Errorf("ifconfig %s: %w (%s)", actualName, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("route", "-n", "add", "-net", cfg.DeviceCIDR.String(), "-interface", actualName).CombinedOutput(); err != nil {
		_ = dev.Close()
		return nil, "", fmt.Errorf("route add %s: %w (%s)", cfg.DeviceCIDR.String(), err, strings.TrimSpace(string(out)))
	}

	return dev, actualName, nil
}
