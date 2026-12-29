//go:build linux

package core

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

func openPlatformTUN(_ context.Context, cfg TUNConfig, hostIP, _ netip.Addr) (tun.Device, string, error) {
	ifName := strings.TrimSpace(cfg.Name)
	if ifName == "" {
		ifName = "simverse0"
	}

	dev, err := tun.CreateTUN(ifName, tunMTU)
	if err != nil {
		return nil, "", fmt.Errorf("create Linux TUN device %q (requires CAP_NET_ADMIN / root): %w", ifName, err)
	}

	actualName, err := dev.Name()
	if err != nil || actualName == "" {
		actualName = ifName
	}

	addrSpec := fmt.Sprintf("%s/%d", hostIP.String(), cfg.DeviceCIDR.Bits())
	if out, err := exec.Command("ip", "addr", "replace", addrSpec, "dev", actualName).CombinedOutput(); err != nil {
		_ = dev.Close()
		return nil, "", fmt.Errorf("ip addr replace %s dev %s: %w (%s)", addrSpec, actualName, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", actualName, "mtu", fmt.Sprintf("%d", tunMTU), "up").CombinedOutput(); err != nil {
		_ = dev.Close()
		return nil, "", fmt.Errorf("ip link set %s up: %w (%s)", actualName, err, strings.TrimSpace(string(out)))
	}

	return dev, actualName, nil
}
