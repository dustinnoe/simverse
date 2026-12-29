//go:build !windows && !linux && !darwin

package core

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"

	"golang.zx2c4.com/wireguard/tun"
)

func openPlatformTUN(_ context.Context, _ TUNConfig, _, _ netip.Addr) (tun.Device, string, error) {
	return nil, "", fmt.Errorf("direct local TUN mode is not supported on %s (use -enable-wg=true instead)", runtime.GOOS)
}
