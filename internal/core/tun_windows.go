//go:build windows

package core

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	wintunDownloadURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunDownloadSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
)

func openPlatformTUN(ctx context.Context, cfg TUNConfig, hostIP, _ netip.Addr) (tun.Device, string, error) {
	if err := ensureWintunDLL(ctx, cfg.DataDir, cfg.WintunDLL); err != nil {
		return nil, "", fmt.Errorf("prepare wintun.dll: %w", err)
	}

	ifName := strings.TrimSpace(cfg.Name)
	if ifName == "" {
		ifName = "simverse"
	}

	tun.WintunTunnelType = "Simverse"
	dev, err := tun.CreateTUN(ifName, tunMTU)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || strings.Contains(strings.ToLower(err.Error()), "access is denied") {
			return nil, "", fmt.Errorf("create Windows TUN adapter %q: access denied (run simversed from an elevated Administrator terminal, or use -enable-wg=true with WireGuard): %w", ifName, err)
		}
		return nil, "", fmt.Errorf("create Windows TUN adapter %q: %w", ifName, err)
	}

	actualName, err := dev.Name()
	if err != nil || actualName == "" {
		actualName = ifName
	}

	if err := configureWindowsTUN(actualName, hostIP, cfg.DeviceCIDR); err != nil {
		_ = dev.Close()
		return nil, "", fmt.Errorf("configure Windows TUN adapter %q (%s/%d): %w", actualName, hostIP.String(), cfg.DeviceCIDR.Bits(), err)
	}

	return dev, actualName, nil
}

func configureWindowsTUN(ifName string, hostIP netip.Addr, cidr netip.Prefix) error {
	// Disable IPv4 DAD (dadtransmits=0) before assigning the address so Windows marks the
	// L3 TUN IP Preferred immediately instead of holding it Tentative, and set metric=1
	// so this active local TUN wins over any lingering external tunnels.
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(250 * time.Millisecond)
		}
		cmd := exec.Command("netsh", "interface", "ipv4", "set", "interface",
			"interface="+ifName, "dadtransmits=0", "metric=1", "store=active")
		out, err := cmd.CombinedOutput()
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = fmt.Errorf("netsh set interface: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if lastErr != nil {
		return lastErr
	}

	// Assign the host-side /32 address (matching WireGuard for Windows) + explicit subnet route
	// with metric=0 (total metric 1) using store=active so Windows leaves no stale state on exit.
	if out, err := exec.Command("netsh", "interface", "ipv4", "set", "address",
		"name="+ifName, "source=static", "address="+hostIP.String(), "mask=255.255.255.255", "store=active").CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set address: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if out, err := exec.Command("netsh", "interface", "ipv4", "add", "route",
		cidr.Masked().String(), ifName, "metric=0", "store=active").CombinedOutput(); err != nil {
		return fmt.Errorf("netsh add route %s: %w (%s)", cidr.Masked().String(), err, strings.TrimSpace(string(out)))
	}

	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		ifName, fmt.Sprintf("mtu=%d", tunMTU), "store=active").Run()

	return nil
}

// ensureWintunDLL locates or downloads the official signed wintun.dll for the host CPU
// architecture and places/preloads it so golang.zx2c4.com/wintun can load it.
func ensureWintunDLL(ctx context.Context, dataDir, explicitPath string) error {
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)
	exeDLL := filepath.Join(exeDir, "wintun.dll")

	// 1. Explicit path override (SIMVERSE_WINTUN_DLL).
	if p := strings.TrimSpace(explicitPath); p != "" {
		return activateWintunDLL(p, exeDLL)
	}

	// 2. Already present next to simversed.exe or in System32.
	if fileExists(exeDLL) {
		return nil
	}
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" && fileExists(filepath.Join(sysRoot, "System32", "wintun.dll")) {
		return nil
	}

	// 3. Cached copy in DataDir.
	cacheDir := dataDir
	if cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "simverse-wintun")
	}
	cacheDLL := filepath.Join(cacheDir, "wintun.dll")
	if fileExists(cacheDLL) {
		return activateWintunDLL(cacheDLL, exeDLL)
	}

	// 4. Auto-download official Wintun 0.14.1 zip, verify SHA-256, and extract matching arch DLL.
	if err := downloadAndExtractWintun(ctx, cacheDLL); err != nil {
		return err
	}
	return activateWintunDLL(cacheDLL, exeDLL)
}

func activateWintunDLL(srcDLL, exeDLL string) error {
	// golang.zx2c4.com/wintun uses LoadLibraryEx("wintun.dll", 0, LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32).
	// Copying into the executable directory makes LoadLibraryEx succeed automatically;
	// if the executable directory is read-only, pre-load srcDLL directly into the process.
	if !strings.EqualFold(filepath.Clean(srcDLL), filepath.Clean(exeDLL)) && !fileExists(exeDLL) {
		if raw, err := os.ReadFile(srcDLL); err == nil {
			tmp := exeDLL + ".tmp"
			if err := os.WriteFile(tmp, raw, 0o644); err == nil {
				if err := os.Rename(tmp, exeDLL); err == nil {
					return nil
				}
				_ = os.Remove(tmp)
			}
		}
	}
	if _, err := windows.LoadLibrary(srcDLL); err != nil {
		return fmt.Errorf("load %q: %w", srcDLL, err)
	}
	return nil
}

func downloadAndExtractWintun(ctx context.Context, destDLL string) error {
	archEntry, err := wintunZipArchPath(runtime.GOARCH)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, wintunDownloadURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("download %s (or set SIMVERSE_WINTUN_DLL to a local wintun.dll): %w", wintunDownloadURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", wintunDownloadURL, resp.StatusCode)
	}

	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("read wintun archive: %w", err)
	}

	sum := sha256.Sum256(zipBytes)
	gotHash := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHash, wintunDownloadSHA256) {
		return fmt.Errorf("wintun archive SHA-256 mismatch: got %s, want %s", gotHash, wintunDownloadSHA256)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("open wintun zip: %w", err)
	}
	for _, f := range zr.File {
		if !strings.EqualFold(f.Name, archEntry) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		dllBytes, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destDLL), 0o755); err != nil {
			return err
		}
		tmp := destDLL + ".tmp"
		if err := os.WriteFile(tmp, dllBytes, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, destDLL)
	}
	return fmt.Errorf("entry %q not found in wintun archive", archEntry)
}

func wintunZipArchPath(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "wintun/bin/amd64/wintun.dll", nil
	case "arm64":
		return "wintun/bin/arm64/wintun.dll", nil
	case "386":
		return "wintun/bin/x86/wintun.dll", nil
	case "arm":
		return "wintun/bin/arm/wintun.dll", nil
	default:
		return "", fmt.Errorf("unsupported Windows architecture %q for wintun", goarch)
	}
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
